//! Pure account state machine.
//!
//! This module holds the account states, the events, and the transition
//! function. It does no I/O and reads no clock: an event that records a time
//! carries it. [`crate::AnkhDb`] loads a state with
//! [`AccountState::from_columns`], applies one event with [`transition`], and
//! stores the result with [`AccountState::columns`], all inside one row-locking
//! transaction.

use std::result;

use ankh_types::{AccountStateKind, InactiveState};
use chrono::{DateTime, Utc};

use crate::{Error, Result};

/// State of an account apart from a suspension.
///
/// Email verification and the waitlist are two independent holds before an
/// account becomes active. Each variant carries the data that it needs, so a
/// verified state always has its verification time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// The email address is not verified, and the account is released.
    Unverified,
    /// The email address is not verified, and the account is on the waitlist.
    UnverifiedWaitlisted,
    /// The email address is verified, and the account is on the waitlist.
    VerifiedWaitlisted {
        /// When the email address was verified.
        verified_at: DateTime<Utc>,
    },
    /// The email address is verified, and the account is released.
    Active {
        /// When the email address was verified.
        verified_at: DateTime<Utc>,
    },
}

impl Standing {
    /// Return the stable state name of this standing.
    #[must_use]
    pub fn kind(self) -> AccountStateKind {
        match self {
            Self::Unverified => AccountStateKind::Unverified,
            Self::UnverifiedWaitlisted => AccountStateKind::UnverifiedWaitlisted,
            Self::VerifiedWaitlisted { .. } => AccountStateKind::VerifiedWaitlisted,
            Self::Active { .. } => AccountStateKind::Active,
        }
    }

    /// Return when the email address was verified, if it was.
    #[must_use]
    pub fn verified_at(self) -> Option<DateTime<Utc>> {
        match self {
            Self::Unverified | Self::UnverifiedWaitlisted => None,
            Self::VerifiedWaitlisted { verified_at } | Self::Active { verified_at } => {
                Some(verified_at)
            }
        }
    }

    /// Return whether the account is on the waitlist.
    #[must_use]
    pub fn is_waitlisted(self) -> bool {
        matches!(
            self,
            Self::UnverifiedWaitlisted | Self::VerifiedWaitlisted { .. }
        )
    }

    /// Build a standing from its two holds.
    fn from_holds(verified_at: Option<DateTime<Utc>>, waitlisted: bool) -> Self {
        match (verified_at, waitlisted) {
            (None, false) => Self::Unverified,
            (None, true) => Self::UnverifiedWaitlisted,
            (Some(verified_at), true) => Self::VerifiedWaitlisted { verified_at },
            (Some(verified_at), false) => Self::Active { verified_at },
        }
    }

    /// Record a verification. A verified standing keeps its first time.
    fn verify(self, at: DateTime<Utc>) -> Self {
        Self::from_holds(Some(self.verified_at().unwrap_or(at)), self.is_waitlisted())
    }

    /// Set the waitlist hold.
    fn with_waitlist(self, waitlisted: bool) -> Self {
        Self::from_holds(self.verified_at(), waitlisted)
    }

    /// Take the account off the waitlist. A waitlisted account must be
    /// verified first. A released account stays as it is.
    fn release(self) -> result::Result<Self, AccountTransitionError> {
        match self {
            Self::UnverifiedWaitlisted => Err(AccountTransitionError::NotVerified),
            Self::Unverified | Self::VerifiedWaitlisted { .. } | Self::Active { .. } => {
                Ok(self.with_waitlist(false))
            }
        }
    }
}

/// State of an account.
///
/// States: [`Standing`] for an account that is not suspended, and `Suspended`
/// for an account that the owner suspended.
///
/// Invariants: a suspension cannot nest, because `prior` is a [`Standing`].
/// A verified state always carries its verification time. Only
/// `Standing(Standing::Active { .. })` is active.
///
/// Owner of completion: the database method that applies an event owns the
/// whole change. It locks the user row, folds the row into a state, applies
/// [`transition`], and writes the result in one transaction. A suspension
/// also revokes the sessions of the user in that transaction.
///
/// Lock order: the `users` row first, then the `sessions` and
/// `device_sessions` rows of that user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountState {
    /// The account is not suspended.
    Standing(Standing),
    /// The owner suspended the account.
    Suspended {
        /// When the owner suspended the account.
        suspended_at: DateTime<Utc>,
        /// Standing that a reinstatement restores.
        prior: Standing,
    },
}

/// Event that changes an account state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountEvent {
    /// The person confirmed the email address.
    Verify {
        /// When the address was confirmed.
        at: DateTime<Utc>,
    },
    /// The owner released the account from the waitlist.
    Release,
    /// The owner put the account back on the waitlist.
    Hold,
    /// The owner suspended the account.
    Suspend {
        /// When the owner suspended the account.
        at: DateTime<Utc>,
    },
    /// The owner reinstated a suspended account.
    Reinstate,
}

/// Kind of an [`AccountEvent`], without its data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountEventKind {
    /// [`AccountEvent::Verify`].
    Verify,
    /// [`AccountEvent::Release`].
    Release,
    /// [`AccountEvent::Hold`].
    Hold,
    /// [`AccountEvent::Suspend`].
    Suspend,
    /// [`AccountEvent::Reinstate`].
    Reinstate,
}

impl AccountEvent {
    /// Return the kind of this event.
    #[must_use]
    pub fn kind(self) -> AccountEventKind {
        match self {
            Self::Verify { .. } => AccountEventKind::Verify,
            Self::Release => AccountEventKind::Release,
            Self::Hold => AccountEventKind::Hold,
            Self::Suspend { .. } => AccountEventKind::Suspend,
            Self::Reinstate => AccountEventKind::Reinstate,
        }
    }
}

/// Refusal of an account event. A refusal leaves the state unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AccountTransitionError {
    /// The account is already suspended.
    #[error("account is already suspended")]
    AlreadySuspended,
    /// The account is not suspended, so it cannot be reinstated.
    #[error("account is not suspended")]
    NotSuspended,
    /// The account is suspended, so the owner must reinstate it first.
    #[error("account is suspended")]
    Suspended,
    /// The account is on the waitlist and its email address is not verified
    /// yet, so the owner cannot release it.
    #[error("account is not verified yet")]
    NotVerified,
}

/// Apply one event to an account state.
///
/// A verification of a verified account, a release of a released account, and
/// a hold of a waitlisted account change nothing and succeed. A release of a
/// waitlisted account that is not verified is refused. A verification of a
/// suspended account updates the standing that a reinstatement restores.
pub fn transition(
    state: AccountState,
    event: AccountEvent,
) -> result::Result<AccountState, AccountTransitionError> {
    match (state, event) {
        (AccountState::Standing(standing), AccountEvent::Verify { at }) => {
            Ok(AccountState::Standing(standing.verify(at)))
        }
        (AccountState::Standing(standing), AccountEvent::Release) => {
            standing.release().map(AccountState::Standing)
        }
        (AccountState::Standing(standing), AccountEvent::Hold) => {
            Ok(AccountState::Standing(standing.with_waitlist(true)))
        }
        (AccountState::Standing(prior), AccountEvent::Suspend { at }) => {
            Ok(AccountState::Suspended {
                suspended_at: at,
                prior,
            })
        }
        (AccountState::Standing(_), AccountEvent::Reinstate) => {
            Err(AccountTransitionError::NotSuspended)
        }
        (
            AccountState::Suspended {
                suspended_at,
                prior,
            },
            AccountEvent::Verify { at },
        ) => Ok(AccountState::Suspended {
            suspended_at,
            prior: prior.verify(at),
        }),
        (AccountState::Suspended { .. }, AccountEvent::Release | AccountEvent::Hold) => {
            Err(AccountTransitionError::Suspended)
        }
        (AccountState::Suspended { .. }, AccountEvent::Suspend { .. }) => {
            Err(AccountTransitionError::AlreadySuspended)
        }
        (AccountState::Suspended { prior, .. }, AccountEvent::Reinstate) => {
            Ok(AccountState::Standing(prior))
        }
    }
}

/// Storage form of an [`AccountState`]: the `users` columns that hold it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountColumns {
    /// `account_state`.
    pub state: AccountStateKind,
    /// `verified_at`.
    pub verified_at: Option<DateTime<Utc>>,
    /// `suspended_at`.
    pub suspended_at: Option<DateTime<Utc>>,
    /// `suspended_from`.
    pub suspended_from: Option<AccountStateKind>,
}

impl AccountState {
    /// A new account: unverified, and on the waitlist when `waitlisted`.
    #[must_use]
    pub fn new_signup(waitlisted: bool) -> Self {
        Self::Standing(Standing::from_holds(None, waitlisted))
    }

    /// Return the stable state name.
    #[must_use]
    pub fn kind(self) -> AccountStateKind {
        match self {
            Self::Standing(standing) => standing.kind(),
            Self::Suspended { .. } => AccountStateKind::Suspended,
        }
    }

    /// Return the standing apart from a suspension.
    #[must_use]
    pub fn standing(self) -> Standing {
        match self {
            Self::Standing(standing)
            | Self::Suspended {
                prior: standing, ..
            } => standing,
        }
    }

    /// Return when the email address was verified, if it was.
    #[must_use]
    pub fn verified_at(self) -> Option<DateTime<Utc>> {
        self.standing().verified_at()
    }

    /// Return whether the account is on the waitlist.
    #[must_use]
    pub fn is_waitlisted(self) -> bool {
        self.standing().is_waitlisted()
    }

    /// Return whether the owner suspended the account.
    #[must_use]
    pub fn is_suspended(self) -> bool {
        matches!(self, Self::Suspended { .. })
    }

    /// Return why the account cannot sign in to a device, or `None` when it
    /// is active.
    ///
    /// A suspension comes first. The waitlist comes before verification,
    /// because a verification alone does not activate a waitlisted account.
    #[must_use]
    pub fn inactive_state(self) -> Option<InactiveState> {
        match self {
            Self::Suspended { .. } => Some(InactiveState::Suspended),
            Self::Standing(Standing::Active { .. }) => None,
            Self::Standing(
                Standing::UnverifiedWaitlisted | Standing::VerifiedWaitlisted { .. },
            ) => Some(InactiveState::Waitlisted),
            Self::Standing(Standing::Unverified) => Some(InactiveState::Unverified),
        }
    }

    /// Return the storage form of this state.
    #[must_use]
    pub fn columns(self) -> AccountColumns {
        match self {
            Self::Standing(standing) => AccountColumns {
                state: standing.kind(),
                verified_at: standing.verified_at(),
                suspended_at: None,
                suspended_from: None,
            },
            Self::Suspended {
                suspended_at,
                prior,
            } => AccountColumns {
                state: AccountStateKind::Suspended,
                verified_at: prior.verified_at(),
                suspended_at: Some(suspended_at),
                suspended_from: Some(prior.kind()),
            },
        }
    }

    /// Fold the stored `users` columns into a state.
    ///
    /// This is the only reader of the stored account columns. It refuses a
    /// name that it does not know and a column set that no state produces,
    /// with [`Error::InvalidWaitlistStatus`].
    pub fn from_columns(
        state: &str,
        verified_at: Option<DateTime<Utc>>,
        suspended_at: Option<DateTime<Utc>>,
        suspended_from: Option<&str>,
    ) -> Result<Self> {
        let invalid = || {
            Error::InvalidWaitlistStatus(format!(
                "{state} (verified_at: {verified_at:?}, suspended_at: {suspended_at:?}, \
                 suspended_from: {suspended_from:?})"
            ))
        };
        let kind = AccountStateKind::parse(state).ok_or_else(invalid)?;
        let standing = |kind: AccountStateKind| match (kind, verified_at) {
            (AccountStateKind::Unverified, None) => Ok(Standing::Unverified),
            (AccountStateKind::UnverifiedWaitlisted, None) => Ok(Standing::UnverifiedWaitlisted),
            (AccountStateKind::VerifiedWaitlisted, Some(verified_at)) => {
                Ok(Standing::VerifiedWaitlisted { verified_at })
            }
            (AccountStateKind::Active, Some(verified_at)) => Ok(Standing::Active { verified_at }),
            _ => Err(invalid()),
        };
        match (kind, suspended_at, suspended_from) {
            (AccountStateKind::Suspended, Some(suspended_at), Some(from)) => {
                let from = AccountStateKind::parse(from).ok_or_else(invalid)?;
                Ok(Self::Suspended {
                    suspended_at,
                    prior: standing(from)?,
                })
            }
            (AccountStateKind::Suspended, _, _) => Err(invalid()),
            (kind, None, None) => Ok(Self::Standing(standing(kind)?)),
            _ => Err(invalid()),
        }
    }
}

#[cfg(test)]
mod tests {
    //! Transition table and seeded sequence tests for the account state
    //! machine.

    use std::collections::BTreeSet;

    use ankh_types::{AccountStateKind, InactiveState};
    use chrono::{DateTime, TimeZone, Utc};

    use super::{
        AccountEvent, AccountEventKind, AccountState, AccountTransitionError, Standing, transition,
    };

    /// Return a fixed test time `n` seconds after a base instant.
    fn at(n: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_800_000_000 + n, 0)
            .single()
            .expect("valid test time")
    }

    /// One representative state for each standing.
    fn standings() -> [Standing; 4] {
        [
            Standing::Unverified,
            Standing::UnverifiedWaitlisted,
            Standing::VerifiedWaitlisted { verified_at: at(1) },
            Standing::Active { verified_at: at(1) },
        ]
    }

    /// One representative state for each standing, and each standing under a
    /// suspension.
    fn states() -> Vec<AccountState> {
        let mut states: Vec<_> = standings()
            .into_iter()
            .map(AccountState::Standing)
            .collect();
        states.extend(
            standings()
                .into_iter()
                .map(|prior| AccountState::Suspended {
                    suspended_at: at(2),
                    prior,
                }),
        );
        states
    }

    /// One representative event for each event kind.
    fn events() -> [AccountEvent; 5] {
        [
            AccountEvent::Verify { at: at(3) },
            AccountEvent::Release,
            AccountEvent::Hold,
            AccountEvent::Suspend { at: at(4) },
            AccountEvent::Reinstate,
        ]
    }

    /// Kind of a state for the table, with the standing under a suspension.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum K {
        U,
        Uw,
        Vw,
        A,
        S(Prior),
    }

    /// Standing kind under a suspension.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Prior {
        U,
        Uw,
        Vw,
        A,
    }

    /// Classify a standing. Matches each variant without a wildcard.
    fn prior_kind(standing: Standing) -> Prior {
        match standing {
            Standing::Unverified => Prior::U,
            Standing::UnverifiedWaitlisted => Prior::Uw,
            Standing::VerifiedWaitlisted { .. } => Prior::Vw,
            Standing::Active { .. } => Prior::A,
        }
    }

    /// Classify a state. Matches each variant without a wildcard.
    fn kind(state: AccountState) -> K {
        match state {
            AccountState::Standing(Standing::Unverified) => K::U,
            AccountState::Standing(Standing::UnverifiedWaitlisted) => K::Uw,
            AccountState::Standing(Standing::VerifiedWaitlisted { .. }) => K::Vw,
            AccountState::Standing(Standing::Active { .. }) => K::A,
            AccountState::Suspended { prior, .. } => K::S(prior_kind(prior)),
        }
    }

    /// Proves the full transition table over every state kind and event kind.
    #[test]
    fn transition_table() {
        use AccountEventKind as E;
        use AccountTransitionError::{AlreadySuspended, NotSuspended, NotVerified, Suspended};
        type Outcome = Result<K, AccountTransitionError>;
        let table: &[(K, E, Outcome)] = &[
            (K::U, E::Verify, Ok(K::A)),
            (K::U, E::Release, Ok(K::U)),
            (K::U, E::Hold, Ok(K::Uw)),
            (K::U, E::Suspend, Ok(K::S(Prior::U))),
            (K::U, E::Reinstate, Err(NotSuspended)),
            (K::Uw, E::Verify, Ok(K::Vw)),
            (K::Uw, E::Release, Err(NotVerified)),
            (K::Uw, E::Hold, Ok(K::Uw)),
            (K::Uw, E::Suspend, Ok(K::S(Prior::Uw))),
            (K::Uw, E::Reinstate, Err(NotSuspended)),
            (K::Vw, E::Verify, Ok(K::Vw)),
            (K::Vw, E::Release, Ok(K::A)),
            (K::Vw, E::Hold, Ok(K::Vw)),
            (K::Vw, E::Suspend, Ok(K::S(Prior::Vw))),
            (K::Vw, E::Reinstate, Err(NotSuspended)),
            (K::A, E::Verify, Ok(K::A)),
            (K::A, E::Release, Ok(K::A)),
            (K::A, E::Hold, Ok(K::Vw)),
            (K::A, E::Suspend, Ok(K::S(Prior::A))),
            (K::A, E::Reinstate, Err(NotSuspended)),
            (K::S(Prior::U), E::Verify, Ok(K::S(Prior::A))),
            (K::S(Prior::Uw), E::Verify, Ok(K::S(Prior::Vw))),
            (K::S(Prior::Vw), E::Verify, Ok(K::S(Prior::Vw))),
            (K::S(Prior::A), E::Verify, Ok(K::S(Prior::A))),
            (K::S(Prior::U), E::Release, Err(Suspended)),
            (K::S(Prior::Uw), E::Release, Err(Suspended)),
            (K::S(Prior::Vw), E::Release, Err(Suspended)),
            (K::S(Prior::A), E::Release, Err(Suspended)),
            (K::S(Prior::U), E::Hold, Err(Suspended)),
            (K::S(Prior::Uw), E::Hold, Err(Suspended)),
            (K::S(Prior::Vw), E::Hold, Err(Suspended)),
            (K::S(Prior::A), E::Hold, Err(Suspended)),
            (K::S(Prior::U), E::Suspend, Err(AlreadySuspended)),
            (K::S(Prior::Uw), E::Suspend, Err(AlreadySuspended)),
            (K::S(Prior::Vw), E::Suspend, Err(AlreadySuspended)),
            (K::S(Prior::A), E::Suspend, Err(AlreadySuspended)),
            (K::S(Prior::U), E::Reinstate, Ok(K::U)),
            (K::S(Prior::Uw), E::Reinstate, Ok(K::Uw)),
            (K::S(Prior::Vw), E::Reinstate, Ok(K::Vw)),
            (K::S(Prior::A), E::Reinstate, Ok(K::A)),
        ];

        let mut covered = BTreeSet::new();
        for state in states() {
            for event in events() {
                let expected = table
                    .iter()
                    .find(|(k, e, _)| *k == kind(state) && *e == event.kind())
                    .map(|(_, _, outcome)| *outcome)
                    .unwrap_or_else(|| panic!("no row for {state:?} {event:?}"));
                let actual = transition(state, event).map(kind);
                assert_eq!(actual, expected, "{state:?} on {event:?}");
                covered.insert((kind(state), format!("{:?}", event.kind())));
            }
        }
        assert_eq!(covered.len(), table.len(), "table has unreachable rows");
    }

    /// Proves the data that each transition keeps and sets.
    #[test]
    fn transitions_keep_their_data() {
        let active = AccountState::Standing(Standing::Active { verified_at: at(1) });
        assert_eq!(
            transition(active, AccountEvent::Verify { at: at(9) }),
            Ok(active),
            "a second verification keeps the first time"
        );
        let suspended = transition(active, AccountEvent::Suspend { at: at(5) }).expect("suspend");
        assert_eq!(
            suspended,
            AccountState::Suspended {
                suspended_at: at(5),
                prior: Standing::Active { verified_at: at(1) },
            }
        );
        assert_eq!(transition(suspended, AccountEvent::Reinstate), Ok(active));
        let unverified = AccountState::Standing(Standing::Unverified);
        assert_eq!(
            transition(unverified, AccountEvent::Verify { at: at(7) }),
            Ok(AccountState::Standing(Standing::Active {
                verified_at: at(7)
            }))
        );
    }

    /// Proves each state round-trips through its storage columns.
    #[test]
    fn columns_round_trip() {
        for state in states() {
            let columns = state.columns();
            let suspended_from = columns.suspended_from.map(AccountStateKind::as_str);
            let folded = AccountState::from_columns(
                columns.state.as_str(),
                columns.verified_at,
                columns.suspended_at,
                suspended_from,
            )
            .expect("fold columns");
            assert_eq!(folded, state);
        }
    }

    /// Stored account columns: state, verified, suspended, and prior state.
    type Columns<'a> = (
        &'a str,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        Option<&'a str>,
    );

    /// Proves the fold refuses column sets that no state produces.
    #[test]
    fn fold_refuses_inconsistent_columns() {
        let cases: [Columns<'_>; 7] = [
            ("waitlisted", None, None, None),
            ("active", None, None, None),
            ("unverified", Some(at(1)), None, None),
            ("suspended", None, None, Some("unverified")),
            ("suspended", None, Some(at(1)), None),
            ("suspended", None, Some(at(1)), Some("suspended")),
            ("active", Some(at(1)), Some(at(2)), None),
        ];
        for (state, verified_at, suspended_at, from) in cases {
            assert!(
                AccountState::from_columns(state, verified_at, suspended_at, from).is_err(),
                "{state} {verified_at:?} {suspended_at:?} {from:?}"
            );
        }
    }

    /// Proves the reason reported for each inactive state.
    #[test]
    fn inactive_states() {
        let cases = [
            (Standing::Unverified, Some(InactiveState::Unverified)),
            (
                Standing::UnverifiedWaitlisted,
                Some(InactiveState::Waitlisted),
            ),
            (
                Standing::VerifiedWaitlisted { verified_at: at(1) },
                Some(InactiveState::Waitlisted),
            ),
            (Standing::Active { verified_at: at(1) }, None),
        ];
        for (standing, expected) in cases {
            assert_eq!(AccountState::Standing(standing).inactive_state(), expected);
            assert_eq!(
                AccountState::Suspended {
                    suspended_at: at(2),
                    prior: standing,
                }
                .inactive_state(),
                Some(InactiveState::Suspended)
            );
        }
    }

    /// Independent reference model: the two holds, and a suspension flag
    /// with the holds kept beside it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Model {
        verified: Option<DateTime<Utc>>,
        waitlisted: bool,
        suspended: Option<DateTime<Utc>>,
    }

    impl Model {
        /// Apply an event to the model.
        fn apply(self, event: AccountEvent) -> Result<Self, AccountTransitionError> {
            let mut next = self;
            match (event, self.suspended) {
                (AccountEvent::Verify { at }, _) => {
                    next.verified = self.verified.or(Some(at));
                }
                (AccountEvent::Release | AccountEvent::Hold, Some(_)) => {
                    return Err(AccountTransitionError::Suspended);
                }
                (AccountEvent::Release, None) if self.waitlisted && self.verified.is_none() => {
                    return Err(AccountTransitionError::NotVerified);
                }
                (AccountEvent::Release, None) => next.waitlisted = false,
                (AccountEvent::Hold, None) => next.waitlisted = true,
                (AccountEvent::Suspend { .. }, Some(_)) => {
                    return Err(AccountTransitionError::AlreadySuspended);
                }
                (AccountEvent::Suspend { at }, None) => next.suspended = Some(at),
                (AccountEvent::Reinstate, None) => {
                    return Err(AccountTransitionError::NotSuspended);
                }
                (AccountEvent::Reinstate, Some(_)) => next.suspended = None,
            }
            Ok(next)
        }

        /// Return whether the model is active.
        fn is_active(self) -> bool {
            self.verified.is_some() && !self.waitlisted && self.suspended.is_none()
        }
    }

    /// Small deterministic generator for seeded sequences.
    struct SplitMix(u64);

    impl SplitMix {
        /// Return the next pseudo-random value.
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    /// Proves seeded event sequences against the reference model.
    #[test]
    fn seeded_sequences_match_reference_model() {
        for seed in 0..256 {
            let mut rng = SplitMix(seed);
            let waitlisted = rng.next() % 2 == 0;
            let mut state = AccountState::new_signup(waitlisted);
            let mut model = Model {
                verified: None,
                waitlisted,
                suspended: None,
            };
            for step in 0..64 {
                let time = at(i64::from(step) + 10);
                let event = match rng.next() % 5 {
                    0 => AccountEvent::Verify { at: time },
                    1 => AccountEvent::Release,
                    2 => AccountEvent::Hold,
                    3 => AccountEvent::Suspend { at: time },
                    _ => AccountEvent::Reinstate,
                };
                let expected = model.apply(event);
                let actual = transition(state, event);
                match (actual, expected) {
                    (Ok(next_state), Ok(next_model)) => {
                        state = next_state;
                        model = next_model;
                    }
                    (Err(actual), Err(expected)) => assert_eq!(actual, expected),
                    (actual, expected) => panic!(
                        "seed {seed} step {step}: {event:?} gave {actual:?}, model {expected:?}"
                    ),
                }
                assert_eq!(
                    state.verified_at(),
                    model.verified,
                    "seed {seed} step {step}"
                );
                assert_eq!(state.is_waitlisted(), model.waitlisted);
                assert_eq!(state.is_suspended(), model.suspended.is_some());
                assert_eq!(state.inactive_state().is_none(), model.is_active());
                if let AccountState::Suspended { suspended_at, .. } = state {
                    assert_eq!(Some(suspended_at), model.suspended);
                }
            }
        }
    }
}
