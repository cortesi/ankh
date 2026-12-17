//! The triage state of a bug report. The module is pure: it does no I/O, and
//! reads no clock.

use std::{fmt, str::FromStr};

use thiserror::Error;

/// The triage state of a bug report.
///
/// # States
///
/// A bug report starts in [`TriageState::New`]. The owner triages it, and can
/// archive it in each state that is not archived. An archived bug report can be
/// reopened, and is then triaged again.
///
/// # Invariants
///
/// - [`transition`] is the only function that changes a state.
/// - A refused event leaves the stored state unchanged.
///
/// # Owner
///
/// The store applies each event in one transaction, under a lock of the row of
/// the bug report, so two concurrent events serialize.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TriageState {
    /// The owner has not read the bug report.
    New,
    /// The owner has read the bug report.
    Triaged,
    /// The owner has archived the bug report.
    Archived,
}

impl TriageState {
    /// Returns the name of the state in the store.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Triaged => "triaged",
            Self::Archived => "archived",
        }
    }
}

impl fmt::Display for TriageState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TriageState {
    type Err = UnknownTriageState;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "new" => Ok(Self::New),
            "triaged" => Ok(Self::Triaged),
            "archived" => Ok(Self::Archived),
            other => Err(UnknownTriageState(other.to_owned())),
        }
    }
}

/// A state name that is not a [`TriageState`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown triage state {0}")]
pub struct UnknownTriageState(pub String);

/// An event of the owner that changes the triage state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TriageEvent {
    /// The owner read a new bug report.
    Triage,
    /// The owner archived the bug report.
    Archive,
    /// The owner reopened an archived bug report.
    Reopen,
}

/// A refusal of a triage event. The state is unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TriageError {
    /// The bug report is not new, so it cannot be triaged.
    #[error("the bug report is {0}, not new")]
    NotNew(TriageState),
    /// The bug report is archived already.
    #[error("the bug report is archived already")]
    AlreadyArchived,
    /// The bug report is not archived, so it cannot be reopened.
    #[error("the bug report is {0}, not archived")]
    NotArchived(TriageState),
}

/// Applies a triage event to a state, and returns the next state.
pub const fn transition(
    state: TriageState,
    event: TriageEvent,
) -> Result<TriageState, TriageError> {
    match (state, event) {
        (TriageState::New, TriageEvent::Triage) => Ok(TriageState::Triaged),
        (TriageState::Triaged | TriageState::Archived, TriageEvent::Triage) => {
            Err(TriageError::NotNew(state))
        }
        (TriageState::New | TriageState::Triaged, TriageEvent::Archive) => {
            Ok(TriageState::Archived)
        }
        (TriageState::Archived, TriageEvent::Archive) => Err(TriageError::AlreadyArchived),
        (TriageState::Archived, TriageEvent::Reopen) => Ok(TriageState::Triaged),
        (TriageState::New | TriageState::Triaged, TriageEvent::Reopen) => {
            Err(TriageError::NotArchived(state))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each state, in table order.
    const STATES: [TriageState; 3] = [
        TriageState::New,
        TriageState::Triaged,
        TriageState::Archived,
    ];

    /// Each event, in table order.
    const EVENTS: [TriageEvent; 3] = [
        TriageEvent::Triage,
        TriageEvent::Archive,
        TriageEvent::Reopen,
    ];

    /// The kind of a state, matched without a wildcard so that a new state
    /// fails the build of this test.
    const fn kind(state: TriageState) -> usize {
        match state {
            TriageState::New => 0,
            TriageState::Triaged => 1,
            TriageState::Archived => 2,
        }
    }

    /// The transition table: one row for each state in [`STATES`] order, one
    /// cell for each event in [`EVENTS`] order.
    ///
    /// The columns: Triage, Archive, Reopen. An upper-case code is the next
    /// state, and a lower-case code is a refusal.
    const TABLE: [(TriageState, &str); 3] = [
        (TriageState::New, "T A n"),
        (TriageState::Triaged, "t A n"),
        (TriageState::Archived, "t a T"),
    ];

    /// Decodes one cell of [`TABLE`] for a state.
    fn outcome(state: TriageState, code: &str) -> Result<TriageState, TriageError> {
        match code {
            "N" => Ok(TriageState::New),
            "T" => Ok(TriageState::Triaged),
            "A" => Ok(TriageState::Archived),
            "t" => Err(TriageError::NotNew(state)),
            "a" => Err(TriageError::AlreadyArchived),
            "n" => Err(TriageError::NotArchived(state)),
            _ => panic!("unknown table code {code}"),
        }
    }

    #[test]
    fn transition_table() {
        assert_eq!(TABLE.map(|(state, _)| state), STATES);
        for (index, (state, row)) in TABLE.into_iter().enumerate() {
            assert_eq!(kind(state), index);
            let cells: Vec<&str> = row.split_whitespace().collect();
            assert_eq!(cells.len(), EVENTS.len(), "row {state:?}");
            for (event, code) in EVENTS.into_iter().zip(cells) {
                assert_eq!(
                    transition(state, event),
                    outcome(state, code),
                    "{state:?} on {event:?}"
                );
            }
        }
    }

    #[test]
    fn state_names_round_trip() {
        for state in STATES {
            assert_eq!(state.as_str().parse::<TriageState>(), Ok(state));
        }
        assert_eq!(
            "open".parse::<TriageState>(),
            Err(UnknownTriageState("open".into()))
        );
    }
}
