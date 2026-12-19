//! Transactional upgrades for Ankh and its products.

use serde_json::{Value, json};
use tokio_postgres::{Client, GenericClient, IsolationLevel, Transaction};

#[cfg(feature = "reports")]
use crate::reports;
use crate::{
    Error, Result,
    ledger::{Entry, Ledger, digest},
    schema_sql,
};

/// A reviewed topic in the product migration. The running service reads the
/// catalog.
#[derive(Debug, Clone, Copy)]
pub struct TopicSeed {
    /// Permanent topic key.
    pub key: &'static str,
    /// Initial display label.
    pub label: &'static str,
    /// Preserve a historical key without offering new subscriptions.
    pub retired: bool,
    /// Enroll accounts with no prior membership during the upgrade only.
    pub default: bool,
}

/// SQL owned by a product. All steps run on the runner's transaction.
#[derive(Clone, Copy)]
pub struct ProductSchema {
    /// Stable ledger key.
    pub name: &'static str,
    /// Version in the last release before the ledger.
    pub baseline: i32,
    /// Frozen DDL for an empty installation.
    pub install: &'static str,
    /// Capture comparisons and detach dependent objects.
    pub prepare: &'static str,
    /// Install new objects and check the converted data.
    pub upgrade: &'static str,
    /// Check product-specific invariants on every run.
    pub verify: &'static str,
    /// SQL grants. The runner replaces @runtime with a quoted role identifier.
    pub grants: &'static str,
    /// Predicate on the effective runtime privileges of the role in $1.
    pub verify_runtime: &'static str,
}

/// A reviewed transactional addition. Grants are part of the migration
/// checksum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expansion {
    /// Additive DDL only.
    pub sql: &'static str,
    /// Narrow grants with @runtime as the role placeholder.
    pub grants: &'static str,
    /// Structure predicate after the change.
    pub verify: &'static str,
    /// Predicate on the runtime role ($1) after the change.
    pub verify_runtime: &'static str,
}

/// Existing v6 SQL and the minimal runtime grants on its new tables.
const PROVIDERS: Expansion = Expansion {
    sql: include_str!("../sql/providers_v6.sql"),
    grants: "GRANT SELECT, UPDATE ON provider_controls TO @runtime;
             GRANT SELECT, INSERT, UPDATE, DELETE ON provider_flows, provider_invitations,
               recovery_codes, recovery_tickets, pending_recovery_codes, recovery_attempts TO @runtime;",
    verify: include_str!("../sql/verify_identity.sql"),
    verify_runtime: include_str!("../sql/verify_runtime.sql"),
};

/// Shared generation-control tables and the grants for the runtime role.
const QUIESCENCE: Expansion = Expansion {
    sql: include_str!("../sql/quiescence.sql"),
    grants: include_str!("../sql/quiescence_grants.sql"),
    verify: include_str!("../sql/quiescence_verify.sql"),
    verify_runtime: include_str!("../sql/quiescence_runtime.sql"),
};

/// Whether an optional component participates in verification or installation.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Support {
    /// Neither installed nor recognized.
    Absent,
    /// A recognized exact future history.
    Accept,
    /// Required after migration.
    Target,
}

/// The online path binds one predecessor and never converts a database.
#[derive(Clone)]
enum Mode {
    /// Apply the full migration, including conversion.
    Offline,
    /// Require this predecessor fingerprint.
    Online(String),
}

/// Keep the authorization for each appended step in execution order.
#[derive(Clone, Copy)]
enum Change {
    /// A reviewed online addition.
    Expand(Expansion),
    /// A standalone offline operation such as a removal.
    Offline(&'static str),
}

/// The exact module set expected by this binary.
#[derive(Clone)]
pub struct Migration<'a> {
    /// Initial and retired mail topics.
    topics: &'a [TopicSeed],
    /// Product steps to apply alongside identity.
    product: Option<ProductSchema>,
    /// Immutable SQL following the initial product conversion.
    upgrades: &'static [&'static str],
    /// Runtime role to grant after verification.
    role: Option<&'a str>,
    /// Pause workers on initial conversion.
    pause: bool,
    /// Include the optional report module.
    reports: bool,
    /// Deployment mode, offline by default.
    mode: Mode,
    /// Shared generation-control policy.
    quiescence: Support,
    /// Only constructed to check the exact pre-provider ledger under lock.
    provider_predecessor: bool,
    /// Reviewed additions after the frozen product history.
    appended: Vec<Change>,
    /// Next product expansion recognized only at runtime.
    accepted: Option<Change>,
}

/// Immutable statements in the order that the runner applies them.
const IDENTITY: &str = concat!(
    include_str!("../sql/identity_v5.sql"),
    "\n",
    include_str!("../sql/shared.sql"),
    "\n",
    include_str!("../sql/jobs.sql"),
    "\n",
    include_str!("../sql/actions.sql"),
    "\n",
    include_str!("../sql/list_indexes.sql"),
);

/// Remove policy columns only after products have verified their copies.
const FINISH: &str = "ALTER TABLE namespaces DROP COLUMN tier, DROP COLUMN gen,
    DROP COLUMN limits_override; DROP TABLE ankh_schema_version;";

/// The version and digest identify a migration even when no data needed
/// conversion.
#[derive(Debug, PartialEq, Eq)]
struct Step {
    /// Component that owns this migration.
    component: &'static str,
    /// Version after applying the step.
    version: i32,
    /// Digest of the immutable inputs.
    checksum: String,
    /// Only post-conversion steps can run against an existing ledger.
    upgrade: Option<&'static str>,
    /// Only explicitly reviewed steps may run online.
    expansion: Option<Expansion>,
}

impl Step {
    /// Bind narrow grants to the immutable SQL.
    fn expand(component: &'static str, version: i32, change: Expansion) -> Self {
        Self {
            upgrade: Some(change.sql),
            expansion: Some(change),
            ..Self::new(component, version, &[change.sql, change.grants])
        }
    }

    /// Project an executable step onto its persistent identity.
    fn entry(&self) -> Entry {
        Entry {
            component: self.component.into(),
            version: self.version,
            checksum: self.checksum.clone(),
        }
    }

    /// Build an immutable ledger entry for an appended migration.
    fn upgrade(component: &'static str, version: i32, sql: &'static str) -> Self {
        Self {
            upgrade: Some(sql),
            ..Self::new(component, version, &[sql])
        }
    }

    /// Frame each statement to prevent ambiguous concatenations.
    fn new(component: &'static str, version: i32, statements: &[&str]) -> Self {
        // SQL cannot contain a NUL byte.
        Self {
            component,
            version,
            upgrade: None,
            expansion: None,
            checksum: crate::hash_secret(&statements.join("\0")),
        }
    }
}

impl<'a> Migration<'a> {
    /// Select only identity and the initial catalog.
    #[must_use]
    pub fn standalone(topics: &'a [TopicSeed]) -> Self {
        Self {
            topics,
            product: None,
            upgrades: &[],
            role: None,
            pause: false,
            reports: false,
            mode: Mode::Offline,
            quiescence: Support::Absent,
            provider_predecessor: false,
            appended: Vec::new(),
            accepted: None,
        }
    }

    /// Include generation controls as an Ankh migration.
    #[must_use]
    pub fn with_quiescence(mut self) -> Self {
        self.quiescence = Support::Target;
        self
    }

    /// Recognize generation controls without authorizing their installation.
    #[must_use]
    pub fn accept_quiescence(mut self) -> Self {
        self.quiescence = Support::Accept;
        self
    }

    /// Append a reviewed online product change to the target.
    #[must_use]
    pub fn expand(mut self, change: Expansion) -> Self {
        self.appended.push(Change::Expand(change));
        self
    }

    /// Also recognize this exact next change at runtime only.
    #[must_use]
    pub fn accept_expansion(mut self, change: Expansion) -> Self {
        self.accepted = Some(Change::Expand(change));
        self
    }

    /// Append an offline-only migration after the current target.
    /// For a removal, first retire readers of the object and its grants.
    #[must_use]
    pub fn offline_upgrade(mut self, sql: &'static str) -> Self {
        self.appended.push(Change::Offline(sql));
        self
    }

    /// Recognize a frozen offline successor without allowing this binary to
    /// apply it.
    #[must_use]
    pub fn accept_offline_upgrade(mut self, sql: &'static str) -> Self {
        self.accepted = Some(Change::Offline(sql));
        self
    }

    /// Require the approved predecessor under lock. An already committed
    /// target is verified under the same lock without replaying its SQL.
    #[must_use]
    pub fn online(mut self, predecessor: &str) -> Self {
        self.mode = Mode::Online(predecessor.into());
        self
    }

    /// Exact Ankh migration target, independent of runtime compatibility.
    #[must_use]
    pub fn identity_version(&self) -> i32 {
        if self.quiescence == Support::Target {
            7
        } else {
            crate::ANKH_SCHEMA_VERSION
        }
    }

    /// Whether this migration includes report storage.
    #[must_use]
    pub fn has_reports(&self) -> bool {
        self.reports
    }

    /// Include the product component.
    #[must_use]
    pub fn product(mut self, product: ProductSchema) -> Self {
        self.product = Some(product);
        self
    }

    /// Append product migrations in order, starting at the baseline plus two.
    /// Keep every released entry unchanged, including whitespace.
    #[must_use]
    pub fn product_upgrades(mut self, upgrades: &'static [&'static str]) -> Self {
        self.upgrades = upgrades;
        self
    }

    /// Install optional report storage.
    #[cfg(feature = "reports")]
    #[must_use]
    pub fn with_reports(mut self) -> Self {
        self.reports = true;
        self
    }

    /// Apply the runtime grants and optionally pause on first installation or
    /// upgrade.
    #[must_use]
    pub fn runtime(mut self, role: &'a str, pause: bool) -> Self {
        self.role = Some(role);
        self.pause = pause;
        self
    }

    /// Use one lock from discovery through the final comparison.
    pub async fn run(self, client: &mut Client) -> Result<()> {
        self.run_with(client, async |_| Ok(())).await
    }

    /// Apply and verify all grants in the migration transaction.
    async fn grant_runtime(&self, tx: &Transaction<'_>) -> Result<()> {
        if let Some(role) = self.role {
            grant_app_privileges(tx, role, self.reports).await?;
            if let Some(p) = self.product {
                tx.batch_execute(&p.grants.replace("@runtime", &quote_ident(role)))
                    .await?;
            }
            for change in self.changes() {
                apply_grants(tx, role, change).await?;
            }
            self.verify_role(tx.client(), role).await?;
        }
        Ok(())
    }

    /// Acquire the transaction lock before reading either side of a transition.
    async fn begin<'c>(&self, client: &'c mut Client) -> Result<Transaction<'c>> {
        let tx = client.transaction().await?;
        if matches!(self.mode, Mode::Online(_)) {
            tx.batch_execute("SET LOCAL lock_timeout='2s'; SET LOCAL statement_timeout='30s'")
                .await?;
        }
        tx.query_one(
            "SELECT pg_advisory_xact_lock(hashtext('ankh schema')::bigint)",
            &[],
        )
        .await?;
        tx.batch_execute("SET LOCAL search_path=public,pg_temp")
            .await?;
        Ok(tx)
    }

    /// Seed product lookup data before taking the migration snapshots.
    pub async fn run_with(
        self,
        client: &mut Client,
        prepare: impl AsyncFnOnce(&Client) -> Result<()>,
    ) -> Result<()> {
        let tx = self.begin(client).await?;
        let expected = self.steps()?;
        if let Mode::Online(before) = &self.mode {
            self.run_online(&tx, &expected, before).await?;
            return Ok(tx.commit().await?);
        }
        let installed = exists(&tx, "schema_migrations").await?;
        let pending = if installed {
            let (add_reports, pending) = self.check_ledger(tx.client(), &expected).await?;
            if add_reports {
                self.install_reports(&tx, false).await?;
                record(
                    &tx,
                    expected.iter().filter(|step| step.component == "pinpoint"),
                )
                .await?;
            }
            pending
        } else {
            self.convert(&tx, prepare).await?;
            tx.batch_execute(include_str!("../sql/ledger.sql")).await?;
            record(&tx, expected.iter().filter(|step| step.upgrade.is_none())).await?;
            expected
                .iter()
                .filter(|step| step.upgrade.is_some())
                .collect()
        };
        for step in &pending {
            tx.batch_execute(step.upgrade.expect("pending steps have upgrade SQL"))
                .await?;
        }
        record(&tx, pending.iter().copied()).await?;
        if self.pause && (!installed || !pending.is_empty()) {
            tx.execute("UPDATE worker_control SET paused=true WHERE id=1", &[])
                .await?;
        }
        self.verify(tx.client()).await?;
        require_target(tx.client(), &expected).await?;
        self.grant_runtime(&tx).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Require the exact modules, versions and checksums without installing
    /// missing components. A database error is distinct from a stale schema.
    pub async fn is_current(&self, client: &Client) -> Result<bool> {
        match self.check_ledger(client, &self.steps()?).await {
            Ok((false, pending)) if pending.is_empty() => {}
            Ok(_) | Err(Error::Migration(_)) => return Ok(false),
            Err(error) => return Err(error),
        }
        match self.verify(client).await {
            Ok(()) => Ok(true),
            Err(Error::Migration(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Check the connected role against the same policy used after grants.
    pub async fn check_runtime(&self, client: &Client) -> Result<()> {
        let role: String = client
            .query_one("SELECT current_user::text", &[])
            .await?
            .get(0);
        self.verify_role(client, &role).await
    }

    /// Check effective permissions, including those inherited from other roles.
    async fn verify_role(&self, client: &Client, role: &str) -> Result<()> {
        for policy in [
            Some(if self.provider_predecessor {
                include_str!("../sql/verify_runtime_v5.sql")
            } else {
                include_str!("../sql/verify_runtime.sql")
            }),
            Some(include_str!("../sql/verify_email_privileges.sql")),
            self.product.map(|p| p.verify_runtime),
        ]
        .into_iter()
        .flatten()
        .chain(self.changes().map(|c| c.verify_runtime))
        {
            if !client.query_one(policy, &[&role]).await?.get::<_, bool>(0) {
                return Err(Error::Migration("unsafe runtime privileges".into()));
            }
        }
        Ok(())
    }

    /// Check every enabled component before granting runtime access.
    async fn verify(&self, tx: &Client) -> Result<()> {
        for change in self.changes() {
            ensure(tx, change.verify, "expansion").await?;
        }
        verify_structure(tx).await?;
        if self.provider_predecessor {
            ensure(
                tx,
                include_str!("../sql/verify_identity_v5.sql"),
                "identity",
            )
            .await?;
        } else {
            check_identity(tx).await?;
        }
        if self.reports {
            ensure(tx, REPORT_STRUCTURE, "report storage").await?;
        }
        if let Some(p) = self.product {
            ensure(tx, p.verify, p.name).await?;
        }
        Ok(())
    }

    /// Keep both baselines in the history, including for a fresh installation.
    fn steps(&self) -> Result<Vec<Step>> {
        let mut steps = vec![
            Step::new(
                "ankh",
                4,
                &[
                    schema_sql(),
                    include_str!("../sql/email_v3.sql"),
                    include_str!("../sql/convert_email.sql"),
                    include_str!("../sql/backfill_email.sql"),
                ],
            ),
            Step::new(
                "ankh",
                5,
                &[include_str!("../sql/ledger.sql"), IDENTITY, FINISH],
            ),
        ];
        if !self.provider_predecessor {
            // Version 6 shipped with a SQL-only checksum. Preserve its identity.
            steps.push(Step {
                expansion: Some(PROVIDERS),
                ..Step::upgrade("ankh", 6, PROVIDERS.sql)
            });
        }
        if self.quiescence == Support::Target {
            steps.push(Step::expand("ankh", self.identity_version(), QUIESCENCE));
        }
        #[cfg(feature = "reports")]
        if self.reports {
            steps.push(Step::new("pinpoint", 1, &[reports::LEGACY_SCHEMA]));
            steps.push(Step::new(
                "pinpoint",
                reports::SCHEMA_VERSION,
                &[reports::RESET, reports::SCHEMA],
            ));
        }
        if let Some(p) = self.product {
            steps.push(Step::new(p.name, p.baseline, &[p.install]));
            let mut version = p
                .baseline
                .checked_add(1)
                .ok_or_else(|| Error::Migration("product version overflow".into()))?;
            steps.push(Step::new(p.name, version, &[p.prepare, p.upgrade]));
            for sql in self.upgrades {
                version = version
                    .checked_add(1)
                    .ok_or_else(|| Error::Migration("product version overflow".into()))?;
                steps.push(Step::upgrade(p.name, version, sql));
            }
            for change in &self.appended {
                version = next_version(version)?;
                steps.push(match change {
                    Change::Expand(expansion) => Step::expand(p.name, version, *expansion),
                    Change::Offline(sql) => Step::upgrade(p.name, version, sql),
                });
            }
        } else if !self.upgrades.is_empty() || !self.appended.is_empty() || self.accepted.is_some()
        {
            return Err(Error::Migration(
                "product upgrades require a product".into(),
            ));
        }
        if self
            .product
            .is_some_and(|p| matches!(p.name, "ankh" | "pinpoint" | "") || p.baseline <= 0)
        {
            return Err(Error::Migration("invalid product baseline".into()));
        }
        Ok(steps)
    }

    /// Each component can advance independently, but only by an unbroken
    /// suffix.
    async fn check_ledger<'s>(
        &self,
        tx: &Client,
        steps: &'s [Step],
    ) -> Result<(bool, Vec<&'s Step>)> {
        let mut missing: Vec<_> = steps.iter().collect();
        for row in tx
            .query(
                "SELECT component,version,checksum FROM schema_migrations",
                &[],
            )
            .await?
        {
            let name: &str = row.get(0);
            let version: i32 = row.get(1);
            let digest: &str = row.get(2);
            let Some(i) = missing
                .iter()
                .position(|s| s.component == name && s.version == version && s.checksum == digest)
            else {
                return Err(Error::Migration(format!(
                    "unknown or changed migration {name} {version}"
                )));
            };
            missing.remove(i);
        }
        let add_reports = self.reports
            && missing.iter().filter(|s| s.component == "pinpoint").count() == 2
            && !exists(tx, "bug_reports").await?
            && !exists(tx, "pinpoint_schema_version").await?;
        if add_reports {
            missing.retain(|s| s.component != "pinpoint");
        }
        for step in &missing {
            if step.upgrade.is_none()
                || steps.iter().any(|later| {
                    later.component == step.component
                        && later.version > step.version
                        && !missing.contains(&later)
                })
            {
                return Err(Error::Migration("incomplete migration ledger".into()));
            }
        }
        Ok((add_reports, missing))
    }

    /// New and existing installations share the same checked conversion.
    async fn convert(
        &self,
        tx: &Transaction<'_>,
        prepare: impl AsyncFnOnce(&Client) -> Result<()>,
    ) -> Result<()> {
        let fresh: bool = tx
            .query_one(
                "SELECT NOT EXISTS (SELECT FROM pg_tables WHERE schemaname='public')",
                &[],
            )
            .await?
            .get(0);
        let legacy_reports = exists(tx, "pinpoint_schema_version").await?;
        if fresh {
            tx.batch_execute(schema_sql()).await?;
            tx.execute(
                "INSERT INTO ankh_settings(id,waitlist_enabled) VALUES(1,$1)",
                &[&self.product.is_some()],
            )
            .await?;
            seed_topics(tx.client(), self.topics).await?;
            if let Some(p) = self.product {
                tx.batch_execute(p.install).await?;
            }
        } else {
            self.check_legacy(tx, legacy_reports).await?;
            upgrade_legacy(tx, self.topics).await?;
        }
        prepare(tx.client()).await?;
        verify_structure(tx).await?;
        ensure(
            tx,
            include_str!("../sql/legacy_check.sql"),
            "legacy identity",
        )
        .await?;
        if let Some(p) = self.product {
            tx.batch_execute(p.prepare).await?;
        }
        tx.batch_execute(IDENTITY).await?;
        if self.reports {
            self.install_reports(tx, legacy_reports).await?;
        }
        if let Some(p) = self.product {
            tx.batch_execute(p.upgrade).await?;
            tx.batch_execute("DROP TABLE schema_version").await?;
        }
        tx.batch_execute(FINISH).await?;
        Ok(())
    }

    /// Reject incompatible legacy module sets before changing any table.
    async fn check_legacy(&self, tx: &Transaction<'_>, legacy_reports: bool) -> Result<()> {
        if self.product.is_some() != exists(tx, "schema_version").await?
            || (legacy_reports && !self.reports)
            || (self.product.is_some() && !legacy_reports)
        {
            return Err(Error::Migration("unexpected legacy components".into()));
        }
        if let Some(p) = self.product {
            require_version(tx, "schema_version", p.baseline).await?;
        }
        if legacy_reports {
            require_version(tx, "pinpoint_schema_version", 1).await?;
        }
        Ok(())
    }

    /// An existing v2 installation can never enter this path.
    #[cfg(feature = "reports")]
    async fn install_reports(&self, tx: &Transaction<'_>, legacy: bool) -> Result<()> {
        if legacy {
            reports::verify_legacy(tx).await?;
            tx.batch_execute(reports::RESET).await?;
        }
        tx.batch_execute(reports::SCHEMA).await?;
        Ok(())
    }

    /// Reject an incompatible database even in a binary without the module.
    #[cfg(not(feature = "reports"))]
    async fn install_reports(&self, _: &Transaction<'_>, _: bool) -> Result<()> {
        Err(Error::Migration("reports unavailable".into()))
    }

    /// Enumerate policies for the selected target.
    fn changes(&self) -> impl Iterator<Item = Expansion> + '_ {
        (self.quiescence == Support::Target)
            .then_some(QUIESCENCE)
            .into_iter()
            .chain(self.appended.iter().filter_map(|change| match change {
                Change::Expand(expansion) => Some(*expansion),
                Change::Offline(_) => None,
            }))
    }

    /// Build the exact runtime contracts without changing migration authority.
    fn compatible(&self) -> impl Iterator<Item = Self> {
        let mut future = self.clone();
        let accept = future.quiescence == Support::Accept || future.accepted.is_some();
        if future.quiescence == Support::Accept {
            future.quiescence = Support::Target;
        }
        if let Some(change) = future.accepted.take() {
            future.appended.push(change);
        }
        [Some(self.clone()), accept.then_some(future)]
            .into_iter()
            .flatten()
    }

    /// Bind the runtime SQL predicates to their release.
    fn requirements(&self) -> Vec<String> {
        let mut predicates = vec![
            EMAIL_STRUCTURE,
            include_str!("../sql/verify_identity.sql"),
            include_str!("../sql/verify_runtime.sql"),
            include_str!("../sql/verify_email_privileges.sql"),
        ];
        if self.reports {
            predicates.push(REPORT_STRUCTURE);
        }
        if let Some(p) = self.product {
            predicates.extend([p.verify, p.verify_runtime]);
        }
        // The bridge retains its v5 predicates on the expanded ledger.
        predicates.extend([
            include_str!("../sql/verify_identity_v5.sql"),
            include_str!("../sql/verify_runtime_v5.sql"),
            // The expansion runner checks this bridge condition before commit.
            include_str!("../sql/bridge_v6.sql"),
        ]);
        for change in self.changes() {
            predicates.extend([change.verify, change.verify_runtime]);
        }
        predicates.into_iter().map(crate::hash_secret).collect()
    }

    /// Build a release contract without connecting to a database.
    pub fn descriptor(
        &self,
        revision: &str,
        ankh_revision: &str,
        protocols: Value,
        lifecycle: Value,
    ) -> Result<Value> {
        let product = self
            .product
            .ok_or_else(|| Error::Migration("release requires a product".into()))?;
        for rev in [revision, ankh_revision] {
            if rev.len() != 40
                || !rev
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return Err(Error::Migration(
                    "expected full lowercase Git revision".into(),
                ));
            }
        }
        if !protocols.is_object() || !lifecycle.is_object() {
            return Err(Error::Migration("invalid release capabilities".into()));
        }
        let steps = self.steps()?;
        let mut accepted = Vec::new();
        for runtime in self.compatible() {
            let ledger = target(&runtime.steps()?)?;
            accepted.push(json!({"fingerprint":ledger.fingerprint,"rows":ledger.rows,"requirements":runtime.requirements()}));
        }
        let mut declarations = Vec::new();
        for (index, step) in steps.iter().enumerate() {
            let predecessor = steps[..index]
                .iter()
                .rev()
                .find(|p| p.component == step.component)
                .map(|p| p.version);
            let operation = if step.expansion.is_some() {
                "expand"
            } else {
                "offline"
            };
            declarations.push(json!({
                "component":step.component, "version":step.version, "checksum":step.checksum,
                "predecessor":predecessor, "operation":operation
            }));
        }
        let mut descriptor = json!({
            "format":1,
            "product":product.name,
            "revision":revision,
            "ankh_revision":ankh_revision,
            "schema":{"target":target(&steps)?.rows,"accepted":accepted,"steps":declarations}
        });
        descriptor["protocols"] = protocols;
        descriptor["lifecycle"] = lifecycle;
        Ok(descriptor)
    }

    /// Read all installed rows, including unknown components, for operator
    /// inspection.
    pub async fn ledger(&self, client: &Client) -> Result<Value> {
        Ok(json!(Ledger::read(client).await?))
    }

    /// Require exact rows before checking the corresponding runtime policy.
    async fn verify_accepted(&self, client: &Client, role: bool) -> Result<()> {
        let installed = Ledger::read(client).await?;
        for runtime in self.compatible() {
            if target(&runtime.steps()?)? == installed {
                runtime.verify(client).await?;
                if role {
                    runtime.check_runtime(client).await?;
                }
                return Ok(());
            }
        }
        Err(Error::Migration(format!(
            "unrecognized ledger {}",
            installed.fingerprint
        )))
    }

    /// Check the connected role and schema inside a caller's repeatable-read
    /// snapshot.
    pub async fn verify_runtime_in(&self, client: &Client) -> Result<()> {
        self.verify_accepted(client, true).await
    }

    /// Check the schema without role checks in an embedded caller's
    /// transaction.
    pub async fn schema_ready(&self, client: &Client) -> Result<bool> {
        match self.verify_accepted(client, false).await {
            Ok(()) => Ok(true),
            Err(Error::Migration(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Require a compatible schema and effective permissions in one snapshot.
    pub async fn verify_runtime(&self, client: &mut Client) -> Result<()> {
        self.snapshot(client, true).await
    }

    /// Embedded development deployments can run with an owner connection.
    pub async fn verify_schema(&self, client: &mut Client) -> Result<()> {
        self.snapshot(client, false).await
    }

    /// Read the ledger and schema in a single transaction.
    async fn snapshot(&self, client: &mut Client, role: bool) -> Result<()> {
        let tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await?;
        tx.batch_execute("SET LOCAL search_path=public,pg_temp")
            .await?;
        self.verify_accepted(tx.client(), role).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Reconstruct only explicitly online suffixes, never conversion or legacy
    /// upgrades.
    fn predecessor(&self, before: &str) -> Result<Self> {
        // Never combine the provider expansion with another pending change.
        if self.quiescence != Support::Target && self.appended.is_empty() {
            let mut prior = self.clone();
            prior.provider_predecessor = true;
            if target(&prior.steps()?)?.fingerprint == before {
                return Ok(prior);
            }
        }
        for n in 0..=self.appended.len() {
            if self.appended[n..]
                .iter()
                .any(|change| matches!(change, Change::Offline(_)))
            {
                continue;
            }
            let mut prior = self.clone();
            prior.appended.truncate(n);
            if n < self.appended.len() && target(&prior.steps()?)?.fingerprint == before {
                return Ok(prior);
            }
            if prior.quiescence == Support::Target {
                prior.quiescence = Support::Absent;
                if target(&prior.steps()?)?.fingerprint == before {
                    return Ok(prior);
                }
            }
        }
        Err(Error::Migration("unapproved expansion predecessor".into()))
    }

    /// Allow retries after ambiguous commits. Validate both policies before
    /// commit.
    async fn run_online(
        &self,
        tx: &Transaction<'_>,
        expected: &[Step],
        before: &str,
    ) -> Result<()> {
        let Some(role) = self.role.filter(|_| !self.pause && digest(before)) else {
            return Err(Error::Migration(
                "online migration requires runtime, predecessor and active workers".into(),
            ));
        };
        let prior = self.predecessor(before)?;
        let client = tx.client();
        tx.batch_execute("LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE")
            .await?;
        // Workers take the same shared lock. A pause cannot race the expansion.
        ensure(
            client,
            "SELECT NOT paused FROM worker_control WHERE id=1 FOR SHARE",
            "active workers",
        )
        .await?;
        let installed = Ledger::read(client).await?;
        if installed == target(&prior.steps()?)? {
            prior.verify(client).await?;
            prior.verify_role(client, role).await?;
            let (reports, pending) = self.check_ledger(client, expected).await?;
            if reports || pending.is_empty() {
                return Err(Error::Migration("invalid online component change".into()));
            }
            for step in &pending {
                let change = step
                    .expansion
                    .ok_or_else(|| Error::Migration("offline step".into()))?;
                tx.batch_execute(change.sql).await?;
                apply_grants(tx, role, change).await?;
            }
            record(tx, pending).await?;
        }
        require_target(client, expected).await?;
        if prior.provider_predecessor {
            ensure(
                client,
                include_str!("../sql/bridge_v6.sql"),
                "inactive provider bridge",
            )
            .await?;
        }
        prior.verify(client).await?;
        prior.verify_role(client, role).await?;
        self.verify(client).await?;
        self.verify_role(client, role).await
    }
}

/// Record only the steps applied in this transaction.
async fn record<'a>(tx: &Transaction<'_>, steps: impl IntoIterator<Item = &'a Step>) -> Result<()> {
    for step in steps {
        tx.execute(
            "INSERT INTO schema_migrations(component,version,checksum) VALUES($1,$2,$3)",
            &[&step.component, &step.version, &step.checksum],
        )
        .await?;
    }
    Ok(())
}

/// Reject histories outside the PostgreSQL integer range.
fn next_version(current: i32) -> Result<i32> {
    current
        .checked_add(1)
        .ok_or_else(|| Error::Migration("product version overflow".into()))
}

/// Canonicalize the expected history independently of execution order.
fn target(steps: &[Step]) -> Result<Ledger> {
    Ledger::new(steps.iter().map(Step::entry).collect())
}

/// Detect an incomplete or modified ledger before commit.
async fn require_target(client: &Client, steps: &[Step]) -> Result<()> {
    if Ledger::read(client).await? != target(steps)? {
        return Err(Error::Migration("unexpected final ledger".into()));
    }
    Ok(())
}

/// Apply just the permissions introduced by one expansion.
async fn apply_grants(tx: &Transaction<'_>, role: &str, change: Expansion) -> Result<()> {
    tx.batch_execute(&change.grants.replace("@runtime", &quote_ident(role)))
        .await?;
    Ok(())
}

/// Return the recorded version for readiness checks and operator tools.
pub async fn component_version(client: &Client, name: &str) -> Result<Option<i32>> {
    Ok(client
        .query_one(
            "SELECT max(version) FROM schema_migrations WHERE component=$1",
            &[&name],
        )
        .await?
        .get(0))
}

/// Detect a legacy relation without creating any objects.
async fn exists(tx: &impl GenericClient, table: &str) -> Result<bool> {
    Ok(tx
        .query_one(
            "SELECT to_regclass('public.' || $1::text) IS NOT NULL",
            &[&table],
        )
        .await?
        .get(0))
}

/// Stop before conversions on an unrecognized version.
async fn require_version(tx: &Transaction<'_>, table: &str, version: i32) -> Result<()> {
    let found: Option<i32> = tx
        .query_one(&format!("SELECT max(version) FROM {table}"), &[])
        .await?
        .get(0);
    if found != Some(version) {
        return Err(Error::Migration(format!(
            "unexpected {table} version {found:?}"
        )));
    }
    Ok(())
}

/// Check the identity schema before accepting traffic.
pub async fn check_identity(client: &Client) -> Result<()> {
    ensure(
        client,
        include_str!("../sql/verify_identity.sql"),
        "identity",
    )
    .await
}

/// Verify a single predicate in the same snapshot as the migration.
async fn ensure(tx: &impl GenericClient, sql: &str, name: &str) -> Result<()> {
    if !tx.query_one(sql, &[]).await?.get::<_, bool>(0) {
        return Err(Error::Migration(format!("invalid {name} structure")));
    }
    Ok(())
}

/// Convert historical subscriptions before changing any user keys.
async fn upgrade_legacy(tx: &Transaction<'_>, topics: &[TopicSeed]) -> Result<()> {
    let version: Option<i32> = tx
        .query_one("SELECT max(version) FROM ankh_schema_version", &[])
        .await?
        .get(0);
    match version {
        Some(4) => return Ok(()),
        Some(2) => {
            tx.batch_execute(include_str!("../sql/email_v3.sql"))
                .await?;
        }
        Some(3) => {}
        _ => {
            return Err(Error::Migration(format!(
                "unexpected Ankh schema version {version:?}"
            )));
        }
    }
    convert_email(tx, topics).await
}

/// Product keys may never shadow the account notice topic.
async fn seed_topics(client: &Client, topics: &[TopicSeed]) -> Result<()> {
    for topic in topics {
        if topic.key == "users" || (topic.default && topic.retired) {
            return Err(Error::Migration(format!(
                "invalid product seed {}",
                topic.key
            )));
        }
        client.execute(
            "INSERT INTO email_topics (key,label,retired_at) VALUES ($1,$2,CASE WHEN $3 THEN now() END)",
            &[&topic.key,&topic.label,&topic.retired],
        ).await?;
    }
    Ok(())
}

/// Keep the shared DDL in the canonical schema so both paths install identical
/// objects.
async fn convert_email(tx: &Transaction<'_>, topics: &[TopicSeed]) -> Result<()> {
    tx.batch_execute("LOCK TABLE users, email_subscriptions, email_decisions, email_dispatch_control,
        email_releases, email_recipients, email_attempts, email_deleted_counts IN SHARE ROW EXCLUSIVE MODE").await?;
    for row in tx
        .query(
            "SELECT topic FROM email_subscriptions UNION SELECT topic FROM email_releases",
            &[],
        )
        .await?
    {
        let key: &str = row.get(0);
        if key == "users" || !topics.iter().any(|topic| topic.key == key) {
            return Err(Error::Migration(format!("unmapped historical topic {key}")));
        }
    }
    tx.batch_execute(include_str!("../sql/check_email_v3.sql"))
        .await?;
    let schema = schema_sql();
    let catalog = &schema[schema
        .find("-- Catalog installation.")
        .expect("catalog DDL")
        ..schema
            .find("CREATE TABLE IF NOT EXISTS email_subscriptions")
            .expect("subscription DDL")];
    tx.batch_execute(catalog).await?;
    seed_topics(tx.client(), topics).await?;
    tx.batch_execute(include_str!("../sql/convert_email.sql"))
        .await?;
    let trigger = &schema[schema
        .find("CREATE OR REPLACE FUNCTION email_check_attempt_target()")
        .expect("attempt trigger")..];
    tx.batch_execute(trigger).await?;
    if !tx
        .query_one(include_str!("../sql/verify_email_conversion.sql"), &[])
        .await?
        .get::<_, bool>(0)
    {
        return Err(Error::Migration(
            "email history changed during conversion".into(),
        ));
    }
    tx.batch_execute(
        "DROP TABLE email_decisions;
        ALTER TABLE email_subscriptions DROP CONSTRAINT email_subscriptions_id_user_id_topic_key",
    )
    .await?;
    for topic in topics.iter().filter(|t| t.default) {
        if !tx
            .query_one(include_str!("../sql/backfill_email.sql"), &[&topic.key])
            .await?
            .get::<_, bool>(0)
        {
            return Err(Error::Migration(
                "default subscription set differs from expected".into(),
            ));
        }
    }
    Ok(())
}

/// Structures required by the report module.
const REPORT_STRUCTURE: &str = "SELECT EXISTS (SELECT FROM pg_attribute WHERE attrelid='bug_report_parts'::regclass AND attname='content' AND atttypid='bytea'::regtype AND attnotnull)
                AND (SELECT count(*)=2 FROM pg_constraint WHERE contype='f' AND confdeltype='c' AND convalidated
                AND conrelid IN ('bug_reports'::regclass,'bug_report_parts'::regclass))";

/// Constraints and triggers required by email delivery.
const EMAIL_STRUCTURE: &str = "SELECT EXISTS (SELECT FROM email_topics WHERE key='users' AND label='All users' AND retired_at IS NULL)
            AND to_regclass('email_decisions') IS NULL
            AND to_regclass('email_release_account') IS NOT NULL
            AND to_regclass('email_recipient_account') IS NOT NULL
            AND (SELECT count(*)=3 FROM pg_constraint WHERE convalidated AND
                ((conrelid='email_subscriptions'::regclass AND conname='email_subscriptions_topic_fk')
                OR (conrelid='email_releases'::regclass AND conname='email_releases_topic_fk')
                OR (conrelid='email_recipients'::regclass AND conname='email_recipient_target')))
            AND EXISTS (SELECT FROM pg_trigger WHERE tgrelid='email_attempts'::regclass
                AND tgname='email_attempt_target' AND tgenabled IN ('O','A'))";

/// Reject a partial or damaged installation rather than repeating the seed on
/// retry.
async fn verify_structure(tx: &impl GenericClient) -> Result<()> {
    let valid: bool = tx.query_one(EMAIL_STRUCTURE, &[]).await?.get(0);
    if !valid {
        return Err(Error::Migration("incomplete email schema".into()));
    }
    Ok(())
}

/// Revoke historical defaults before granting access to named objects.
async fn grant_app_privileges(tx: &Transaction<'_>, role: &str, reports: bool) -> Result<()> {
    let app = quote_ident(role);
    let database: String = tx.query_one("SELECT current_database()", &[]).await?.get(0);
    tx.batch_execute(&format!(
        "GRANT CONNECT ON DATABASE {db} TO {app};
         GRANT USAGE ON SCHEMA public TO {app};
         REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {app};
         REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {app};
         ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM {app};
         ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM {app};
         GRANT SELECT ON schema_migrations, worker_control, account_standing, sysadmins TO {app};
         GRANT UPDATE (id) ON worker_control, account_standing TO {app}; GRANT UPDATE (last_login_at) ON sysadmins TO {app};
         GRANT SELECT, INSERT ON account_audit, email_topics, email_subscriptions, email_dispatch_control,
             email_releases, email_recipients, email_attempts, email_deleted_counts TO {app};
         GRANT SELECT, INSERT, UPDATE ON worker_jobs, mail_budget TO {app};
         GRANT SELECT, UPDATE ON provider_controls TO {app};
         GRANT SELECT, INSERT, UPDATE, DELETE ON provider_flows, provider_invitations,
             recovery_codes, recovery_tickets, pending_recovery_codes, recovery_attempts,
             ankh_settings, users, namespaces,
             password_credentials, external_identities, sessions, tokens, device_sessions,
             device_auth_grants, pending_actions, signup_answers, invites, sysadmin_tokens,
             organizations, org_members, org_invites TO {app};",db=quote_ident(&database))).await?;
    if reports {
        tx.batch_execute(&format!(
            "GRANT SELECT,INSERT,DELETE ON bug_reports,bug_report_parts TO {app};
            GRANT UPDATE(triage_changed_at,triage_state,triage_note) ON bug_reports TO {app}"
        ))
        .await?;
    }
    restrict_app_privileges(tx, role).await
}

/// Refuse to start a production process with the migration user's credentials.
pub async fn check_runtime(client: &Client) -> Result<()> {
    Migration::standalone(&[]).check_runtime(client).await
}

/// Protect versions, subscription history and frozen messages. Account
/// deletion removes dependent records through foreign keys.
async fn restrict_app_privileges(tx: &Transaction<'_>, role: &str) -> Result<()> {
    let app = quote_ident(role);
    tx.batch_execute(&format!(
        "REVOKE UPDATE, DELETE ON email_subscriptions, email_topics, email_dispatch_control,
            email_releases, email_recipients, email_attempts, email_deleted_counts FROM {app};
         GRANT UPDATE (label, changed_at, changed_by, retired_at) ON email_topics TO {app};
         GRANT UPDATE (ended_at, ended_via, ended_by) ON email_subscriptions TO {app};
         GRANT UPDATE (mode, revision, actor_id, changed_at, next_claim_at)
            ON email_dispatch_control TO {app};
         GRANT UPDATE (state, confirmed_by, confirmed_at, cancelled_by, cancelled_at)
            ON email_releases TO {app};
         GRANT UPDATE (state, reason) ON email_recipients TO {app};
         GRANT UPDATE (outcome, provider_id, error_code, resolved_by, resolved_at, evidence_ref,
            retry_requested, finished_at) ON email_attempts TO {app};
         GRANT UPDATE (total) ON email_deleted_counts TO {app};"
    ))
    .await?;
    Ok(())
}

/// Quote one PostgreSQL identifier.
fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    //! Standalone installations share the conversion with both products.

    use tokio::runtime::Builder;
    use tokio_postgres::{Client, error::SqlState};

    use super::{Migration, ProductSchema, TopicSeed, record};
    #[cfg(feature = "reports")]
    use crate::reports;
    use crate::{
        Result, jobs, schema_sql,
        test_support::{FreshDbConfig, default_postgres_port, with_empty_db, with_fresh_db},
    };

    const DEMO: ProductSchema = ProductSchema {
        name: "demo",
        baseline: 26,
        install: "CREATE TABLE schema_version(version integer); CREATE TABLE items(id integer PRIMARY KEY)",
        prepare: "",
        upgrade: "INSERT INTO items VALUES(1)",
        verify: "SELECT EXISTS(SELECT FROM items WHERE id=1)",
        grants: "",
        verify_runtime: "SELECT true",
    };

    const ADD_NOTE: super::Expansion = super::Expansion {
        sql: "ALTER TABLE items ADD COLUMN note text",
        grants: "GRANT UPDATE(note) ON items TO @runtime",
        verify: "SELECT EXISTS (SELECT FROM pg_attribute WHERE attrelid='items'::regclass AND attname='note' AND NOT attisdropped)",
        verify_runtime: "SELECT has_column_privilege($1::text,'items','note','UPDATE')",
    };

    fn base() -> Migration<'static> {
        Migration::standalone(&[]).product(ProductSchema{
            grants:"GRANT SELECT ON items TO @runtime",
            verify_runtime:"SELECT has_table_privilege($1::text,'items','SELECT') AND NOT has_column_privilege($1,'items','id','UPDATE')",
            ..DEMO
        })
    }

    #[test]
    fn provider_expansion_preserves_history_and_matches_only_v5() -> Result<()> {
        let candidate = base();
        let steps = candidate.steps()?;
        let step = &steps[2];
        assert_eq!(
            step.entry(),
            super::Step::upgrade("ankh", 6, super::PROVIDERS.sql).entry()
        );
        assert_eq!(step.expansion, Some(super::PROVIDERS));
        let mut prior = candidate.clone();
        prior.provider_predecessor = true;
        let before = super::target(&prior.steps()?)?.fingerprint;
        assert!(candidate.predecessor(&before)?.provider_predecessor);
        assert!(candidate.expand(ADD_NOTE).predecessor(&before).is_err());
        Ok(())
    }

    #[test]
    fn compatibility_descriptor_binds_grants_and_exact_target() -> Result<()> {
        let revision = "1".repeat(40);
        let descriptor = |m: Migration<'_>| {
            m.descriptor(
                &revision,
                &revision,
                serde_json::json!({}),
                serde_json::json!({}),
            )
        };
        let compatible = descriptor(base().accept_expansion(ADD_NOTE))?;
        let feature = descriptor(base().expand(ADD_NOTE))?;
        let revised = descriptor(base().expand(super::Expansion {
            grants: "",
            ..ADD_NOTE
        }))?;
        assert_eq!(
            compatible["schema"]["target"],
            descriptor(base())?["schema"]["target"]
        );
        assert_eq!(
            compatible["schema"]["accepted"][1],
            feature["schema"]["accepted"][0]
        );
        assert_ne!(feature["schema"]["target"], revised["schema"]["target"]);
        assert_eq!(feature["schema"]["steps"][3]["version"], 26);
        assert_eq!(feature["schema"]["steps"][5]["predecessor"], 27);
        assert_eq!(feature["schema"]["steps"][5]["operation"], "expand");
        assert!(
            base()
                .descriptor(
                    "short",
                    &revision,
                    serde_json::json!({}),
                    serde_json::json!({})
                )
                .is_err()
        );
        Ok(())
    }

    /// Connect again without reusing the pool or session state.
    async fn connect(database: &str) -> Result<Client> {
        let (client, connection) = tokio_postgres::Config::new()
            .host("localhost")
            .port(default_postgres_port())
            .dbname(database)
            .connect(tokio_postgres::NoTls)
            .await?;
        tokio::spawn(connection);
        Ok(client)
    }

    #[tokio::test]
    async fn interrupted_expansion_backfill_and_offline_cleanup() -> Result<()> {
        with_runtime(recover).await
    }

    async fn with_runtime(
        run: impl AsyncFnOnce(&mut Client, &str, &str) -> Result<()>,
    ) -> Result<()> {
        with_empty_db(
            FreshDbConfig::default(),
            |_| async { Ok(()) },
            |fresh| async move {
                let mut db = fresh.get().await?;
                let client = db.client_mut();
                let role = format!("recovery_{}", uuid::Uuid::new_v4().simple());
                client.batch_execute(&format!("CREATE ROLE {role}")).await?;
                let result = run(client, &role, fresh.database_name()).await;
                client
                    .batch_execute(&format!(
                        "RESET ROLE; DROP OWNED BY {role}; DROP ROLE {role}"
                    ))
                    .await?;
                result
            },
        )
        .await
    }

    /// Terminate the server connection on both sides of the commit boundary.
    /// Neither transaction produces a successful response to the final request.
    async fn lose_response(
        database: &str,
        migration: &Migration<'_>,
        before: &str,
        commit: bool,
    ) -> Result<()> {
        let mut connection = connect(database).await?;
        let tx = migration.begin(&mut connection).await?;
        migration
            .run_online(&tx, &migration.steps()?, before)
            .await?;
        let sql = if commit {
            "COMMIT; SELECT pg_terminate_backend(pg_backend_pid())"
        } else {
            "SELECT pg_terminate_backend(pg_backend_pid())"
        };
        let error = tx.batch_execute(sql).await.unwrap_err();
        assert!(
            error.is_closed() || error.code() == Some(&SqlState::ADMIN_SHUTDOWN),
            "{error:?}"
        );
        Ok(())
    }

    /// Each filled row is its own durable progress marker. Lock the selected
    /// rows so an older snapshot can never overwrite a concurrent edit.
    const BATCH: &str = "WITH batch AS (
        SELECT id FROM items WHERE note IS NULL ORDER BY id LIMIT 8 FOR UPDATE SKIP LOCKED
    ) UPDATE items SET note=legacy FROM batch WHERE items.id=batch.id AND note IS NULL";

    async fn backfill(database: &str, role: &str) -> Result<()> {
        let writer = connect(database).await?;
        writer.batch_execute(&format!("SET ROLE {role}")).await?;
        let mut mover = connect(database).await?;
        assert_eq!(mover.execute(BATCH, &[]).await?, 8);
        let tx = mover.transaction().await?;
        assert_eq!(tx.execute(BATCH, &[]).await?, 8);
        tx.batch_execute("SELECT pg_terminate_backend(pg_backend_pid())")
            .await
            .unwrap_err();
        drop(tx);
        let restart = connect(database).await?;
        assert_eq!(
            restart
                .query_one("SELECT count(note) FROM items", &[])
                .await?
                .get::<_, i64>(0),
            8
        );
        let writes = async {
            for id in 1..=64 {
                assert_eq!(
                    writer
                        .execute(
                            "UPDATE items SET note='edit-'||id, legacy='edit-'||id WHERE id=$1",
                            &[&id]
                        )
                        .await?,
                    1
                );
            }
            Ok::<(), crate::Error>(())
        };
        let batches = async {
            while restart.execute(BATCH, &[]).await? > 0 {}
            Ok::<(), crate::Error>(())
        };
        tokio::try_join!(writes, batches)?;
        assert_eq!(restart.execute(BATCH, &[]).await?, 0);
        assert!(restart.query_one("SELECT count(*)=128 AND bool_and(note IS NOT DISTINCT FROM legacy AND note IS NOT NULL)
            AND count(*) FILTER (WHERE note='edit-'||id)=64 FROM items",&[]).await?.get::<_,bool>(0));
        Ok(())
    }

    async fn recover(client: &mut Client, role: &str, database: &str) -> Result<()> {
        const LEGACY: &str = "ALTER TABLE items ADD COLUMN legacy text DEFAULT 'original'";
        let baseline = base().product_upgrades(&[LEGACY]);
        baseline.clone().runtime(role, false).run(client).await?;
        client
            .batch_execute(&format!(
                "INSERT INTO items(id) SELECT generate_series(2,128);
            GRANT UPDATE(legacy) ON items TO {role}"
            ))
            .await?;
        let before = super::Ledger::read(client).await?;
        let feature = baseline.clone().expand(ADD_NOTE);
        let online = feature
            .clone()
            .runtime(role, false)
            .online(&before.fingerprint);
        lose_response(database, &online, &before.fingerprint, false).await?;
        assert_eq!(super::Ledger::read(client).await?.rows, before.rows);
        baseline.verify_schema(client).await?;
        lose_response(database, &online, &before.fingerprint, true).await?;
        let committed = super::Ledger::read(client).await?;
        assert_ne!(committed.fingerprint, before.fingerprint);
        let mut restarted = connect(database).await?;
        online.run(&mut restarted).await?;
        assert_eq!(committed.rows, super::Ledger::read(client).await?.rows);
        backfill(database, role).await?;
        let rollback = rollback_write(client, role, database, baseline).await?;
        offline_cleanup(client, role, database, rollback, feature, &committed).await
    }

    async fn rollback_write(
        client: &Client,
        role: &str,
        database: &str,
        baseline: Migration<'_>,
    ) -> Result<Client> {
        let mut rollback = connect(database).await?;
        rollback.batch_execute(&format!("SET ROLE {role}")).await?;
        baseline
            .accept_expansion(ADD_NOTE)
            .verify_runtime(&mut rollback)
            .await?;
        assert_eq!(
            rollback
                .query_one("SELECT legacy FROM items WHERE id=1", &[])
                .await?
                .get::<_, String>(0),
            "edit-1"
        );
        rollback
            .execute("UPDATE items SET legacy='rollback' WHERE id=1", &[])
            .await?;
        // After rollback, reconcile the old writer's last edit before retiring
        // legacy.
        assert_eq!(
            client
                .execute(
                    "UPDATE items SET note=legacy WHERE note IS DISTINCT FROM legacy",
                    &[]
                )
                .await?,
            1
        );
        Ok(rollback)
    }

    /// Use the same frozen DDL for the cleanup bridge and the feature migrator.
    async fn offline_cleanup(
        client: &mut Client,
        role: &str,
        database: &str,
        mut rollback: Client,
        feature: Migration<'_>,
        committed: &super::Ledger,
    ) -> Result<()> {
        const REMOVE: &str = "ALTER TABLE items DROP COLUMN legacy";
        let bridge = feature.clone().accept_offline_upgrade(REMOVE);
        let cleanup = feature.clone().offline_upgrade(REMOVE);
        bridge.verify_runtime(&mut rollback).await?;
        assert!(
            cleanup
                .clone()
                .runtime(role, false)
                .online(&committed.fingerprint)
                .run(client)
                .await
                .is_err()
        );
        assert_eq!(committed.rows, super::Ledger::read(client).await?.rows);
        drop(rollback);
        cleanup.clone().runtime(role, false).run(client).await?;
        let mut reader = connect(database).await?;
        reader.batch_execute(&format!("SET ROLE {role}")).await?;
        assert!(feature.verify_runtime(&mut reader).await.is_err());
        bridge.verify_runtime(&mut reader).await?;
        cleanup.verify_runtime(&mut reader).await?;
        assert_eq!(
            reader
                .query_one("SELECT note FROM items WHERE id=1", &[])
                .await?
                .get::<_, String>(0),
            "rollback"
        );
        assert!(bridge.run(client).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn online_expansion_with_restricted_reader() -> Result<()> {
        with_runtime(exercise_online).await
    }

    async fn exercise_online(client: &mut Client, role: &str, database: &str) -> Result<()> {
        let mut peer = connect(database).await?;
        base().runtime(role, false).run(client).await?;
        let ledger = base().ledger(client).await?;
        let before = ledger["fingerprint"].as_str().unwrap();
        reject_unsafe_steps(client, role, before).await?;
        serialize_expansion(client, &mut peer, role, before).await?;
        verify_mixed_readers(client, &mut peer, role).await?;
        reject_permission_drift(client, &mut peer, role, before).await?;
        reject_history_drift(client, &mut peer, role).await
    }

    async fn reject_unsafe_steps(client: &mut Client, role: &str, before: &str) -> Result<()> {
        let ledger = base().ledger(client).await?;
        let feature = base().expand(ADD_NOTE);
        client.batch_execute(&format!("SET ROLE {role}")).await?;
        base()
            .accept_expansion(ADD_NOTE)
            .verify_runtime(client)
            .await?;
        assert!(feature.verify_runtime(client).await.is_err());
        client.batch_execute("RESET ROLE").await?;
        for bad in [
            super::Expansion {
                verify: "SELECT false",
                ..ADD_NOTE
            },
            super::Expansion {
                grants: "GRANT UPDATE ON items TO @runtime",
                ..ADD_NOTE
            },
        ] {
            assert!(
                base()
                    .expand(bad)
                    .runtime(role, false)
                    .online(before)
                    .run(client)
                    .await
                    .is_err()
            );
            assert_eq!(ledger, base().ledger(client).await?);
        }
        assert!(
            feature
                .runtime(role, false)
                .online(&"0".repeat(64))
                .run(client)
                .await
                .is_err()
        );
        Ok(())
    }

    async fn serialize_expansion(
        client: &mut Client,
        peer: &mut Client,
        role: &str,
        before: &str,
    ) -> Result<()> {
        let ledger = base().ledger(client).await?;
        let online = || base().expand(ADD_NOTE).runtime(role, false).online(before);
        client
            .batch_execute("UPDATE worker_control SET paused=true")
            .await?;
        assert!(online().run(client).await.is_err());
        assert!(
            client
                .query_one("SELECT paused FROM worker_control", &[])
                .await?
                .get::<_, bool>(0)
        );
        client
            .batch_execute("UPDATE worker_control SET paused=false")
            .await?;
        let lock = peer.transaction().await?;
        lock.batch_execute("LOCK TABLE items IN ACCESS SHARE MODE")
            .await?;
        let error = online().run(client).await.unwrap_err();
        assert!(
            matches!(error,crate::Error::Postgres(ref cause) if cause.code()==Some(&SqlState::LOCK_NOT_AVAILABLE)),
            "{error:?}"
        );
        lock.rollback().await?;
        assert_eq!(ledger, base().ledger(client).await?);
        let (first, second) = tokio::join!(online().run(client), online().run(peer));
        first?;
        second?;
        Ok(())
    }

    async fn verify_mixed_readers(
        client: &mut Client,
        peer: &mut Client,
        role: &str,
    ) -> Result<()> {
        let compatible = base().accept_expansion(ADD_NOTE);
        let feature = base().expand(ADD_NOTE);
        assert!(!compatible.is_current(client).await?);
        assert!(compatible.clone().run(client).await.is_err());
        assert!(feature.is_current(client).await?);
        client.batch_execute(&format!("SET ROLE {role}")).await?;
        compatible.verify_runtime(client).await?;
        feature.verify_runtime(client).await?;
        assert!(base().verify_runtime(client).await.is_err());
        client
            .batch_execute("UPDATE items SET note='candidate'; RESET ROLE")
            .await?;
        peer.batch_execute(&format!("SET ROLE {role}")).await?;
        compatible.verify_runtime(peer).await?;
        assert_eq!(
            peer.query_one("SELECT note FROM items", &[])
                .await?
                .get::<_, String>(0),
            "candidate"
        );
        Ok(())
    }

    async fn reject_permission_drift(
        client: &mut Client,
        peer: &mut Client,
        role: &str,
        before: &str,
    ) -> Result<()> {
        let compatible = base().accept_expansion(ADD_NOTE);
        let online = base().expand(ADD_NOTE).runtime(role, false).online(before);
        client
            .batch_execute(&format!("GRANT UPDATE(id) ON items TO {role}"))
            .await?;
        assert!(compatible.verify_runtime(peer).await.is_err());
        assert!(online.run(client).await.is_err());
        client
            .batch_execute(&format!("REVOKE UPDATE(id) ON items FROM {role}"))
            .await?;
        assert!(
            !client
                .query_one("SELECT paused FROM worker_control WHERE id=1", &[])
                .await?
                .get::<_, bool>(0)
        );
        Ok(())
    }

    async fn reject_history_drift(
        client: &mut Client,
        peer: &mut Client,
        role: &str,
    ) -> Result<()> {
        let feature = base().expand(ADD_NOTE);
        let expanded = base().ledger(client).await?;
        let after = expanded["fingerprint"].as_str().unwrap();
        feature
            .clone()
            .with_quiescence()
            .runtime(role, false)
            .online(after)
            .run(client)
            .await?;
        assert!(feature.verify_runtime(peer).await.is_err());
        let bridge = feature.accept_quiescence();
        bridge.verify_runtime(peer).await?;
        for sql in [
            "DELETE FROM schema_migrations WHERE version=26",
            "UPDATE schema_migrations SET version=999 WHERE version=26",
            "UPDATE schema_migrations SET checksum=repeat('0',64) WHERE version=26",
            "INSERT INTO schema_migrations VALUES('other',1,repeat('0',64))",
        ] {
            let tx = client.transaction().await?;
            tx.batch_execute(sql).await?;
            assert!(!bridge.schema_ready(tx.client()).await?);
            tx.rollback().await?;
        }
        Ok(())
    }

    const ADD_COLUMN: &str = "ALTER TABLE items ADD COLUMN active boolean DEFAULT false";
    const ACTIVATE: &str = "UPDATE items SET active=true WHERE id=1";

    fn product(sql: &'static [&'static str]) -> Migration<'static> {
        Migration::standalone(&[])
            .product(DEMO)
            .product_upgrades(sql)
    }

    #[tokio::test]
    async fn append_provider_schema_preserves_populated_v5() -> Result<()> {
        with_empty_db(
            FreshDbConfig::default(),
            |_| async { Ok(()) },
            |fresh| async move {
                let mut db = fresh.get().await?;
                let client = db.client_mut();
                let migration = product(&[ADD_COLUMN]);
                let tx = client.transaction().await?;
                migration.convert(&tx, async |_| Ok(())).await?;
                tx.batch_execute(include_str!("../sql/ledger.sql")).await?;
                tx.batch_execute(ADD_COLUMN).await?;
                let steps = migration.steps()?;
                let old: Vec<_> = steps
                    .into_iter()
                    .filter(|step| step.component != "ankh" || step.version <= 5)
                    .collect();
                record(&tx, &old).await?;
                tx.batch_execute(include_str!("../sql/provider_upgrade_fixture.sql"))
                    .await?;
                tx.commit().await?;

                assert!(!migration.is_current(client).await?);
                assert!(migration.run(client).await.is_err());
                let remove_duplicate = "DELETE FROM external_identities WHERE subject='second'";
                assert_eq!(client.execute(remove_duplicate, &[]).await?, 1);
                client
                    .batch_execute(include_str!("../sql/upgrade_snapshot.sql"))
                    .await?;

                let current = || product(&[ADD_COLUMN, "SELECT count(*) FROM provider_controls"]);
                current().run(client).await?;
                current().run(client).await?;
                assert!(current().is_current(client).await?);
                assert!(current().check_ledger(client, &old).await.is_err());
                let changed = "SELECT * FROM baseline WHERE name <> 'schema_migrations'
                    EXCEPT SELECT * FROM pg_temp.snapshot()";
                assert!(client.query(changed, &[]).await?.is_empty());

                client
                    .batch_execute(include_str!("../sql/provider_expiry_fixture.sql"))
                    .await?;
                assert_eq!(jobs::expire(client).await?, 6);
                assert_eq!(jobs::expire(client).await?, 0);
                assert_eq!(client.execute("DELETE FROM recovery_codes", &[]).await?, 1);
                Ok(())
            },
        )
        .await
    }

    #[tokio::test]
    async fn product_upgrades_require_an_intact_prefix() -> Result<()> {
        with_fresh_db(
            |_| async { Ok(()) },
            |fresh| async move {
                let mut db = fresh.get().await?;
                let client = db.client_mut();
                for installed in [true, false] {
                    client
                        .batch_execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
                        .await?;
                    let latest = || product(&[ADD_COLUMN, ACTIVATE]);
                    if installed {
                        product(&[]).run(client).await?;
                        assert!(!latest().is_current(client).await?);
                        let failing = product(&[ADD_COLUMN, "SELECT 1/0"]);
                        assert!(failing.run(client).await.is_err());
                        assert!(product(&[]).is_current(client).await?);
                        product(&[ADD_COLUMN]).run(client).await?;
                    }
                    latest().run(client).await?;
                    assert!(latest().is_current(client).await?);
                    assert!(
                        client
                            .query_one("SELECT active FROM items", &[])
                            .await?
                            .get::<_, bool>(0)
                    );
                    client.execute("UPDATE items SET active=false", &[]).await?;
                    latest().run(client).await?;
                    assert!(
                        !client
                            .query_one("SELECT active FROM items", &[])
                            .await?
                            .get::<_, bool>(0)
                    );
                    assert!(product(&[ADD_COLUMN]).run(client).await.is_err());
                    assert!(
                        product(&[ADD_COLUMN, "SELECT 1"])
                            .run(client)
                            .await
                            .is_err()
                    );
                    client
                        .execute(
                            "DELETE FROM schema_migrations WHERE component='demo' AND version=28",
                            &[],
                        )
                        .await?;
                    assert!(latest().run(client).await.is_err());
                }
                Ok(())
            },
        )
        .await
    }

    #[cfg(feature = "reports")]
    #[tokio::test]
    async fn legacy_product_applies_upgrades_after_conversion() -> Result<()> {
        with_fresh_db(
            |_| async { Ok(()) },
            |fresh| async move {
                let mut db = fresh.get().await?;
                let client = db.client_mut();
                client
                    .batch_execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
                    .await?;
                client.batch_execute(schema_sql()).await?;
                client.batch_execute(reports::LEGACY_SCHEMA).await?;
                client.batch_execute(DEMO.install).await?;
                client
                    .batch_execute(
                        "INSERT INTO ankh_settings(id) VALUES(1);
                 INSERT INTO schema_version VALUES(26);
                 INSERT INTO ankh_schema_version VALUES(4);
                 INSERT INTO pinpoint_schema_version VALUES(1)",
                    )
                    .await?;
                let latest = || product(&[ADD_COLUMN, ACTIVATE]).with_reports();
                latest().run(client).await?;
                assert!(latest().is_current(client).await?);
                assert!(
                    client
                        .query_one("SELECT active FROM items", &[])
                        .await?
                        .get::<_, bool>(0)
                );
                Ok(())
            },
        )
        .await
    }

    /// A product without any optional topics must not acquire one on retry.
    #[test]
    fn standalone_topics_are_seeded_only_at_installation() -> Result<()> {
        Builder::new_current_thread().enable_all().build().expect("runtime").block_on(
            with_fresh_db(|_| async { Ok(()) }, |fresh| async move {
                let mut db = fresh.get().await?;
                let client = db.client_mut();
                client.batch_execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public").await?;
                let topics = [TopicSeed {
                    key: "demo-news",
                    label: "Demo news",
                    retired: false,
                    default: false,
                }];
                for seed in [&topics[..0], &topics[..]] {
                    Migration::standalone(seed).run(client).await?;
                }
                assert_eq!(client.query_one("SELECT key FROM email_topics", &[]).await?.get::<_,String>(0), "users");
                let (identity, _) = schema_sql().split_once("-- Catalog installation.").expect("identity DDL");
                client.batch_execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public").await?;
                client.batch_execute(identity).await?;
                client.batch_execute(include_str!("../sql/email_v3.sql")).await?;
                client.batch_execute(
                    "INSERT INTO ankh_schema_version VALUES(3);
                     INSERT INTO ankh_settings(id) VALUES(1);
                     INSERT INTO email_dispatch_control(mode,revision,actor_id) VALUES('test',1,gen_random_uuid())"
                ).await?;
                assert!(Migration::standalone(&topics).run(client).await.is_err());
                client.batch_execute("UPDATE email_dispatch_control SET mode='off'").await?;
                Migration::standalone(&topics).run(client).await?;
                client.batch_execute(
                    "UPDATE email_topics SET label='Custom', retired_at=now() WHERE key='demo-news'"
                ).await?;
                assert!(client.batch_execute(
                    "UPDATE email_topics SET retired_at=NULL WHERE key='demo-news'"
                ).await.is_err());
                Migration::standalone(&topics).run(client).await?;
                let row = client.query_one(
                    "SELECT label,retired_at IS NOT NULL FROM email_topics WHERE key='demo-news'", &[]
                ).await?;
                assert_eq!(row.get::<_,String>(0), "Custom");
                assert!(row.get::<_,bool>(1));
                Ok(())
            })
        )
    }
}
