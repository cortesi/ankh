//! Transactional upgrades for Ankh and its products.

use serde_json::{Value, json};
use tokio_postgres::{Client, GenericClient, IsolationLevel, Transaction};

#[cfg(feature = "reports")]
use crate::reports;
use crate::{
    ANKH_SCHEMA_VERSION, Error, Result,
    ledger::{Entry, Ledger},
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
}

impl Step {
    /// Project an executable step onto its persistent identity.
    fn entry(&self) -> Entry {
        Entry {
            component: self.component.into(),
            version: self.version,
            checksum: self.checksum.clone(),
        }
    }

    /// Frame each statement to prevent ambiguous concatenations.
    fn new(component: &'static str, version: i32, statements: &[&str]) -> Self {
        // SQL cannot contain a NUL byte.
        Self {
            component,
            version,
            checksum: crate::hash_secret(&statements.join("\0")),
        }
    }
}

/// Canonicalize the expected history independently of execution order.
fn target(steps: &[Step]) -> Result<Ledger> {
    Ledger::new(steps.iter().map(Step::entry).collect())
}

impl<'a> Migration<'a> {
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
        predicates.into_iter().map(crate::hash_secret).collect()
    }

    /// This bridge never installs the provider schema. Its read-only
    /// runtime contract accepts only the exact unactivated expansion.
    fn expansion(&self) -> Result<Option<Ledger>> {
        if !self.product.is_some_and(|p| p.name == "verber") {
            return Ok(None);
        }
        let mut steps = self.steps()?;
        steps.push(Step::new(
            "ankh",
            6,
            &[include_str!("../sql/providers_v6.sql")],
        ));
        target(&steps).map(Some)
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
        let ledger = target(&steps)?;
        let mut accepted = vec![
            json!({"fingerprint":ledger.fingerprint,"rows":ledger.rows,"requirements":self.requirements()}),
        ];
        if let Some(next) = self.expansion()? {
            let mut requirements = self.requirements();
            requirements.push(crate::hash_secret(include_str!("../sql/bridge_v6.sql")));
            accepted.push(json!({"fingerprint":next.fingerprint,"rows":next.rows,"requirements":requirements}));
        }
        let mut declarations = Vec::new();
        for (index, step) in steps.iter().enumerate() {
            let predecessor = steps[..index]
                .iter()
                .rev()
                .find(|p| p.component == step.component)
                .map(|p| p.version);
            declarations.push(json!({
                "component":step.component, "version":step.version, "checksum":step.checksum,
                "predecessor":predecessor, "operation":"offline"
            }));
        }
        Ok(
            json!({"format":1,"product":product.name,"revision":revision,"ankh_revision":ankh_revision,
            "schema":{"target":target(&steps)?.rows,"accepted":accepted,"steps":declarations},"protocols":protocols,"lifecycle":lifecycle}),
        )
    }

    /// Read all installed rows, including unknown components, for operator
    /// inspection.
    pub async fn ledger(&self, client: &Client) -> Result<Value> {
        Ok(json!(Ledger::read(client).await?))
    }

    /// Require exact rows before checking the corresponding runtime policy.
    async fn verify_accepted(&self, client: &Client, role: bool) -> Result<()> {
        let installed = Ledger::read(client).await?;
        if self.expansion()?.as_ref() == Some(&installed) {
            ensure(
                client,
                include_str!("../sql/bridge_v6.sql"),
                "unactivated provider expansion",
            )
            .await?;
        } else if target(&self.steps()?)? != installed {
            return Err(Error::Migration(format!(
                "unrecognized ledger {}",
                installed.fingerprint
            )));
        }
        self.verify(client).await?;
        if role {
            self.check_runtime(client).await?;
        }
        Ok(())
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

    /// Whether the ledger covers the report module.
    #[must_use]
    pub fn has_reports(&self) -> bool {
        self.reports
    }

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
        }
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
            self.verify_role(tx.client(), role).await?;
        }
        Ok(())
    }

    /// Seed product lookup data before taking the migration snapshots.
    pub async fn run_with(
        self,
        client: &mut Client,
        prepare: impl AsyncFnOnce(&Client) -> Result<()>,
    ) -> Result<()> {
        let tx = client.transaction().await?;
        tx.query_one(
            "SELECT pg_advisory_xact_lock(hashtext('ankh schema')::bigint)",
            &[],
        )
        .await?;
        tx.batch_execute("SET LOCAL search_path=public,pg_temp")
            .await?;
        let expected = self.steps()?;
        let baseline = &expected[..expected.len() - self.upgrades.len()];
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
            record(&tx, baseline).await?;
            self.upgrades.len()
        };
        if pending > 0 {
            for sql in &self.upgrades[self.upgrades.len() - pending..] {
                tx.batch_execute(sql).await?;
            }
            let suffix = &expected[expected.len() - pending..];
            record(&tx, suffix).await?;
        }
        if self.pause && (!installed || pending > 0) {
            tx.execute("UPDATE worker_control SET paused=true WHERE id=1", &[])
                .await?;
        }
        self.verify(tx.client()).await?;
        self.grant_runtime(&tx).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Require the exact modules, versions and checksums without installing
    /// missing components. A database error is distinct from a stale schema.
    pub async fn is_current(&self, client: &Client) -> Result<bool> {
        match self.check_ledger(client, &self.steps()?).await {
            Ok((false, 0)) => {}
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
            Some(include_str!("../sql/verify_runtime.sql")),
            Some(include_str!("../sql/verify_email_privileges.sql")),
            self.product.map(|p| p.verify_runtime),
        ]
        .into_iter()
        .flatten()
        {
            if !client.query_one(policy, &[&role]).await?.get::<_, bool>(0) {
                return Err(Error::Migration("unsafe runtime privileges".into()));
            }
        }
        Ok(())
    }

    /// Check every enabled component before granting runtime access.
    async fn verify(&self, tx: &Client) -> Result<()> {
        verify_structure(tx).await?;
        check_identity(tx).await?;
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
                ANKH_SCHEMA_VERSION,
                &[include_str!("../sql/ledger.sql"), IDENTITY, FINISH],
            ),
        ];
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
                steps.push(Step::new(p.name, version, &[sql]));
            }
        } else if !self.upgrades.is_empty() {
            return Err(Error::Migration(
                "product upgrades require a product".into(),
            ));
        }
        Ok(steps)
    }

    /// Return whether reports need installation and the length of the pending
    /// product suffix.
    async fn check_ledger(&self, tx: &Client, steps: &[Step]) -> Result<(bool, usize)> {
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
        // Only an unbroken suffix can be new. Never repair missing historical
        // rows.
        let pending = missing.len();
        if pending <= self.upgrades.len()
            && missing
                .into_iter()
                .eq(steps[steps.len() - pending..].iter())
        {
            return Ok((add_reports, pending));
        }
        Err(Error::Migration("incomplete migration ledger".into()))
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
         GRANT SELECT, INSERT, UPDATE, DELETE ON ankh_settings, users, namespaces,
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

    use super::{Migration, ProductSchema, TopicSeed};
    #[cfg(feature = "reports")]
    use crate::reports;
    use crate::{Result, schema_sql, test_support::with_fresh_db};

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

    const ADD_COLUMN: &str = "ALTER TABLE items ADD COLUMN active boolean DEFAULT false";
    const ACTIVATE: &str = "UPDATE items SET active=true WHERE id=1";

    fn product(sql: &'static [&'static str]) -> Migration<'static> {
        Migration::standalone(&[])
            .product(DEMO)
            .product_upgrades(sql)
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
