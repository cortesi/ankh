//! Product configuration and router assembly.

use std::{
    env::{self, VarError},
    sync::Arc,
};

use ankh_core::{DefaultAdapter, ProductAdapter, provider_adapter::Adapter};
#[cfg(feature = "reports")]
use ankh_db::reports::SCHEMA_VERSION as REPORT_SCHEMA_VERSION;
use ankh_db::{AnkhDbPool, Migration, jobs::Kind};
use ankh_types::{AdminCapabilities, PublicCapabilities};
use axum::{
    Extension, Json, Router,
    extract::Request,
    middleware::{self, Next},
    response::Response,
    routing::get,
};
use thiserror::Error;
use url::Url;
use uuid::Uuid;

#[cfg(feature = "reports")]
use crate::reports::BugReports;
use crate::{AnkhWebConfig, AnkhWebState, MailState, SysadminAuth, admin, api, jobs::Handler};

tokio::task_local! {
    pub(super) static REQUEST_ID: Uuid;
}

/// Return the current Ankh request ID. A direct call outside HTTP starts a new
/// operation.
#[must_use]
pub fn request_id() -> Uuid {
    REQUEST_ID
        .try_with(|id| *id)
        .unwrap_or_else(|_| Uuid::new_v4())
}

/// Start tracing only if the product router has not already assigned an ID.
async fn identify(request: Request, next: Next) -> Response {
    if REQUEST_ID.try_with(|_| ()).is_ok() {
        return next.run(request).await;
    }
    crate::trace_request(request, next).await
}

/// Public organization routes. Operators retain access to existing data in
/// every mode.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
pub enum Organizations {
    /// Members can manage organizations and issue invitations.
    #[default]
    Enabled,
    /// Outstanding invitations can be redeemed until they expire.
    AcceptOnly,
    /// No public organization routes.
    Disabled,
}

impl Organizations {
    /// Whether an invitation can be redeemed, including during signup.
    #[must_use]
    pub fn accepts_invites(self) -> bool {
        self != Self::Disabled
    }
}

/// An invalid product definition or incompatible database.
#[derive(Debug, Error)]
pub enum BuildError {
    /// A required setting is invalid.
    #[error("invalid Ankh setting: {0}")]
    Setting(&'static str),
    /// A product job has no handler.
    #[error("missing Ankh handler for {0:?}")]
    MissingHandler(Kind),
    /// Failed to load the Ankh schema.
    #[error(transparent)]
    Database(#[from] ankh_db::Error),
}

/// Product routers and the shared state for product extensions and shutdown.
pub struct Ankh {
    /// Mount these routes beside product handlers.
    pub router: Router,
    /// Install this state as an Axum extension on the assembled router.
    pub state: AnkhWebState,
}

impl Ankh {
    /// Start a product definition.
    pub fn builder(product: &'static str) -> AnkhBuilder {
        AnkhBuilder {
            product,
            development: false,
            providers: Vec::new(),
            provider_origin: None,
            migration: None,
            config: AnkhWebConfig::default(),
            adapter: Arc::new(DefaultAdapter),
            handlers: Vec::new(),
            required: Vec::new(),
            topics: Vec::new(),
            #[cfg(feature = "reports")]
            reports: None,
        }
    }
}

/// Shared configuration for public, operator and worker interfaces.
#[must_use]
pub struct AnkhBuilder {
    /// Provider names, client IDs and secrets awaiting origin validation.
    providers: Vec<(String, String, String)>,
    /// Expected origin from the product registration.
    provider_origin: Option<&'static str>,
    /// Product identifier shown to authenticated operators.
    product: &'static str,
    /// Allow a local origin and development database credentials.
    development: bool,
    /// Exact migration plan for a product deployment.
    migration: Option<Migration<'static>>,
    /// Account policy and web settings.
    config: AnkhWebConfig,
    /// Product operations that run in account transactions.
    adapter: Arc<dyn ProductAdapter>,
    /// Workers registered by the product.
    handlers: Vec<Arc<dyn Handler>>,
    /// Job kinds the adapter can enqueue.
    required: Vec<Kind>,
    /// Subscription keys available in email settings.
    topics: Vec<&'static str>,
    /// Optional submission and triage routes.
    #[cfg(feature = "reports")]
    reports: Option<BugReports>,
}

impl AnkhBuilder {
    /// Pin configured clients to the registered callback origin.
    pub fn provider_origin(mut self, expected: &'static str) -> Self {
        self.provider_origin = Some(expected);
        self
    }

    /// Register a confidential OAuth client for this product's public origin.
    pub fn provider(mut self, provider: &str, client_id: &str, client_secret: &str) -> Self {
        self.providers.push((
            provider.to_owned(),
            client_id.to_owned(),
            client_secret.to_owned(),
        ));
        self
    }

    /// Read optional product credentials, rejecting partial configurations.
    pub fn providers_from_env(mut self) -> Result<Self, BuildError> {
        for name in ["GOOGLE", "GITHUB"] {
            match (
                env::var(format!("ANKH_{name}_CLIENT_ID")),
                env::var(format!("ANKH_{name}_CLIENT_SECRET")),
            ) {
                (Err(VarError::NotPresent), Err(VarError::NotPresent)) => (),
                (Ok(id), Ok(secret)) => {
                    self = self.provider(&name.to_ascii_lowercase(), &id, &secret)
                }
                _ => return Err(BuildError::Setting("provider credentials")),
            }
        }
        Ok(self)
    }

    /// Permit a local HTTP origin and a database owned by the developer.
    /// Production enforces HTTPS and a restricted database role by default.
    pub fn development(mut self) -> Self {
        self.development = true;
        self
    }

    /// Verify the product ledger and runtime grants before accepting requests.
    pub fn migration(mut self, migration: Migration<'static>) -> Self {
        self.migration = Some(migration);
        self
    }

    /// Set the web and account policy.
    pub fn config(mut self, config: AnkhWebConfig) -> Self {
        self.config = config;
        self
    }

    /// Supply a transactional adapter and the kinds of work it can enqueue.
    pub fn adapter(mut self, adapter: impl ProductAdapter + 'static, required: &[Kind]) -> Self {
        self.adapter = Arc::new(adapter);
        self.required = required.to_vec();
        self
    }

    /// Register a product worker.
    pub fn job_handler(mut self, handler: impl Handler + 'static) -> Self {
        self.handlers.push(Arc::new(handler));
        self
    }

    /// Offer these topics in signed-in settings.
    pub fn topics(mut self, topics: &[&'static str]) -> Self {
        self.topics = topics.to_vec();
        self
    }

    /// Enable report submission and operator triage.
    #[cfg(feature = "reports")]
    pub fn bug_reports(mut self, reports: BugReports) -> Self {
        self.reports = Some(reports);
        self
    }

    /// Check the product and its schema before serving any request.
    pub async fn build(self, pool: AnkhDbPool, mail: MailState) -> Result<Ankh, BuildError> {
        self.validate(&pool, &mail)?;
        let mut state = AnkhWebState::configured(pool, mail, self.config, self.adapter);
        if !self.providers.is_empty()
            && self
                .provider_origin
                .is_some_and(|expected| expected != state.origin())
        {
            return Err(BuildError::Setting("provider origin"));
        }
        for (name, id, secret) in self.providers {
            if state.provider(&name).is_some() || id.trim().is_empty() || secret.trim().is_empty() {
                return Err(BuildError::Setting("provider credentials"));
            }
            let adapter = Adapter::new(&name, &id, &secret, state.origin())
                .map_err(|_| BuildError::Setting("provider client"))?;
            state.providers.push(adapter);
        }
        for handler in self.handlers {
            state = state.with_job_handler(handler);
        }
        for kind in self.required {
            if !state.has_job_handler(kind) {
                return Err(BuildError::MissingHandler(kind));
            }
        }
        #[cfg(feature = "reports")]
        let reports = self.reports.is_some();
        #[cfg(not(feature = "reports"))]
        let reports = false;
        {
            let db = state.db_pool().get().await?;
            if db.version().await? != Some(ankh_db::ANKH_SCHEMA_VERSION) {
                return Err(BuildError::Setting("identity schema"));
            }
            #[cfg(feature = "reports")]
            if reports
                && ankh_db::component_version(db.client(), "pinpoint").await?
                    != Some(REPORT_SCHEMA_VERSION)
            {
                return Err(BuildError::Setting("report schema"));
            }
            if let Some(migration) = self.migration {
                if !migration.is_current(db.client()).await? {
                    return Err(BuildError::Setting("product schema"));
                }
                if !self.development {
                    migration.check_runtime(db.client()).await?;
                }
            } else {
                ankh_db::check_identity(db.client()).await?;
                if !self.development {
                    ankh_db::check_runtime(db.client()).await?;
                }
            }
        }
        let controls = state
            .accounts()
            .provider_controls(None)
            .await
            .map_err(|_| BuildError::Setting("provider controls"))?;
        if controls
            .iter()
            .any(|c| (c.sign_in || c.link || c.signup) && state.provider(&c.provider).is_none())
        {
            return Err(BuildError::Setting("missing enabled provider client"));
        }
        let router = routes(&state, self.product, reports);
        #[cfg(feature = "reports")]
        let router = if let Some(module) = self.reports {
            router.merge(module.router())
        } else {
            router
        };
        let router = if self.topics.is_empty() {
            router
        } else {
            router.merge(api::email_settings_router_for_topics(&self.topics))
        };
        Ok(Ankh {
            router: router.route_layer(middleware::from_fn(identify)),
            state,
        })
    }

    /// Check settings that do not require a database connection.
    fn validate(&self, pool: &AnkhDbPool, mail: &MailState) -> Result<(), BuildError> {
        let branding = mail.branding();
        let base = mail.link_url("/");
        let origin = Url::parse(&base).map_err(|_| BuildError::Setting("public origin"))?;
        if !matches!(origin.scheme(), "http" | "https")
            || origin.origin().ascii_serialization() != base.trim_end_matches('/')
        {
            return Err(BuildError::Setting("public origin"));
        }
        if !self.development {
            if origin.scheme() != "https" || !self.config.cookie.secure {
                return Err(BuildError::Setting("production HTTPS and Secure cookie"));
            }
            if !pool.config().password_hashing.is_production() {
                return Err(BuildError::Setting("production password hashing"));
            }
        }
        if let Some(initial) = &pool.config().initial_topic
            && !self.topics.contains(&initial.as_str())
        {
            return Err(BuildError::Setting("missing initial email topic"));
        }
        if [
            self.product,
            &branding.app_name,
            &branding.sender,
            &branding.support_address,
        ]
        .iter()
        .any(|value| value.trim().is_empty())
        {
            return Err(BuildError::Setting("product branding"));
        }
        if self.config.cookie.session_cookie_name.is_empty()
            || !self
                .config
                .cookie
                .session_cookie_name
                .bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || b"_-.".contains(&ch))
        {
            return Err(BuildError::Setting("cookie name"));
        }
        if self.config.device_auth.session_limit == Some(0) {
            return Err(BuildError::Setting("device session limit"));
        }
        if let Some(question) = &self.config.signup_question
            && (question.key.trim().is_empty()
                || question.prompt.trim().is_empty()
                || question.limit == 0)
        {
            return Err(BuildError::Setting("signup question"));
        }
        Ok(())
    }
}

/// Mount the routes and capabilities selected by the product policy.
pub fn routes(state: &AnkhWebState, product: &str, reports: bool) -> Router {
    let config = state.config();
    let public = PublicCapabilities {
        organizations: config.organizations == Organizations::Enabled,
        org_invites: config.organizations.accepts_invites(),
        signup_question: config.signup_question.clone(),
        reports,
        closure_retention: config
            .closure_retention
            .clone()
            .filter(|text| !text.trim().is_empty()),
    };
    let operator = AdminCapabilities {
        organization_invites: public.organizations,
        product: product.to_owned(),
        reports,
        release: !config.product_release,
    };
    api::router(config)
        .route("/api/v1/auth/capabilities", get(public_options))
        .layer(Extension(public))
        .merge(
            admin::admin_router(config)
                .route("/admin/v1/capabilities", get(admin_options))
                .layer(Extension(operator)),
        )
}

/// Describe the account features available to visitors.
async fn public_options(
    Extension(options): Extension<PublicCapabilities>,
) -> Json<PublicCapabilities> {
    Json(options)
}

/// Describe the commands available to a signed-in operator.
async fn admin_options(
    _: SysadminAuth,
    Extension(options): Extension<AdminCapabilities>,
) -> Json<AdminCapabilities> {
    Json(options)
}

#[cfg(test)]
mod tests;
