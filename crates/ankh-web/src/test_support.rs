//! In-process web harness helpers for Ankh router tests.

use axum::{Extension, Router, middleware::from_fn};

use crate::{AnkhWebState, builder, trace_request};

/// In-process Ankh public router harness.
#[derive(Clone)]
pub struct TestAppHarness {
    /// Mounted router.
    router: Router,
    /// Shared web state used by the router.
    state: AnkhWebState,
}

impl TestAppHarness {
    /// Build a harness around a caller-supplied state object.
    #[must_use]
    pub fn new(state: AnkhWebState) -> Self {
        let router = builder::routes(&state, "test", false)
            .layer(Extension(state.clone()))
            .layer(from_fn(trace_request));
        Self { router, state }
    }

    /// Return the mounted router.
    pub fn router(&self) -> Router {
        self.router.clone()
    }

    /// Return the shared web state.
    #[must_use]
    pub fn state(&self) -> &AnkhWebState {
        &self.state
    }
}
