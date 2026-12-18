//! Coordinate HTTP, schedulers and product resources under one stop deadline.

use std::{
    future::{Future, IntoFuture},
    io,
    net::SocketAddr,
    time::Duration,
};

use axum::{Router, middleware};
use tokio::{
    net::TcpListener,
    signal::unix::{Signal, SignalKind, signal},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use crate::{AnkhWebState, quiescence::Writer, track_request};

/// Serve an activated product. Poll the product drain future only once
/// shutdown begins. It must return true after releasing product leases.
/// A failed or timed-out drain leaves the durable registration in place.
pub async fn serve(
    listener: TcpListener,
    router: Router,
    state: AnkhWebState,
    deadline: Duration,
    product_drain: impl Future<Output = bool>,
    writer: Option<Writer>,
) -> io::Result<()> {
    let stop = CancellationToken::new();
    let router = router.layer(middleware::from_fn_with_state(state.clone(), track_request));
    let http = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(stop.clone().cancelled_owned())
    .into_future();
    tokio::pin!(http);
    // Setup failures must follow the same drain and retirement path.
    let result = match shutdown_signals(&state) {
        Ok((mut terminate, mut interrupt)) => {
            state.start_workers();
            tokio::select! {
                _ = terminate.recv() => None,
                _ = interrupt.recv() => None,
                () = state.shutdown.cancelled() => None,
                result = &mut http => Some(result),
            }
        }
        Err(error) => Some(Err(error)),
    };
    state.begin_drain();
    stop.cancel();
    let finish = async {
        let wait = async {
            match result {
                Some(done) => done,
                None => http.await,
            }
        };
        let (http, (), released) = tokio::join!(wait, state.drain_workers(), product_drain);
        if !released || !state.drain_status().idle() || state.drain_status().workers != 0 {
            return Err(io::Error::other("incomplete shutdown"));
        }
        if let Some(writer) = writer {
            writer.retire().await.map_err(io::Error::other)?;
        }
        http
    };
    let outcome = timeout(deadline, finish).await.unwrap_or_else(|_| {
        tracing::warn!(status = ?state.drain_status(), "shutdown deadline exceeded");
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "shutdown deadline exceeded",
        ))
    });
    state.close_private().await;
    outcome
}

/// Install both signal handlers before starting workers or accepting traffic.
fn shutdown_signals(state: &AnkhWebState) -> io::Result<(Signal, Signal)> {
    if !state.lifecycle.active() {
        return Err(io::Error::other("activate before serving"));
    }
    Ok((
        signal(SignalKind::terminate())?,
        signal(SignalKind::interrupt())?,
    ))
}
