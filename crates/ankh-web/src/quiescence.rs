//! Process membership for products that installed the optional quiescence
//! schema. Start before activation. Keep the writer until all shutdown phases
//! complete.

use std::{sync::Arc, time::Duration};

use ankh_db::{Error, Result, quiescence};
use tokio::{
    task::JoinHandle,
    time::{sleep, timeout},
};
use uuid::Uuid;

use crate::AnkhWebState;

/// One registration per process lifetime. Dropping the handle leaves the
/// registration in the database so a crash cannot count as a clean exit.
#[must_use]
pub struct Writer {
    /// Retain the registration until local drain completes.
    member: Arc<Member>,
    /// Cancel the only observer before releasing membership.
    task: JoinHandle<()>,
}

/// The control observer and shutdown path share a process identity.
struct Member {
    /// HTTP and job admission gates.
    state: AnkhWebState,
    /// Never reuse this identity after a restart.
    id: Uuid,
    /// Product resource gate and idle check.
    product: Box<dyn Fn(bool) -> bool + Send + Sync>,
}

impl Writer {
    /// Register before starting product writes or activating the service.
    /// The callback applies the maintenance gate and returns true once product
    /// writes, signing and conflicting leases have drained. It must preserve
    /// independent restrictions such as provider cooldowns and local shutdown.
    pub async fn start(
        state: &AnkhWebState,
        product: impl Fn(bool) -> bool + Send + Sync + 'static,
    ) -> Result<Self> {
        state.set_quiesced(true);
        product(true);
        let member = Arc::new(Member {
            state: state.clone(),
            id: Uuid::new_v4(),
            product: Box::new(product),
        });
        let register = async {
            let mut db = state.db_pool().get().await?;
            quiescence::register(db.client_mut(), member.id).await
        };
        let current = match register.await {
            Ok(current) => current,
            Err(error) => {
                state.drain_updates().await;
                return Err(error);
            }
        };
        tracing::info!(writer=%member.id, generation=current.generation, "registered product writer");
        member.apply(current.paused);
        let task = tokio::spawn(member.clone().poll());
        Ok(Self { member, task })
    }

    /// Remove the registration only after irreversible local drain.
    pub async fn retire(mut self) -> Result<()> {
        self.task.abort();
        if let Err(error) = (&mut self.task).await
            && !error.is_cancelled()
        {
            tracing::warn!(%error, "writer observer failed before retirement");
        }
        if !self.member.state.drain_status().draining || !self.member.apply(true) {
            return Err(Error::PermissionDenied("writer still active".into()));
        }
        let mut db = self.member.state.db_pool().get().await?;
        quiescence::retire(db.client_mut(), self.member.id).await
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.task.abort();
        self.member.state.begin_drain();
        (self.member.product)(true);
    }
}

impl Member {
    /// Close the gates before sampling activity to avoid a late claim.
    fn apply(&self, paused: bool) -> bool {
        self.state.set_quiesced(paused);
        let status = self.state.drain_status();
        (self.product)(paused || status.draining) && status.idle()
    }

    /// Keep the last control state across transient connection failures.
    async fn poll(self: Arc<Self>) {
        let mut acknowledged = None;
        loop {
            match timeout(Duration::from_secs(5), self.refresh(&mut acknowledged)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    tracing::warn!(writer=%self.id, %error, "cannot refresh product controls")
                }
                Err(_) => tracing::warn!(writer=%self.id, "product control refresh timed out"),
            }
            sleep(Duration::from_secs(1)).await;
        }
    }

    /// Serialize observations so an old response cannot undo a newer pause.
    async fn refresh(&self, acknowledged: &mut Option<i64>) -> Result<()> {
        let mut db = self.state.db_pool().get().await?;
        let current = match quiescence::observe(db.client(), self.id).await {
            Err(error @ Error::PermissionDenied(_)) => {
                self.state.begin_drain();
                self.apply(true);
                return Err(error);
            }
            result => result?,
        };
        if self.apply(current.paused) && current.paused && *acknowledged != Some(current.generation)
        {
            quiescence::acknowledge(db.client_mut(), self.id, current.generation).await?;
            *acknowledged = Some(current.generation);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    use ankh_db::{Migration, Result, quiescence, test_support::with_fresh_db};
    use ankh_mail::{MailBranding, MailCatalog, PublicBaseUrl, RecordingMailer};
    use axum::Router;
    use tokio::net::TcpListener;
    use uuid::Uuid;

    use super::{Duration, Writer};
    use crate::{AnkhWebState, MailState};

    #[tokio::test]
    async fn startup_honors_pause_and_local_shutdown_preserves_it() -> Result<()> {
        with_fresh_db(
            |_| async { Ok(()) },
            |fresh| async move {
                let mut db = fresh.get().await?;
                let client = db.client_mut();
                Migration::standalone(&[])
                    .with_quiescence()
                    .run(client)
                    .await?;
                let operation = Uuid::new_v4();
                let paused = quiescence::pause(client, 0, operation).await?;
                drop(db);
                let branding = MailBranding::new(
                    "Ankh",
                    PublicBaseUrl::new("http://127.0.0.1:52700").unwrap(),
                    "no-reply@example.com",
                    "support@example.com",
                );
                let mail = MailState::new(RecordingMailer::new(), MailCatalog::default(), branding);
                let state = AnkhWebState::new(fresh.pool().clone(), mail);
                let idle = Arc::new(AtomicBool::new(false));
                let product = idle.clone();
                let writer = Writer::start(&state, move |closed| {
                    assert!(closed);
                    product.load(Ordering::SeqCst)
                })
                .await?;
                assert!(state.drain_status().quiesced);
                let mut acknowledged = None;
                writer.member.refresh(&mut acknowledged).await?;
                assert_eq!(
                    quiescence::status(fresh.get().await?.client())
                        .await?
                        .missing,
                    [writer.member.id]
                );
                idle.store(true, Ordering::SeqCst);
                writer.member.refresh(&mut acknowledged).await?;
                assert!(
                    quiescence::status(fresh.get().await?.client())
                        .await?
                        .missing
                        .is_empty()
                );
                // Deliberately omit activation. Even a failed serve must
                // remove an idle writer without undoing the durable pause.
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let error = crate::serve(
                    listener,
                    Router::new(),
                    state,
                    Duration::from_secs(5),
                    async { true },
                    Some(writer),
                )
                .await
                .unwrap_err();
                assert_eq!(error.to_string(), "activate before serving");
                let status = quiescence::status(fresh.get().await?.client()).await?;
                assert!(status.writers.is_empty());
                assert_eq!(status.control, paused);
                Ok(())
            },
        )
        .await
    }
}
