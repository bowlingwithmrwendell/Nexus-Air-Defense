//! CORE-3 (ADR-017): the ACTIVE lease. Only its holder writes core state.
//!
//! One key, `active`, in a three-replica JetStream key-value bucket on the same cluster as
//! the state stream. A claim is a compare-and-set on the revision the claimant last read,
//! so two cores can never both be confirmed as holder from the same revision. The holder
//! watches the key and stops writing the moment it changes to someone else.

use std::time::Duration;

use nexus_bus::async_nats::jetstream::{self, kv};

/// The lease bucket.
pub const BUCKET: &str = "CORE_LEASE";
/// The one key.
pub const KEY: &str = "active";
/// How long a claim or release waits for the majority before it counts as unresolved.
pub const LEASE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claim {
    /// This core holds the lease at this revision.
    Confirmed { revision: u64 },
    /// Another core holds it.
    HeldBy(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseError {
    /// No majority answer in time (for example during a store election). Try again.
    Unresolved(String),
}

pub struct Lease {
    kv: kv::Store,
    js: jetstream::Context,
    /// The lease's own stream, for reads through its leader.
    stream: jetstream::stream::Stream,
}

impl Lease {
    pub async fn open(client: nexus_bus::async_nats::Client) -> Result<Lease, String> {
        let js = jetstream::new(client);
        let kv = js
            .create_key_value(kv::Config {
                bucket: BUCKET.into(),
                history: 1,
                num_replicas: crate::REPLICAS,
                storage: jetstream::stream::StorageType::File,
                ..Default::default()
            })
            .await
            .map_err(|e| format!("CORE_LEASE_OPEN: {e}"))?;
        let stream = js
            .get_stream(format!("KV_{BUCKET}"))
            .await
            .map_err(|e| format!("CORE_LEASE_OPEN: {e}"))?;
        Ok(Lease { kv, js, stream })
    }

    /// Binds to the existing bucket without creating it (needs no stream-create rights and
    /// works while the meta leader is being elected).
    pub async fn open_existing(client: nexus_bus::async_nats::Client) -> Result<Lease, String> {
        let js = jetstream::new(client);
        let kv = js
            .get_key_value(BUCKET)
            .await
            .map_err(|e| format!("CORE_LEASE_OPEN: {e}"))?;
        let stream = js
            .get_stream(format!("KV_{BUCKET}"))
            .await
            .map_err(|e| format!("CORE_LEASE_OPEN: {e}"))?;
        Ok(Lease { kv, js, stream })
    }

    async fn timed<T, E: std::fmt::Display>(
        f: impl std::future::Future<Output = Result<T, E>>,
    ) -> Result<T, LeaseError> {
        match tokio::time::timeout(LEASE_TIMEOUT, f).await {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(LeaseError::Unresolved(e.to_string())),
            Err(_) => Err(LeaseError::Unresolved("no answer within 2 s".into())),
        }
    }

    /// The current holder and its revision (`None`: nobody, or released).
    ///
    /// Read through the stream's leader, never a follower: key-value reads may otherwise be
    /// answered by any replica, which can lag (a test saw a claim's loser read "nobody
    /// holds it" just after the winner's write).
    pub async fn holder(&self) -> Result<(Option<String>, u64), LeaseError> {
        use jetstream::stream::LastRawMessageErrorKind as K;
        let read = async {
            match self
                .stream
                .get_last_raw_message_by_subject(&format!("$KV.{BUCKET}.{KEY}"))
                .await
            {
                Ok(m) => {
                    let removed = m
                        .headers
                        .get("KV-Operation")
                        .is_some_and(|v| v.as_str() == "DEL" || v.as_str() == "PURGE");
                    let who = String::from_utf8_lossy(&m.payload).into_owned();
                    Ok(if removed || who.is_empty() {
                        (None, m.sequence)
                    } else {
                        (Some(who), m.sequence)
                    })
                }
                Err(e) if e.kind() == K::NoMessageFound => Ok((None, 0)),
                Err(e) => Err(e.to_string()),
            }
        };
        Self::timed(read).await
    }

    /// Claims the lease for `me`, taking it over only from the state this core last saw:
    /// `seen_revision` is the revision from [`Lease::holder`] when it judged the holder
    /// lost (0: the key never existed). If anything changed since, the claim fails and
    /// says who holds it, so a core can never take the lease from a holder it has not
    /// seen fail, and two cores claiming from the same revision cannot both win.
    pub async fn claim(&self, me: &str, seen_revision: u64) -> Result<Claim, LeaseError> {
        let r = if seen_revision == 0 {
            Self::timed(self.kv.create(KEY, me.to_owned().into_bytes().into())).await
        } else {
            Self::timed(
                self.kv
                    .update(KEY, me.to_owned().into_bytes().into(), seen_revision),
            )
            .await
        };
        match r {
            Ok(revision) => Ok(Claim::Confirmed { revision }),
            Err(LeaseError::Unresolved(why))
                if why.contains("wrong last") || why.contains("already exists") =>
            {
                // Refused because the lease moved on. The leader checks against writes it
                // has accepted but may not yet show to reads, so look again for a moment
                // until the write that beat this one appears.
                for _ in 0..10 {
                    match self.holder().await? {
                        (Some(h), revision) if h == me => return Ok(Claim::Confirmed { revision }),
                        (Some(h), _) => return Ok(Claim::HeldBy(h)),
                        (None, rev) if rev != seen_revision => {
                            return Err(LeaseError::Unresolved(
                                "the lease changed since it was read; read it again".into(),
                            ))
                        }
                        (None, _) => tokio::time::sleep(Duration::from_millis(50)).await,
                    }
                }
                Err(LeaseError::Unresolved(
                    "the lease changed since it was read; read it again".into(),
                ))
            }
            Err(e) => Err(e),
        }
    }

    /// Renews the lease held at `revision`, waiting at most `within`: keeps the lease's
    /// stream busy (so a lost store server shows at once, CORE-2) and fences the holder.
    /// `Ok(Ok(rev))`: still ours at `rev`. `Ok(Err(holder))`: someone else holds it now,
    /// stop writing. `Err`: no majority answer in time; try again.
    pub async fn renew(
        &self,
        me: &str,
        revision: u64,
        within: Duration,
    ) -> Result<Result<u64, Option<String>>, LeaseError> {
        let r = tokio::time::timeout(
            within,
            self.kv
                .update(KEY, me.to_owned().into_bytes().into(), revision),
        )
        .await;
        match r {
            Ok(Ok(rev)) => Ok(Ok(rev)),
            Ok(Err(e)) if e.to_string().contains("wrong last") => {
                let (h, rev) = self.holder().await?;
                if h.as_deref() == Some(me) {
                    Ok(Ok(rev))
                } else {
                    Ok(Err(h))
                }
            }
            Ok(Err(e)) => Err(LeaseError::Unresolved(e.to_string())),
            Err(_) => Err(LeaseError::Unresolved(
                "renewal not confirmed in time".into(),
            )),
        }
    }

    /// Consensus nodes of the lease's stream present and current (as `Store::observe`
    /// counts them); 0 if the stream cannot answer within `within`.
    pub async fn nodes_up(&self, within: Duration) -> usize {
        let ask = async {
            let mut st = self.js.get_stream(format!("KV_{BUCKET}")).await.ok()?;
            st.info().await.ok().map(|i| i.cluster.clone())
        };
        let cluster = match tokio::time::timeout(within, ask).await {
            Ok(Some(c)) => c,
            _ => return 0,
        };
        let Some(c) = cluster else { return 1 };
        if c.leader.is_none() {
            return 0;
        }
        1 + c
            .replicas
            .iter()
            .filter(|p| p.current && !p.offline)
            .count()
    }

    /// Releases the lease if `me` holds it (an orderly handover). Releasing a lease held
    /// by someone else does nothing.
    pub async fn release(&self, me: &str) -> Result<(), LeaseError> {
        let (holder, rev) = self.holder().await?;
        if holder.as_deref() != Some(me) {
            return Ok(());
        }
        match Self::timed(self.kv.update(KEY, Vec::new().into(), rev)).await {
            Ok(_) => Ok(()),
            Err(LeaseError::Unresolved(why)) if why.contains("wrong last") => Ok(()),
            Err(e) => Err(e),
        }
    }
}
