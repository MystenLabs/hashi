// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Single-flight TTL cache for gRPC guardian info responses.

use std::future::Future;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::Instant;
use tonic::Status;

pub const INFO_TTL: Duration = Duration::from_secs(30);
/// Short enough to stay well within `verify_live`'s 60s freshness window while
/// collapsing floods of unauthenticated attestation requests.
pub const ATTESTED_INFO_TTL: Duration = Duration::from_secs(5);

pub type AttestedInfoCache = TtlCache<hashi_types::proto::GetAttestedGuardianInfoResponse>;

impl Default for AttestedInfoCache {
    fn default() -> Self {
        Self::new(ATTESTED_INFO_TTL)
    }
}

// The detached fetch has no caller deadline
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

struct Cached<T> {
    at: Instant,
    /// The generation when the fetch started.
    generation: u64,
    value: T,
}

pub struct TtlCache<T> {
    ttl: Duration,
    cached: Arc<Mutex<Option<Cached<T>>>>,
    generation: AtomicU64,
}

impl<T> TtlCache<T> {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            cached: Arc::new(Mutex::new(None)),
            generation: AtomicU64::new(0),
        }
    }

    /// Values fetched before this call are never served, even by a fetch still
    /// in flight.
    pub fn invalidate(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
    }
}

impl<T: Clone + Send + 'static> TtlCache<T> {
    /// The fetch holds the lock, so a burst shares one successful backend call.
    /// It runs detached with a fresh request: a caller can't cancel it or pass
    /// its deadline on. It gives up after `FETCH_TIMEOUT` instead.
    pub async fn get_or_fetch<Fut>(&self, fetch: Fut) -> Result<T, Status>
    where
        Fut: Future<Output = Result<T, Status>> + Send + 'static,
    {
        let mut cached = self.cached.clone().lock_owned().await;
        let generation = self.generation.load(Ordering::SeqCst);
        if let Some(entry) = cached
            .as_ref()
            .filter(|entry| entry.generation == generation && entry.at.elapsed() < self.ttl)
        {
            return Ok(entry.value.clone());
        }
        tokio::spawn(async move {
            let value = tokio::time::timeout(FETCH_TIMEOUT, fetch)
                .await
                .map_err(|_| Status::deadline_exceeded("guardian info fetch timed out"))??;
            *cached = Some(Cached {
                at: Instant::now(),
                generation,
                value: value.clone(),
            });
            Ok(value)
        })
        .await
        .expect("guardian info fetch task failed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    const TEST_TTL: Duration = Duration::from_secs(5);

    async fn fetch_ok(calls: Arc<AtomicUsize>, delay: Duration) -> Result<usize, Status> {
        let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
        tokio::time::sleep(delay).await;
        Ok(n)
    }

    #[tokio::test(start_paused = true)]
    async fn a_burst_shares_one_backend_call_per_ttl() {
        let cache = Arc::new(TtlCache::new(TEST_TTL));
        let calls = Arc::new(AtomicUsize::new(0));
        let delay = Duration::from_millis(100);

        let (a, b, c) = tokio::join!(
            cache.get_or_fetch(fetch_ok(calls.clone(), delay)),
            cache.get_or_fetch(fetch_ok(calls.clone(), delay)),
            cache.get_or_fetch(fetch_ok(calls.clone(), delay)),
        );
        assert_eq!((a.unwrap(), b.unwrap(), c.unwrap()), (1, 1, 1));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        tokio::time::advance(TEST_TTL).await;
        assert_eq!(
            cache
                .get_or_fetch(fetch_ok(calls.clone(), delay))
                .await
                .unwrap(),
            2
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn the_fetch_outlives_a_caller_that_gives_up() {
        let cache = Arc::new(TtlCache::new(TEST_TTL));
        let calls = Arc::new(AtomicUsize::new(0));
        let delay = Duration::from_millis(100);

        assert!(tokio::time::timeout(
            Duration::from_millis(10),
            cache.get_or_fetch(fetch_ok(calls.clone(), delay)),
        )
        .await
        .is_err());

        // The fetch still completes and fills the cache for the next caller.
        assert_eq!(
            cache
                .get_or_fetch(fetch_ok(calls.clone(), delay))
                .await
                .unwrap(),
            1
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn invalidate_discards_a_fetch_in_flight() {
        let cache = Arc::new(TtlCache::new(TEST_TTL));
        let calls = Arc::new(AtomicUsize::new(0));
        let delay = Duration::from_millis(100);

        let in_flight = tokio::spawn({
            let cache = cache.clone();
            let calls = calls.clone();
            async move { cache.get_or_fetch(fetch_ok(calls, delay)).await }
        });
        while calls.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        cache.invalidate();
        in_flight.await.unwrap().unwrap();

        assert_eq!(
            cache
                .get_or_fetch(fetch_ok(calls.clone(), delay))
                .await
                .unwrap(),
            2
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_hung_fetch_times_out_and_the_next_caller_recovers() {
        let cache = TtlCache::<usize>::new(TEST_TTL);
        let slow = async {
            tokio::time::sleep(FETCH_TIMEOUT * 2).await;
            Ok(0)
        };
        let err = cache.get_or_fetch(slow).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::DeadlineExceeded);
        assert_eq!(cache.get_or_fetch(async { Ok(1) }).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn errors_are_not_cached() {
        let cache = TtlCache::<usize>::new(TEST_TTL);
        let calls = Arc::new(AtomicUsize::new(0));
        let fetch_err = || {
            let calls = calls.clone();
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Err(Status::unavailable("backend down"))
            }
        };

        cache.get_or_fetch(fetch_err()).await.unwrap_err();
        cache.get_or_fetch(fetch_err()).await.unwrap_err();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
