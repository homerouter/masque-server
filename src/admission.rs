//! Process-wide source admission for transport connections.
//!
//! One source may legitimately use several HTTP/2 and HTTP/3 connections, but
//! it must not be able to consume the entire process-wide connection budget.
//! The table is bounded by live admissions: every key owns at least one guard,
//! and every guard is released when its connection task or QUIC state drops.

use std::collections::{HashMap, hash_map::RandomState};
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

const SOURCE_BUCKETS: usize = 16;

#[repr(align(64))]
#[derive(Default)]
struct SourceBucket(Mutex<HashMap<IpAddr, usize>>);

struct Inner {
    max_per_ip: usize,
    // Source addresses are peer-controlled; use randomized hashing for
    // both the bucket selection and the maps inside the buckets.
    bucket_hash: RandomState,
    counts: [SourceBucket; SOURCE_BUCKETS],
}

impl Inner {
    fn bucket(&self, source: IpAddr) -> usize {
        self.bucket_hash.hash_one(source) as usize % SOURCE_BUCKETS
    }

    fn lock_bucket(&self, index: usize) -> std::sync::MutexGuard<'_, HashMap<IpAddr, usize>> {
        self.counts[index]
            .0
            .lock()
            .expect("source admissions poisoned")
    }

    fn increment(&self, counts: &mut HashMap<IpAddr, usize>, source: IpAddr) -> bool {
        let count = counts.entry(source).or_default();
        if *count >= self.max_per_ip {
            return false;
        }
        *count += 1;
        true
    }
}

#[derive(Clone)]
pub(crate) struct SourceAdmissionLimiter {
    inner: Arc<Inner>,
}

impl SourceAdmissionLimiter {
    pub(crate) fn new(max_per_ip: usize) -> Self {
        debug_assert!(max_per_ip > 0);
        Self {
            inner: Arc::new(Inner {
                max_per_ip,
                bucket_hash: RandomState::new(),
                counts: std::array::from_fn(|_| SourceBucket::default()),
            }),
        }
    }

    pub(crate) fn try_acquire(&self, source: IpAddr) -> Option<SourceAdmission> {
        let source = source.to_canonical();
        let mut counts = self.inner.lock_bucket(self.inner.bucket(source));
        if !self.inner.increment(&mut counts, source) {
            return None;
        }
        Some(SourceAdmission {
            source,
            inner: Arc::clone(&self.inner),
        })
    }
}

pub(crate) struct SourceAdmission {
    source: IpAddr,
    inner: Arc<Inner>,
}

impl SourceAdmission {
    pub(crate) fn source(&self) -> IpAddr {
        self.source
    }

    /// Move a live admission to a newly validated source address.
    ///
    /// QUIC can keep one transport connection alive while its peer address
    /// changes. Updating both counters while holding their locks prevents a
    /// migration from temporarily escaping the per-source bound, and leaves
    /// the original admission untouched when the destination source is full.
    pub(crate) fn try_rebind(&mut self, source: IpAddr) -> bool {
        let source = source.to_canonical();
        if source == self.source {
            return true;
        }

        let previous = self.inner.bucket(self.source);
        let next = self.inner.bucket(source);
        let mut first = self.inner.lock_bucket(previous.min(next));
        if previous == next {
            if !self.inner.increment(&mut first, source) {
                return false;
            }
            decrement(&mut first, self.source);
        } else {
            // Opposite migrations must acquire both locks in the same order.
            let mut second = self.inner.lock_bucket(previous.max(next));
            let (old, new) = if previous < next {
                (&mut first, &mut second)
            } else {
                (&mut second, &mut first)
            };
            if !self.inner.increment(new, source) {
                return false;
            }
            decrement(old, self.source);
        }
        self.source = source;
        true
    }
}

impl Drop for SourceAdmission {
    fn drop(&mut self) {
        let mut counts = self.inner.lock_bucket(self.inner.bucket(self.source));
        decrement(&mut counts, self.source);
    }
}

fn decrement(counts: &mut HashMap<IpAddr, usize>, source: IpAddr) {
    let Some(count) = counts.get_mut(&source) else {
        debug_assert!(false, "live source admission has no counter");
        return;
    };
    *count -= 1;
    if *count == 0 {
        counts.remove(&source);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_source_is_bounded_and_release_restores_capacity() {
        let limiter = SourceAdmissionLimiter::new(2);
        let first = limiter.try_acquire("192.0.2.1".parse().unwrap()).unwrap();
        let second = limiter.try_acquire("192.0.2.1".parse().unwrap()).unwrap();
        assert!(limiter.try_acquire("192.0.2.1".parse().unwrap()).is_none());

        drop(first);
        assert!(limiter.try_acquire("192.0.2.1".parse().unwrap()).is_some());
        drop(second);
    }

    #[test]
    fn independent_sources_do_not_share_a_limit() {
        let limiter = SourceAdmissionLimiter::new(1);
        let _first = limiter.try_acquire("192.0.2.1".parse().unwrap()).unwrap();
        let _second = limiter.try_acquire("192.0.2.2".parse().unwrap()).unwrap();
    }

    #[test]
    fn ipv4_mapped_ipv6_uses_the_ipv4_counter() {
        let limiter = SourceAdmissionLimiter::new(1);
        let _first = limiter.try_acquire("192.0.2.1".parse().unwrap()).unwrap();
        let mapped = "::ffff:192.0.2.1".parse::<IpAddr>().unwrap();
        assert!(limiter.try_acquire(mapped).is_none());
    }

    #[test]
    fn live_admission_rebinds_atomically() {
        let limiter = SourceAdmissionLimiter::new(1);
        let mut admission = limiter.try_acquire("192.0.2.1".parse().unwrap()).unwrap();

        assert!(admission.try_rebind("192.0.2.2".parse().unwrap()));
        assert_eq!(admission.source(), "192.0.2.2".parse::<IpAddr>().unwrap());
        assert!(limiter.try_acquire("192.0.2.1".parse().unwrap()).is_some());
        assert!(limiter.try_acquire("192.0.2.2".parse().unwrap()).is_none());
    }

    #[test]
    fn rejected_rebind_keeps_the_original_admission() {
        let limiter = SourceAdmissionLimiter::new(1);
        let mut admission = limiter.try_acquire("192.0.2.1".parse().unwrap()).unwrap();
        let _occupied = limiter.try_acquire("192.0.2.2".parse().unwrap()).unwrap();

        assert!(!admission.try_rebind("192.0.2.2".parse().unwrap()));
        assert_eq!(admission.source(), "192.0.2.1".parse::<IpAddr>().unwrap());
        assert!(limiter.try_acquire("192.0.2.1".parse().unwrap()).is_none());
    }

    #[test]
    fn rebind_canonicalizes_ipv4_mapped_ipv6() {
        let limiter = SourceAdmissionLimiter::new(1);
        let mut admission = limiter.try_acquire("192.0.2.1".parse().unwrap()).unwrap();

        assert!(admission.try_rebind("::ffff:192.0.2.1".parse().unwrap()));
        assert_eq!(admission.source(), "192.0.2.1".parse::<IpAddr>().unwrap());
    }
}
