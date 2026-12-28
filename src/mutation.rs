//! Per-host mutation arbitration.
//!
//! Read-only probes may run concurrently. Two mutating operations against the
//! same host may not: they can churn each other's baseline and turn a correct
//! differential test into a fabricated result. A lease is held for the whole
//! request/response lifetime and is released on drop, including error paths.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The action class of one outbound request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestClass {
    ReadOnly,
    Mutating,
}

/// Classify the request shape, not the prose that names the probe.
pub fn classify_http(method: &reqwest::Method, has_body: bool) -> RequestClass {
    if has_body {
        return RequestClass::Mutating;
    }
    match *method {
        reqwest::Method::GET | reqwest::Method::HEAD | reqwest::Method::OPTIONS => {
            RequestClass::ReadOnly
        }
        _ => RequestClass::Mutating,
    }
}

/// One currently held lease, for diagnostics and conflict responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationLeaseStatus {
    pub id: u64,
    pub host: String,
    pub owner: String,
    pub purpose: String,
    pub seconds_remaining: u64,
}

#[derive(Debug, Clone)]
struct LeaseRecord {
    id: u64,
    host: String,
    owner: String,
    purpose: String,
    expires_at: Instant,
}

/// Why a competing mutation was refused.
#[derive(Debug, Clone)]
pub struct MutationConflict {
    pub host: String,
    pub holder: String,
    pub purpose: String,
    pub seconds_remaining: u64,
}

impl fmt::Display for MutationConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "host {} already has a mutation lease held by {} ({}; {}s remaining); \
             use read-only work or retry after the lease expires",
            self.host, self.holder, self.purpose, self.seconds_remaining
        )
    }
}
impl std::error::Error for MutationConflict {}

/// The lease book shared by all red-team contexts in an engagement.
#[derive(Debug)]
pub struct MutationLeaseBook {
    ttl: Duration,
    next_id: AtomicU64,
    records: Arc<Mutex<HashMap<String, LeaseRecord>>>,
}

impl MutationLeaseBook {
    pub fn new(ttl: Duration) -> Arc<Self> {
        Arc::new(Self {
            ttl,
            next_id: AtomicU64::new(1),
            records: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Acquire the exclusive right to mutate `host`. This is atomic: two
    /// callers can never both receive a lease for the same host.
    pub fn acquire(
        self: &Arc<Self>,
        host: &str,
        owner: &str,
        purpose: &str,
    ) -> Result<MutationLease, MutationConflict> {
        let host = host.to_ascii_lowercase();
        let now = Instant::now();
        let mut records = match self.records.lock() {
            Ok(records) => records,
            Err(poison) => poison.into_inner(),
        };
        records.retain(|_, record| record.expires_at > now);
        if let Some(existing) = records.get(&host) {
            return Err(MutationConflict {
                host,
                holder: existing.owner.clone(),
                purpose: existing.purpose.clone(),
                seconds_remaining: existing.expires_at.saturating_duration_since(now).as_secs(),
            });
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        records.insert(
            host.clone(),
            LeaseRecord {
                id,
                host: host.clone(),
                owner: owner.to_string(),
                purpose: purpose.to_string(),
                expires_at: now + self.ttl,
            },
        );
        Ok(MutationLease {
            book: Arc::clone(self),
            id,
            host,
        })
    }

    /// Extend a live lease. Returns false when it no longer belongs to the
    /// caller (expired or replaced), so stale work cannot renew itself.
    pub fn heartbeat(&self, lease: &MutationLease) -> bool {
        let now = Instant::now();
        let mut records = match self.records.lock() {
            Ok(records) => records,
            Err(poison) => poison.into_inner(),
        };
        if let Some(record) = records.get_mut(&lease.host) {
            if record.id == lease.id && record.expires_at > now {
                record.expires_at = now + self.ttl;
                return true;
            }
        }
        false
    }

    /// Current leases, for the report and planner diagnostics.
    pub fn statuses(&self) -> Vec<MutationLeaseStatus> {
        let now = Instant::now();
        let records = match self.records.lock() {
            Ok(records) => records,
            Err(poison) => poison.into_inner(),
        };
        let mut out: Vec<_> = records
            .values()
            .filter(|record| record.expires_at > now)
            .map(|record| MutationLeaseStatus {
                id: record.id,
                host: record.host_key(),
                owner: record.owner.clone(),
                purpose: record.purpose.clone(),
                seconds_remaining: record.expires_at.saturating_duration_since(now).as_secs(),
            })
            .collect();
        out.sort_by(|a, b| a.host.cmp(&b.host).then(a.id.cmp(&b.id)));
        out
    }

    fn release(&self, lease: &MutationLease) {
        let mut records = match self.records.lock() {
            Ok(records) => records,
            Err(poison) => poison.into_inner(),
        };
        if records
            .get(&lease.host)
            .map(|record| record.id == lease.id)
            .unwrap_or(false)
        {
            records.remove(&lease.host);
        }
    }
}

impl LeaseRecord {
    fn host_key(&self) -> String {
        self.host.clone()
    }
}

/// An exclusive lease. Dropping it releases the host exactly once and never
/// removes a newer lease acquired by somebody else.
#[derive(Debug)]
pub struct MutationLease {
    book: Arc<MutationLeaseBook>,
    id: u64,
    host: String,
}

impl MutationLease {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn host(&self) -> &str {
        &self.host
    }
}

impl Drop for MutationLease {
    fn drop(&mut self) {
        self.book.release(self);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_post_or_a_body_is_mutating_but_a_plain_get_is_not() {
        assert_eq!(
            classify_http(&reqwest::Method::GET, false),
            RequestClass::ReadOnly
        );
        assert_eq!(
            classify_http(&reqwest::Method::GET, true),
            RequestClass::Mutating
        );
        assert_eq!(
            classify_http(&reqwest::Method::POST, false),
            RequestClass::Mutating
        );
        assert_eq!(
            classify_http(&reqwest::Method::OPTIONS, false),
            RequestClass::ReadOnly
        );
    }

    #[test]
    fn two_mutations_cannot_hold_the_same_host_at_once() {
        let book = MutationLeaseBook::new(Duration::from_secs(60));
        let first = book
            .acquire("example.test", "suite-a", "first mutation")
            .unwrap();
        let conflict = book
            .acquire("example.test", "suite-b", "second mutation")
            .unwrap_err();
        assert!(conflict.to_string().contains("suite-a"));
        drop(first);
        let second = book.acquire("example.test", "suite-b", "second mutation");
        assert!(
            second.is_ok(),
            "dropping the first lease must free the host"
        );
    }

    #[test]
    fn an_expired_lease_cannot_evict_its_replacement() {
        let book = MutationLeaseBook::new(Duration::from_millis(5));
        let first = book.acquire("example.test", "suite-a", "first").unwrap();
        std::thread::sleep(Duration::from_millis(15));
        let second = book.acquire("example.test", "suite-b", "second").unwrap();
        drop(first);
        // The replacement belongs to suite-b; dropping the stale first lease
        // must not release it. The next competing request still conflicts.
        let conflict = book
            .acquire("example.test", "suite-c", "third")
            .unwrap_err();
        assert!(conflict.to_string().contains("suite-b"));
        drop(second);
        assert!(book.acquire("example.test", "suite-c", "third").is_ok());
    }

    #[test]
    fn heartbeat_only_extends_the_current_lease() {
        let book = MutationLeaseBook::new(Duration::from_millis(20));
        let first = book.acquire("example.test", "suite-a", "first").unwrap();
        assert!(book.heartbeat(&first));
        drop(first);
        assert!(book.statuses().is_empty());
    }
}
