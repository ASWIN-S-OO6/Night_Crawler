//! Egress noise governor.
//!
//! Ported from ARTEX's `egress/` package (`egress.go`, `pace.go`). ARTEX
//! routes every platform-owned HTTP request to a target through a governor
//! that owns all the levers that keep a scan from looking like a flood:
//!
//! * a **token bucket per host** (requests per second + burst),
//! * a **jitter** on every send so the traffic is not machine-regular,
//! * a **concurrency cap per host** and a **global** concurrency cap,
//! * **backoff on 429/503** honouring `Retry-After`,
//! * a **user-agent profile** applied to requests that carry none.
//!
//! Night Crawler already had a single flat inter-request delay in the
//! red-team context. That delay is global and fixed: it cannot slow down one
//! noisy host without slowing down everything, and it does nothing about
//! concurrency. This module replaces it with a per-host governor while
//! keeping the flat delay as the profile's base rate.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand::Rng;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// The jitter of a single send is never larger than this.
pub const MAX_JITTER: Duration = Duration::from_millis(250);

/// One noise level. The zero profile is `off`: a strict passthrough.
#[derive(Debug, Clone)]
pub struct EgressProfile {
    pub name: String,
    /// Token refill per host, requests per second. `0.0` = off.
    pub rps: f64,
    /// Bucket size per host (burst allowance).
    pub burst: usize,
    /// Requests in flight per host.
    pub max_per_host: usize,
    /// Requests in flight across all hosts.
    pub max_global: usize,
    /// Jitter as a fraction of the inter-request interval.
    pub jitter: f64,
    /// Retries after a 429/503.
    pub max_retries: usize,
    /// Backoff without `Retry-After`, doubled per retry.
    pub base_delay: Duration,
    /// Cap of a single backoff.
    pub max_delay: Duration,
    /// User agent applied to requests that carry none.
    pub user_agent: Option<String>,
}

impl Default for EgressProfile {
    fn default() -> Self {
        EgressProfile::off()
    }
}

impl EgressProfile {
    /// A strict passthrough — no pacing, no caps, no user agent.
    pub fn off() -> Self {
        EgressProfile {
            name: "off".into(),
            rps: 0.0,
            burst: 0,
            max_per_host: 0,
            max_global: 0,
            jitter: 0.0,
            max_retries: 0,
            base_delay: Duration::from_secs(0),
            max_delay: Duration::from_secs(0),
            user_agent: None,
        }
    }

    /// Low-noise profile: one request at a time per host.
    pub fn quiet() -> Self {
        EgressProfile {
            name: "quiet".into(),
            rps: 2.0,
            burst: 4,
            max_per_host: 1,
            max_global: 8,
            jitter: 0.5,
            max_retries: 3,
            base_delay: Duration::from_secs(2),
            max_delay: Duration::from_secs(60),
            user_agent: None,
        }
    }

    /// Balanced profile: the default for an authorised engagement.
    pub fn balanced() -> Self {
        EgressProfile {
            name: "balanced".into(),
            rps: 5.0,
            burst: 10,
            max_per_host: 2,
            max_global: 16,
            jitter: 0.2,
            max_retries: 3,
            base_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(30),
            user_agent: None,
        }
    }

    /// Fast profile — only for a controlled, operator-owned lab target.
    pub fn aggressive() -> Self {
        EgressProfile {
            name: "aggressive".into(),
            rps: 20.0,
            burst: 40,
            max_per_host: 4,
            max_global: 32,
            jitter: 0.1,
            max_retries: 2,
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(10),
            user_agent: None,
        }
    }

    /// Look a profile up by name (`off`, `quiet`, `balanced`, `aggressive`).
    pub fn by_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "off" => Some(EgressProfile::off()),
            "quiet" => Some(EgressProfile::quiet()),
            "balanced" => Some(EgressProfile::balanced()),
            "aggressive" => Some(EgressProfile::aggressive()),
            _ => None,
        }
    }

    /// Set the user agent applied to requests that carry none.
    pub fn with_user_agent(mut self, ua: Option<String>) -> Self {
        let ua = ua.map(|u| u.trim().to_string()).filter(|u| !u.is_empty());
        self.user_agent = ua.filter(|u| !u.chars().any(|c| c.is_control()));
        self
    }

    fn is_off(&self) -> bool {
        self.rps <= 0.0
    }
}

/// Per-host accounting state.
#[derive(Debug, Default)]
struct HostState {
    tokens: f64,
    last_refill: Option<Instant>,
    in_flight: usize,
    sent: u64,
}

/// A snapshot of one host's traffic, for the report.
#[derive(Debug, Clone)]
pub struct HostNoise {
    pub host: String,
    pub sent: u64,
    pub in_flight: usize,
}

/// The governor shared by every request the engine makes to a target.
#[derive(Debug)]
pub struct EgressGovernor {
    profile: EgressProfile,
    hosts: Mutex<HashMap<String, HostState>>,
    global: Arc<Semaphore>,
}

impl EgressGovernor {
    /// Build a governor for a profile.
    ///
    /// `max_global == 0` means **no global concurrency limit**, exactly
    /// like `max_per_host == 0` means no per-host limit. The `off`
    /// profile uses `0` for both, and is documented as a strict
    /// passthrough — clamping the global cap to `1` would silently
    /// serialise every request in the engagement.
    pub fn new(profile: EgressProfile) -> Self {
        let max_global = if profile.max_global == 0 {
            Semaphore::MAX_PERMITS
        } else {
            profile.max_global
        };
        EgressGovernor {
            profile,
            hosts: Mutex::new(HashMap::new()),
            global: Arc::new(Semaphore::new(max_global)),
        }
    }

    /// A passthrough governor.
    pub fn off() -> Self {
        EgressGovernor::new(EgressProfile::off())
    }

    /// The active profile's name.
    pub fn profile_name(&self) -> &str {
        &self.profile.name
    }

    /// The active profile.
    pub fn profile(&self) -> &EgressProfile {
        &self.profile
    }

    /// The user agent to apply to requests that carry none.
    pub fn user_agent(&self) -> Option<&str> {
        self.profile.user_agent.as_deref()
    }

    /// The key a host's traffic is accounted under: `scheme://host:port`.
    pub fn host_key(url: &str) -> String {
        match reqwest::Url::parse(url) {
            Ok(u) => {
                let host = u.host_str().unwrap_or("").to_ascii_lowercase();
                let port = u.port().map(|p| p.to_string()).unwrap_or_else(|| {
                    if u.scheme() == "https" {
                        "443".into()
                    } else {
                        "80".into()
                    }
                });
                format!("{}://{}:{}", u.scheme(), host, port)
            }
            Err(_) => url.to_ascii_lowercase(),
        }
    }

    /// The interval between two requests on one host under this profile.
    pub fn base_interval(&self) -> Duration {
        if self.profile.rps <= 0.0 {
            Duration::from_millis(0)
        } else {
            Duration::from_secs_f64(1.0 / self.profile.rps)
        }
    }

    /// Wait until this host may send another request.
    ///
    /// Takes a token from the host's bucket (waiting for a refill when the
    /// bucket is empty) and then adds a uniform jitter so the traffic pattern
    /// is not machine-regular.
    pub async fn wait(&self, host_key: &str) {
        let (delay, jitter) = {
            let mut hosts = match self.hosts.lock() {
                Ok(h) => h,
                Err(p) => p.into_inner(),
            };
            let now = Instant::now();
            let st = hosts
                .entry(host_key.to_string())
                .or_insert_with(|| HostState {
                    tokens: self.profile.burst as f64,
                    last_refill: Some(now),
                    ..Default::default()
                });

            // Accounting happens for **every** profile, including `off`.
            // The `off` profile means "do not rate-limit this traffic", not
            // "do not record it": the per-host counters are the evidence
            // that the engagement produced the traffic it claims to have
            // produced. Skipping the counter under `off` made the report
            // show an empty host table for an engagement that had in fact
            // issued hundreds of requests.
            st.sent += 1;

            if self.profile.is_off() {
                (Duration::from_millis(0), Duration::from_millis(0))
            } else {
                // Refill for the time that has actually passed since the bucket
                // was last accounted for. `checked_duration_since` saturates at
                // zero when `last_refill` is in the future — which happens when a
                // previous caller reserved a token and is still sleeping.
                let elapsed = st
                    .last_refill
                    .and_then(|t| now.checked_duration_since(t))
                    .map(|d| d.as_secs_f64())
                    .unwrap_or(0.0);
                st.tokens = (st.tokens + elapsed * self.profile.rps).min(self.profile.burst as f64);

                let delay = if st.tokens >= 1.0 {
                    st.tokens -= 1.0;
                    Duration::from_millis(0)
                } else {
                    let need = 1.0 - st.tokens;
                    st.tokens = 0.0;
                    Duration::from_secs_f64(need / self.profile.rps)
                };

                // The token is *consumed* only when the wait is over, so the
                // bucket must be accounted from that moment — not from `now`.
                // Accounting from `now` would credit the waiting period twice:
                // once here, and again when the next caller computes its refill,
                // which let the governor exceed the configured request rate.
                st.last_refill = Some(now + delay);

                let interval = self.base_interval().as_secs_f64();
                let bound = (interval * self.profile.jitter).min(MAX_JITTER.as_secs_f64());
                let jitter = if bound > 0.0 {
                    let mut rng = rand::thread_rng();
                    Duration::from_secs_f64(rng.gen_range(0.0..bound))
                } else {
                    Duration::from_millis(0)
                };
                (delay, jitter)
            }
        };
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        if !jitter.is_zero() {
            tokio::time::sleep(jitter).await;
        }
    }

    /// Take an in-flight slot for a host (and the global cap).
    ///
    /// The returned permit releases both slots when dropped.
    pub async fn acquire(self: &Arc<Self>, host_key: &str) -> Option<EgressPermit> {
        let global = Arc::clone(&self.global).acquire_owned().await.ok()?;

        // Per-host cap. `max_per_host == 0` means "no per-host limit".
        if self.profile.max_per_host > 0 {
            loop {
                {
                    let mut hosts = match self.hosts.lock() {
                        Ok(h) => h,
                        Err(p) => p.into_inner(),
                    };
                    let st = hosts.entry(host_key.to_string()).or_default();
                    if st.in_flight < self.profile.max_per_host {
                        st.in_flight += 1;
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        Some(EgressPermit {
            governor: Arc::clone(self),
            host: host_key.to_string(),
            counted: self.profile.max_per_host > 0,
            mutation: None,
            _global: global,
        })
    }

    /// The backoff to apply after a failed response, if any.
    ///
    /// `retry_after` is the parsed `Retry-After` header, when present.
    pub fn backoff(&self, status: u16, retry_after: Option<Duration>) -> Option<Duration> {
        if status != 429 && status != 503 {
            return None;
        }
        if let Some(ra) = retry_after {
            // A longer Retry-After than the cap is not retried: honouring it
            // would stall the engagement, ignoring it would hammer the host.
            return if ra <= self.profile.max_delay {
                Some(ra)
            } else {
                None
            };
        }
        if self.profile.max_retries == 0 {
            return None;
        }
        Some(self.profile.base_delay.min(self.profile.max_delay))
    }

    /// Snapshot of the per-host traffic counters.
    pub fn snapshot(&self) -> Vec<HostNoise> {
        let hosts = match self.hosts.lock() {
            Ok(h) => h,
            Err(p) => p.into_inner(),
        };
        let mut out: Vec<HostNoise> = hosts
            .iter()
            .map(|(k, v)| HostNoise {
                host: k.clone(),
                sent: v.sent,
                in_flight: v.in_flight,
            })
            .collect();
        out.sort_by(|a, b| b.sent.cmp(&a.sent).then(a.host.cmp(&b.host)));
        out
    }
}

/// The in-flight permit held while a governed request is running.
#[derive(Debug)]
pub struct EgressPermit {
    governor: Arc<EgressGovernor>,
    host: String,
    counted: bool,
    /// The mutation lease, when this request is state-changing. Dropping the
    /// permit releases it along with the concurrency slots, including when
    /// the request fails or the response is only partially read.
    mutation: Option<crate::mutation::MutationLease>,
    _global: OwnedSemaphorePermit,
}

impl EgressPermit {
    /// Attach the exclusive mutation lease for this request. It is released
    /// only when the response's full lifetime ends, not before.
    pub fn attach_mutation(&mut self, lease: crate::mutation::MutationLease) {
        self.mutation = Some(lease);
    }
}

impl Drop for EgressPermit {
    fn drop(&mut self) {
        if !self.counted {
            return;
        }
        let mut hosts = match self.governor.hosts.lock() {
            Ok(h) => h,
            Err(p) => p.into_inner(),
        };
        if let Some(st) = hosts.get_mut(&self.host) {
            st.in_flight = st.in_flight.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn off_profile_is_a_passthrough() {
        let g = EgressGovernor::off();
        assert_eq!(g.profile_name(), "off");
        assert_eq!(g.base_interval(), Duration::from_millis(0));
        assert!(g.backoff(429, None).is_none());
        // No pacing, no per-host cap, no global cap.
        assert_eq!(g.profile().max_per_host, 0);
        assert_eq!(g.profile().max_global, 0);
    }

    /// The `off` profile must not serialise requests. A global cap of
    /// one would queue every request in the engagement behind the
    /// previous one, which is neither "off" nor fast.
    #[tokio::test]
    async fn off_profile_does_not_serialise_requests() {
        let g = Arc::new(EgressGovernor::off());
        let mut handles = Vec::new();
        for _ in 0..4 {
            let g = Arc::clone(&g);
            handles.push(tokio::spawn(async move {
                let _permit = g.acquire("https://t:443").await.expect("permit");
                // Hold the permit long enough that a global cap of one
                // would make the four tasks run strictly one after
                // another.
                tokio::time::sleep(Duration::from_millis(80)).await;
            }));
        }
        let started = Instant::now();
        for h in handles {
            h.await.expect("task");
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(300),
            "the off profile serialised concurrent requests: {elapsed:?}"
        );
    }

    #[test]
    fn host_key_normalises_scheme_host_port() {
        assert_eq!(
            EgressGovernor::host_key("https://Example.COM/a/b?c=1"),
            "https://example.com:443"
        );
        assert_eq!(
            EgressGovernor::host_key("http://example.com:8080/x"),
            "http://example.com:8080"
        );
    }

    #[tokio::test]
    async fn token_bucket_limits_the_request_rate() {
        // 4 rps, burst 1: three sends in a row must take ~0.5s.
        let profile = EgressProfile {
            name: "test".into(),
            rps: 4.0,
            burst: 1,
            max_per_host: 2,
            max_global: 4,
            jitter: 0.0,
            max_retries: 0,
            base_delay: Duration::from_millis(0),
            max_delay: Duration::from_secs(0),
            user_agent: None,
        };
        let g = EgressGovernor::new(profile);
        let started = Instant::now();
        for _ in 0..3 {
            g.wait("https://t:443").await;
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(450),
            "expected the bucket to throttle, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn per_host_concurrency_is_capped() {
        let profile = EgressProfile {
            name: "test".into(),
            rps: 0.0,
            burst: 0,
            max_per_host: 1,
            max_global: 4,
            jitter: 0.0,
            max_retries: 0,
            base_delay: Duration::from_millis(0),
            max_delay: Duration::from_secs(0),
            user_agent: None,
        };
        let g = Arc::new(EgressGovernor::new(profile));
        let p1 = g.acquire("https://t:443").await.unwrap();
        let snap = g.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].in_flight, 1);
        drop(p1);
        let snap = g.snapshot();
        assert_eq!(snap[0].in_flight, 0);
    }

    #[test]
    fn backoff_honours_retry_after_and_caps_it() {
        let g = EgressGovernor::new(EgressProfile::balanced());
        assert_eq!(
            g.backoff(429, Some(Duration::from_secs(5))),
            Some(Duration::from_secs(5))
        );
        // Longer than the cap: not retried at all.
        assert_eq!(g.backoff(503, Some(Duration::from_secs(120))), None);
        assert_eq!(g.backoff(429, None), Some(Duration::from_secs(1)));
        assert_eq!(g.backoff(500, None), None);
    }

    #[test]
    fn user_agent_rejects_control_characters() {
        let p = EgressProfile::balanced().with_user_agent(Some("bad\nagent".into()));
        assert!(p.user_agent.is_none());
        let p = EgressProfile::balanced().with_user_agent(Some("NC/1.0".into()));
        assert_eq!(p.user_agent.as_deref(), Some("NC/1.0"));
    }
}
