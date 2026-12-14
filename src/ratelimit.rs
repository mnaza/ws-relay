//! Fixed-window per-IP rate limiter.
//!
//! Each IP address gets a counter that resets at the start of each window.
//! When the internal map exceeds `MAP_CAP` entries, expired entries are pruned
//! to keep memory bounded.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Maximum number of IP entries held before a prune sweep.
const MAP_CAP: usize = 4096;

/// Per-IP cap on connections held open at the same time. A rate limiter alone
/// lets a client accumulate slots across windows by never hanging up; this
/// counts live connections and releases a slot when its guard drops.
pub struct ConcurrencyLimiter {
    max_per_ip: usize,
    live: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

/// A held concurrency slot; dropping it frees the slot. The map only ever
/// holds IPs with at least one live connection, so it is bounded by the
/// global connection cap.
pub struct ConcurrencySlot {
    ip: IpAddr,
    live: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl ConcurrencyLimiter {
    /// Allow at most `max_per_ip` simultaneously open connections per IP.
    pub fn new(max_per_ip: usize) -> Self {
        Self {
            max_per_ip,
            live: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Take a slot for `ip`, or `None` if it already holds `max_per_ip`.
    pub fn try_acquire(&self, ip: IpAddr) -> Option<ConcurrencySlot> {
        let mut map = self.live.lock().unwrap_or_else(|e| e.into_inner());
        let n = map.entry(ip).or_insert(0);
        if *n >= self.max_per_ip {
            // Only reachable with max_per_ip == 0 (deny-all): don't leave the
            // zero entry just inserted by `or_insert`.
            if *n == 0 {
                map.remove(&ip);
            }
            return None;
        }
        *n += 1;
        Some(ConcurrencySlot {
            ip,
            live: Arc::clone(&self.live),
        })
    }

    /// Live connections currently held by `ip` (for tests/diagnostics).
    pub fn live(&self, ip: IpAddr) -> usize {
        let map = self.live.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&ip).copied().unwrap_or(0)
    }
}

impl Drop for ConcurrencySlot {
    fn drop(&mut self) {
        let mut map = self.live.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = map.get_mut(&self.ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

/// Fixed-window per-IP connection rate limiter.
pub struct Limiter {
    max_per_ip: u32,
    window: Duration,
    state: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl Limiter {
    /// Create a new limiter allowing at most `max_per_ip` connections from a
    /// single IP within each `window` duration.
    pub fn new(max_per_ip: u32, window: Duration) -> Self {
        Self {
            max_per_ip,
            window,
            state: Mutex::new(HashMap::new()),
        }
    }

    /// Check whether a connection from `ip` is within the rate limit.
    ///
    /// Returns `true` if the connection is allowed, `false` if it exceeds the
    /// configured maximum for the current window.
    ///
    /// Side effects: increments the counter for `ip` in the current window;
    /// prunes expired entries if the map is at capacity.
    pub fn check(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        // Recover from a poisoned mutex instead of panicking: a prior panic while
        // holding the lock must not take down every subsequent connection.
        let mut map = self.state.lock().unwrap_or_else(|e| e.into_inner());

        // Prune expired entries when the map is full to bound memory.
        if map.len() >= MAP_CAP {
            let window = self.window;
            map.retain(|_, (start, _)| now.duration_since(*start) < window);
        }

        let entry = map.entry(ip).or_insert((now, 0));

        // Roll the window forward if it has expired for this IP.
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }

        // saturating so a sustained flood within one window can't overflow the
        // counter (u32 wrap would briefly re-admit an over-limit IP).
        entry.1 = entry.1.saturating_add(1);
        entry.1 <= self.max_per_ip
    }

    /// Number of currently tracked IP entries. Exposed for tests only.
    #[cfg(test)]
    pub fn tracked_count(&self) -> usize {
        self.state.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    fn ip4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    // ── N allowed then N+1 denied within the same window ────────────────────

    #[test]
    fn test_within_limit_allowed_then_denied() {
        let limiter = Limiter::new(3, Duration::from_secs(60));
        let addr = ip4(1, 2, 3, 4);
        assert!(limiter.check(addr), "1st should be allowed");
        assert!(limiter.check(addr), "2nd should be allowed");
        assert!(limiter.check(addr), "3rd (== max) should be allowed");
        assert!(!limiter.check(addr), "4th (> max) should be denied");
    }

    // ── A different IP is fully independent ─────────────────────────────────

    #[test]
    fn test_different_ips_are_independent() {
        let limiter = Limiter::new(2, Duration::from_secs(60));
        let a = ip4(1, 2, 3, 4);
        let b = ip4(5, 6, 7, 8);

        assert!(limiter.check(a)); // a: 1
        assert!(limiter.check(a)); // a: 2 (at limit)
        assert!(!limiter.check(a)); // a: 3 → denied

        // b is independent — its counter starts at 0
        assert!(limiter.check(b)); // b: 1
        assert!(limiter.check(b)); // b: 2 (at limit)
        assert!(!limiter.check(b)); // b: 3 → denied
    }

    // ── Window rolls over: denied within window, allowed after ───────────────

    #[test]
    fn test_window_rolls_over() {
        let limiter = Limiter::new(1, Duration::from_millis(40));
        let addr = ip4(10, 0, 0, 1);

        assert!(limiter.check(addr)); // 1st: allowed
        assert!(!limiter.check(addr)); // 2nd within window: denied

        std::thread::sleep(Duration::from_millis(60)); // window expires

        // New window: counter resets
        assert!(limiter.check(addr), "should be allowed after window rolls over");
    }

    // ── Map stays bounded after adding many unique IPs ───────────────────────
    //
    // Strategy: fill the map to MAP_CAP with a short window, sleep past the
    // window, then add one more entry.  The prune fires (map.len() >= MAP_CAP,
    // all entries expired) and clears the map before inserting the new entry.

    #[test]
    fn test_map_is_bounded() {
        let window_ms = 30u64;
        let limiter = Limiter::new(1000, Duration::from_millis(window_ms));

        // Insert MAP_CAP distinct IPs to fill the map exactly.
        for i in 0..(MAP_CAP as u32) {
            let addr = IpAddr::V4(Ipv4Addr::from(i + 1)); // skip 0.0.0.0
            limiter.check(addr);
        }
        assert_eq!(
            limiter.tracked_count(),
            MAP_CAP,
            "map should be at capacity after filling"
        );

        // Wait for all entries to expire.
        std::thread::sleep(Duration::from_millis(window_ms + 20));

        // Adding one more entry (len >= MAP_CAP) triggers a prune sweep.
        // All existing entries are expired, so they are removed, leaving only
        // the new entry.
        let extra = IpAddr::V4(Ipv4Addr::from(MAP_CAP as u32 + 1));
        limiter.check(extra);

        assert!(
            limiter.tracked_count() <= MAP_CAP,
            "map must not exceed MAP_CAP after prune; got {}",
            limiter.tracked_count()
        );
    }
}
