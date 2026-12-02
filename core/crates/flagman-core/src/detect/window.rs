//! A sliding time window that counts distinct values.
//!
//! Example: "how many different ports did 192.168.1.50 try on 192.168.1.10
//! during the last 60 seconds?" Each attempt is added with its time; attempts
//! older than the window fall out automatically.
//!
//! ## Event time and late events
//!
//! Events do not always arrive in time order. The engine reports a login
//! attempt when its connection *ends*, and connections end after different
//! timeouts; Suricata writes its alerts from several threads; a capture file
//! can hold packets slightly out of order. So the window does not trust
//! arrival order:
//!
//! - events are kept sorted by their own timestamp, so the oldest is always at
//!   the front and eviction is exact;
//! - the window's clock is its *watermark*, the newest timestamp it has seen;
//! - an event older than `watermark - window` could not be inside the window
//!   any more, so it is refused ([`Added::Late`]) and the caller counts it.
//!   Timestamps are never changed ("clamped") to make an event fit.
//!
//! This is bounded reordering: an event may arrive up to one window length
//! behind the newest one and still be counted where it belongs.

use crate::time::Timestamp;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;

/// What [`DistinctWindow::add`] did with an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Added {
    /// The event is in the window.
    InWindow,
    /// The event is older than the window allows; it was not stored.
    Late,
}

pub struct DistinctWindow<T> {
    window_ms: i64,
    /// Hard cap on stored events, so a flood cannot use unbounded memory.
    max_events: usize,
    /// Events sorted by timestamp, oldest at the front. Equal timestamps keep
    /// their arrival order.
    events: VecDeque<(Timestamp, T)>,
    /// How many times each value appears in `events`.
    occurrences: HashMap<T, u32>,
    /// The newest timestamp ever added (kept after its event is evicted).
    watermark: Option<Timestamp>,
}

impl<T: Copy + Eq + Hash> DistinctWindow<T> {
    pub fn new(window_ms: i64, max_events: usize) -> DistinctWindow<T> {
        DistinctWindow {
            window_ms,
            max_events,
            events: VecDeque::new(),
            occurrences: HashMap::new(),
            watermark: None,
        }
    }

    /// Adds one event, unless it is too old for the window, then drops events
    /// that are now outside the window.
    pub fn add(&mut self, ts: Timestamp, value: T) -> Added {
        if let Some(watermark) = self.watermark
            && watermark.millis_since(ts) > self.window_ms
        {
            return Added::Late;
        }
        let watermark = self.watermark.map_or(ts, |watermark| watermark.max(ts));
        self.watermark = Some(watermark);
        // In-order events (the common case) go at the back with no search.
        if self.events.back().is_none_or(|&(newest, _)| newest <= ts) {
            self.events.push_back((ts, value));
        } else {
            let at = self.events.partition_point(|&(event_ts, _)| event_ts <= ts);
            self.events.insert(at, (ts, value));
        }
        *self.occurrences.entry(value).or_insert(0) += 1;
        if self.events.len() > self.max_events {
            self.pop_oldest();
        }
        self.evict_older_than_window(watermark);
        Added::InWindow
    }

    /// Drops events older than `now - window`.
    pub fn evict_older_than_window(&mut self, now: Timestamp) {
        while let Some(&(ts, _)) = self.events.front() {
            if now.millis_since(ts) <= self.window_ms {
                break;
            }
            self.pop_oldest();
        }
    }

    fn pop_oldest(&mut self) {
        let Some((_, value)) = self.events.pop_front() else {
            return;
        };
        if let Some(count) = self.occurrences.get_mut(&value) {
            *count -= 1;
            if *count == 0 {
                self.occurrences.remove(&value);
            }
        }
    }

    /// Number of different values in the window.
    pub fn distinct(&self) -> usize {
        self.occurrences.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Time of the oldest event still in the window.
    pub fn oldest(&self) -> Option<Timestamp> {
        self.events.front().map(|&(ts, _)| ts)
    }

    /// Time of the newest event still in the window.
    pub fn newest(&self) -> Option<Timestamp> {
        self.events.back().map(|&(ts, _)| ts)
    }

    /// The distinct values, in time order of their first event in the window.
    pub fn distinct_values(&self) -> Vec<T> {
        let mut seen = HashSet::new();
        let mut values = Vec::new();
        for &(_, value) in &self.events {
            if seen.insert(value) {
                values.push(value);
            }
        }
        values
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_distinct_values_inside_the_window() {
        let mut window = DistinctWindow::new(10_000, 100);
        window.add(Timestamp(0), 22u16);
        window.add(Timestamp(1_000), 22);
        window.add(Timestamp(2_000), 80);
        assert_eq!(window.distinct(), 2);
        assert_eq!(window.distinct_values(), vec![22, 80]);
    }

    #[test]
    fn forgets_events_older_than_the_window() {
        let mut window = DistinctWindow::new(10_000, 100);
        window.add(Timestamp(0), 22u16);
        window.add(Timestamp(5_000), 80);
        window.add(Timestamp(12_000), 443);
        assert_eq!(window.distinct(), 2, "port 22 is 12 s old and must be gone");
        assert_eq!(window.oldest(), Some(Timestamp(5_000)));
        window.evict_older_than_window(Timestamp(30_000));
        assert!(window.is_empty());
    }

    /// Finding C of the audit: B (0 s) arrives after A (10 s). At 15 s, B is
    /// outside the 10 s window and must not be counted, even though A, which
    /// arrived first, is still inside.
    #[test]
    fn an_old_event_behind_a_newer_one_is_still_evicted_on_time() {
        let mut window = DistinctWindow::new(10_000, 100);
        assert_eq!(window.add(Timestamp(10_000), 'A'), Added::InWindow);
        assert_eq!(window.add(Timestamp(0), 'B'), Added::InWindow);
        assert_eq!(window.oldest(), Some(Timestamp(0)));
        window.add(Timestamp(15_000), 'C');
        assert_eq!(window.distinct(), 2, "B is 15 s old and must be gone");
        assert_eq!(window.distinct_values(), vec!['A', 'C']);
    }

    #[test]
    fn an_event_older_than_the_window_is_refused_not_clamped() {
        let mut window = DistinctWindow::new(10_000, 100);
        window.add(Timestamp(20_000), 1u16);
        assert_eq!(window.add(Timestamp(9_999), 2), Added::Late);
        assert_eq!(window.distinct(), 1);
        assert_eq!(window.oldest(), Some(Timestamp(20_000)), "nothing moved");
        // Exactly one window behind the watermark is still inside.
        assert_eq!(window.add(Timestamp(10_000), 3), Added::InWindow);
        assert_eq!(window.distinct(), 2);
    }

    #[test]
    fn the_watermark_survives_eviction() {
        let mut window = DistinctWindow::new(10_000, 100);
        window.add(Timestamp(50_000), 1u16);
        window.evict_older_than_window(Timestamp(100_000));
        assert!(window.is_empty());
        assert_eq!(window.add(Timestamp(1_000), 2), Added::Late);
    }

    #[test]
    fn out_of_order_events_are_kept_sorted() {
        let mut window = DistinctWindow::new(60_000, 100);
        for ts in [5_000, 1_000, 3_000, 3_000, 9_000, 2_000] {
            window.add(Timestamp(ts), ts);
        }
        let times: Vec<i64> = window.events.iter().map(|(ts, _)| ts.millis()).collect();
        assert_eq!(times, vec![1_000, 2_000, 3_000, 3_000, 5_000, 9_000]);
        assert_eq!(window.distinct(), 5);
    }

    /// Whatever the arrival order, the count must equal a brute-force count
    /// of the events inside [watermark - window, watermark].
    #[test]
    fn matches_a_brute_force_count_for_shuffled_input() {
        let mut seed: u64 = 0x5eed;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..200 {
            let mut window = DistinctWindow::new(1_000, 10_000);
            let mut accepted: Vec<(i64, u64)> = Vec::new();
            let mut watermark = i64::MIN;
            for step in 0..300i64 {
                // Mostly increasing time with jitter up to 1.5 windows back.
                let ts = step * 20 - i64::try_from(next() % 1_500).unwrap();
                let value = next() % 40;
                if window.add(Timestamp(ts), value) == Added::InWindow {
                    accepted.push((ts, value));
                    watermark = watermark.max(ts);
                } else {
                    assert!(watermark - ts > 1_000, "only truly late events are refused");
                }
                let expected: HashSet<u64> = accepted
                    .iter()
                    .filter(|&&(t, _)| watermark - t <= 1_000)
                    .map(|&(_, v)| v)
                    .collect();
                assert_eq!(window.distinct(), expected.len());
            }
        }
    }

    #[test]
    fn never_stores_more_than_the_cap() {
        let mut window = DistinctWindow::new(60_000, 3);
        for port in 0..10u16 {
            window.add(Timestamp(0), port);
        }
        assert_eq!(window.distinct(), 3);
    }
}
