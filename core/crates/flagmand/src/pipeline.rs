//! The capture loop, shared by live mode and replay mode.
//!
//! ```text
//! packet source ──> engine ──> batches of outputs ──> sink (storage)
//!                     ^
//!   Suricata hits ────┘ (live mode only)
//! ```
//!
//! Outputs are sent in batches (at most every half second, or every 1,000
//! outputs), so the database sees a few transactions per second instead of
//! one per packet.

use anyhow::Result;
use flagman_capture::{NextFrame, PacketSource};
use flagman_core::detect::SignatureHit;
use flagman_core::engine::{Engine, Output};
use flagman_core::health::SensorHealth;
use flagman_core::time::Timestamp;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

const FLUSH_AT_OUTPUTS: usize = 1_000;
/// The largest batch handed to the sink. One packet can end thousands of
/// flows at once (a full flow table ends a tenth of its flows), and the
/// writer's queue counts batches, not outputs: without this cap a flood made
/// batches of 10,000 outputs (100,000 with `flows.max_flows = 1000000`) and
/// the queue grew to hundreds of MB. With it, the queue holds at most
/// 64 x 1,000 outputs.
const MAX_BATCH_OUTPUTS: usize = 1_000;
const FLUSH_EVERY: Duration = Duration::from_millis(500);
const HEALTH_EVERY: Duration = Duration::from_secs(1);

/// Where batches of outputs go: the writer thread (live) or the database
/// directly (replay).
pub trait OutputSink {
    fn send(&mut self, batch: Vec<Output>) -> Result<()>;
}

/// What only live mode has.
pub struct LiveHooks<'a> {
    /// Set by Ctrl-C or SIGTERM.
    pub stop: &'a AtomicBool,
    /// Rule matches from the Suricata reader, if enabled.
    pub hits: Option<&'a Receiver<SignatureHit>>,
    pub health: &'a RwLock<SensorHealth>,
    /// Total valid EVE records read by the producer.
    pub events_read: &'a AtomicU64,
    /// Counts valid Suricata records processed by the engine.
    pub events_processed: &'a AtomicU64,
}

/// Reads packets until the source ends (file) or `stop` is set (live), then
/// flushes everything the engine still holds.
///
/// The flush also happens when reading fails or the sink refuses a batch:
/// the engine's open flows and findings then still reach the sink, which
/// either saves them or (the live writer, after a failure) counts them as not
/// saved. The first error is returned.
pub fn capture_loop(
    source: &mut dyn PacketSource,
    engine: &mut Engine,
    sink: &mut dyn OutputSink,
    live: Option<LiveHooks<'_>>,
) -> Result<()> {
    let link = source.link_type();
    let mut out = Vec::new();
    let mut last_flush = Instant::now();
    let mut last_health: Option<Instant> = None;
    let mut failure: Option<anyhow::Error> = None;
    loop {
        if live
            .as_ref()
            .is_some_and(|hooks| hooks.stop.load(Ordering::Relaxed))
        {
            break;
        }
        match source.next_frame() {
            Ok(NextFrame::Packet(frame)) => {
                engine.process_frame(link, frame.ts, frame.wire_len, frame.data, &mut out);
            }
            // A quiet moment on a live interface: run the timeouts anyway.
            Ok(NextFrame::Timeout) => engine.tick(Timestamp::now(), &mut out),
            Ok(NextFrame::End) => break,
            Err(error) => {
                failure = Some(error.into());
                break;
            }
        }
        if let Some(hooks) = &live {
            if let Some(hits) = hooks.hits {
                while let Ok(hit) = hits.try_recv() {
                    engine.process_signature(hit, &mut out);
                    hooks.events_processed.fetch_add(1, Ordering::Relaxed);
                }
            }
            if last_health.is_none_or(|at| at.elapsed() >= HEALTH_EVERY) {
                update_health(hooks.health, source, engine);
                last_health = Some(Instant::now());
            }
        }
        let due = !out.is_empty() && last_flush.elapsed() >= FLUSH_EVERY;
        if out.len() >= FLUSH_AT_OUTPUTS || due {
            if let Err(error) = send_in_chunks(sink, &mut out) {
                failure = Some(error);
                break;
            }
            last_flush = Instant::now();
        }
    }
    // Ask producers to stop, then keep the receiver alive and drain all items
    // already queued. The sole sender is owned by the reader thread, which
    // exits after its bounded poll interval and drops it; recv then closes.
    if let Some(hooks) = &live {
        hooks.stop.store(true, Ordering::Relaxed);
        if let Some(hits) = hooks.hits {
            while let Ok(hit) = hits.recv() {
                engine.process_signature(hit, &mut out);
                hooks.events_processed.fetch_add(1, Ordering::Relaxed);
                if out.len() >= FLUSH_AT_OUTPUTS
                    && let Err(error) = send_in_chunks(sink, &mut out)
                {
                    failure.get_or_insert(error);
                }
            }
        }
        if let Ok(mut health) = hooks.health.write() {
            health.suricata.events_unprocessed = hooks
                .events_read
                .load(Ordering::Relaxed)
                .saturating_sub(hooks.events_processed.load(Ordering::Relaxed));
        }
    }
    engine.finish(&mut out);
    if let Some(hooks) = &live {
        update_health(hooks.health, source, engine);
    }
    let flushed = send_in_chunks(sink, &mut out);
    match failure {
        Some(error) => Err(error),
        None => flushed,
    }
}

/// Sends `out` in batches of at most `MAX_BATCH_OUTPUTS`, oldest first, and
/// leaves it empty. Each batch is a new vector of exactly its size: sending
/// `out` itself, or a `split_off` part of it, would carry `out`'s whole
/// capacity (tens of thousands of slots after a burst) into the queue, and
/// 64 queued batches would then hold hundreds of MB (measured with massif).
/// On error the rest is still handed over (and refused), so a counting sink
/// sees every output.
fn send_in_chunks(sink: &mut dyn OutputSink, out: &mut Vec<Output>) -> Result<()> {
    let mut result = Ok(());
    let mut outputs = std::mem::take(out).into_iter();
    loop {
        let batch: Vec<Output> = outputs.by_ref().take(MAX_BATCH_OUTPUTS).collect();
        if batch.is_empty() {
            return result;
        }
        let sent = sink.send(batch);
        if result.is_ok() {
            result = sent;
        }
    }
}

/// Copies the engine's and the kernel's counters into the shared health.
fn update_health(health: &RwLock<SensorHealth>, source: &mut dyn PacketSource, engine: &Engine) {
    let counters = engine.counters();
    let stats = source.stats();
    let Ok(mut health) = health.write() else {
        return;
    };
    health.packets = counters.packets;
    health.bytes = counters.bytes;
    health.packets_skipped = counters.packets_skipped;
    health.flows_active = counters.flows_active;
    health.flows_evicted = counters.flows_evicted;
    health.detector_evicted = counters.detector_evicted;
    health.detector_late_events = counters.detector_late_events;
    health.saturated_at = counters.saturated_at;
    health.last_packet_at = counters.last_packet_at;
    health.kernel_received = stats.map(|stats| stats.received);
    health.kernel_dropped = stats.map(|stats| stats.dropped);
}

#[cfg(test)]
mod tests {
    use super::*;
    use flagman_capture::{CaptureError, CaptureStats, FileSource};
    use flagman_core::detect::SignatureHit;
    use flagman_core::engine::{EngineConfig, StartIds};
    use flagman_core::flow::Protocol;
    use flagman_core::packet::LinkType;
    use std::path::Path;

    /// A real capture file that "breaks" after `fail_after` packets, like an
    /// interface that goes away.
    struct FailingSource {
        inner: FileSource,
        left: usize,
    }

    impl PacketSource for FailingSource {
        fn link_type(&self) -> LinkType {
            self.inner.link_type()
        }
        fn next_frame(&mut self) -> Result<NextFrame<'_>, CaptureError> {
            if self.left == 0 {
                return Err(CaptureError::Read("the interface went away".to_string()));
            }
            self.left -= 1;
            self.inner.next_frame()
        }
        fn stats(&mut self) -> Option<CaptureStats> {
            None
        }
        fn describe(&self) -> String {
            "failing".to_string()
        }
    }

    #[derive(Default)]
    struct RecordingSink {
        outputs: Vec<Output>,
    }

    impl OutputSink for RecordingSink {
        fn send(&mut self, batch: Vec<Output>) -> Result<()> {
            self.outputs.extend(batch);
            Ok(())
        }
    }

    /// A burst of outputs (a full flow table ends thousands of flows at once)
    /// reaches the sink as batches of at most MAX_BATCH_OUTPUTS, in order.
    #[test]
    fn a_burst_of_outputs_is_sent_in_bounded_batches_in_order() {
        struct Sizes(Vec<usize>, Vec<Output>, Vec<usize>);
        impl OutputSink for Sizes {
            fn send(&mut self, batch: Vec<Output>) -> Result<()> {
                self.0.push(batch.len());
                self.2.push(batch.capacity());
                self.1.extend(batch);
                Ok(())
            }
        }
        let outputs: Vec<Output> = (0..2_500)
            .map(|n| {
                Output::Traffic(flagman_core::traffic::TrafficMinute {
                    minute: flagman_core::time::Timestamp(n),
                    class: flagman_core::traffic::TrafficClass::Tcp,
                    packets: 1,
                    bytes: 1,
                })
            })
            .collect();
        let mut out = outputs.clone();
        let mut sink = Sizes(Vec::new(), Vec::new(), Vec::new());
        send_in_chunks(&mut sink, &mut out).unwrap();
        assert_eq!(sink.0, vec![1_000, 1_000, 500]);
        assert!(
            sink.2.iter().all(|&capacity| capacity <= 1_000),
            "no batch carries the burst's capacity: {:?}",
            sink.2
        );
        assert_eq!(sink.1, outputs, "nothing lost or reordered");
        assert!(out.is_empty());
    }

    /// Before the fix, a read error returned at once with `?`: the flows
    /// and findings still in the engine were never flushed.
    #[test]
    fn a_read_error_still_flushes_what_the_engine_holds() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/pcap/lab-attack-chain.pcap");
        let mut source = FailingSource {
            inner: FileSource::open(&path).unwrap(),
            left: 2_000,
        };
        let mut engine = Engine::new(&EngineConfig::default(), StartIds::default());
        let mut sink = RecordingSink::default();
        let error = capture_loop(&mut source, &mut engine, &mut sink, None).unwrap_err();
        assert!(error.to_string().contains("went away"));
        let flows = sink
            .outputs
            .iter()
            .filter(|output| matches!(output, Output::Flow(_)))
            .count();
        let alerts = sink
            .outputs
            .iter()
            .filter(|output| matches!(output, Output::Alert(_)))
            .count();
        assert!(flows > 0, "open flows were flushed");
        assert!(alerts > 0, "open findings were flushed");
        assert_eq!(engine.counters().flows_active, 0);
    }

    fn signature_hit(n: u64) -> SignatureHit {
        SignatureHit {
            ts: Timestamp(1_800_000_000_000 + n as i64),
            src_ip: "192.0.2.1".parse().unwrap(),
            dst_ip: "192.0.2.2".parse().unwrap(),
            src_port: Some(1000),
            dst_port: Some(22),
            protocol: Some(Protocol::Tcp),
            signature_id: 100,
            signature: "test signature".into(),
            category: "test".into(),
            severity: 2,
            attack: None,
            engine: "test".into(),
        }
    }

    #[test]
    fn shutdown_drains_a_saturated_suricata_queue_before_engine_finish() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/pcap/lab-attack-chain.pcap");
        let mut source = FileSource::open(&path).unwrap();
        let mut engine = Engine::new(&EngineConfig::default(), StartIds::default());
        let mut sink = RecordingSink::default();
        let stop = AtomicBool::new(false);
        let health = RwLock::new(SensorHealth::default());
        let read = AtomicU64::new(2_000);
        let processed = AtomicU64::new(0);
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        let producer = std::thread::spawn(move || {
            for n in 0..2_000 {
                sender.send(signature_hit(n)).unwrap();
            }
        });
        capture_loop(
            &mut source,
            &mut engine,
            &mut sink,
            Some(LiveHooks {
                stop: &stop,
                hits: Some(&receiver),
                health: &health,
                events_read: &read,
                events_processed: &processed,
            }),
        )
        .unwrap();
        producer.join().unwrap();
        assert_eq!(processed.load(Ordering::Relaxed), 2_000);
        let alert = sink
            .outputs
            .iter()
            .rev()
            .find_map(|output| match output {
                Output::Alert(alert) => Some(alert),
                _ => None,
            })
            .expect("engine finish includes drained signature events");
        assert_eq!(alert.count, 2_000);
    }
}
