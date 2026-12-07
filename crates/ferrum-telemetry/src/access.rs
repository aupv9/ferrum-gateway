use std::{
    io::{self, Write},
    sync::mpsc::{self, Receiver, SyncSender},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::Serialize;

use crate::{Metrics, safe_id};

const LOG_QUEUE_CAPACITY: usize = 1024;
/// How long the writer lets lines pile up behind the first one before it writes them together.
/// While the writer sleeps instead of waiting on the queue, a sender needs no wake-up, so the
/// request path pays neither the futex wake nor (on the writer side) one `write(2)` per request
/// (F-045). A line reaches stderr at most this long after the request finished.
const LOG_COALESCE: Duration = Duration::from_millis(2);
/// Upper bound of one batched write, so a burst cannot grow a single buffer without limit.
const LOG_BATCH_MAX_BYTES: usize = 64 * 1024;

/// Fixed error categories keep exception details and request data out of access logs.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    Client,
    Upstream,
    Timeout,
    Internal,
    Cancelled,
}

/// One gateway access event. Route and upstream refer to configured IDs.
pub struct AccessLog<'a> {
    pub request_id: u64,
    pub route: Option<&'a str>,
    pub revision: u64,
    pub upstream: Option<&'a str>,
    pub status: Option<u16>,
    pub total: Duration,
    pub upstream_time: Option<Duration>,
    pub bytes: u64,
    pub error_class: Option<ErrorClass>,
    /// Owning tenant of the matched route (delegated mode only). Omitted from the JSON when
    /// `None`, so single-tenant log lines are unchanged.
    pub tenant: Option<&'a str>,
}

#[derive(Serialize)]
struct JsonLine<'a> {
    timestamp: u128,
    request_id: u64,
    route: Option<&'a str>,
    revision: u64,
    upstream: Option<&'a str>,
    status: Option<u16>,
    total_ms: f64,
    upstream_ms: Option<f64>,
    bytes: u64,
    error_class: Option<ErrorClass>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tenant: Option<&'a str>,
}

impl AccessLog<'_> {
    /// Write one JSON line. The timestamp is Unix milliseconds.
    pub fn write_json_line(&self, mut writer: impl Write) -> io::Result<()> {
        writer.write_all(&self.encode()?)
    }

    fn encode(&self) -> io::Result<Vec<u8>> {
        let record = JsonLine {
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            request_id: self.request_id,
            route: safe_id(self.route),
            revision: self.revision,
            upstream: safe_id(self.upstream),
            status: self.status,
            total_ms: self.total.as_secs_f64() * 1000.0,
            upstream_ms: self.upstream_time.map(|time| time.as_secs_f64() * 1000.0),
            bytes: self.bytes,
            error_class: self.error_class,
            tenant: safe_id(self.tenant),
        };
        let mut line = serde_json::to_vec(&record)?;
        line.push(b'\n');
        Ok(line)
    }
}

/// Writer loop of the access log: take a line, give the senders `coalesce` to queue more behind
/// it, then write everything queued (up to [`LOG_BATCH_MAX_BYTES`]) with as few writes as the
/// output allows. Order is the queue order. `dropped` is called once per line that the output
/// failed to take; a line cut by a failing write counts as dropped. Returns when every sender is
/// gone and the queue is empty, so nothing queued before the close is lost.
fn write_batches(
    receiver: &Receiver<Vec<u8>>,
    mut output: impl Write,
    coalesce: Duration,
    mut dropped: impl FnMut(),
) {
    let mut backlog = false;
    while let Ok(first) = receiver.recv() {
        let mut batch = first;
        let mut ends = vec![batch.len()];
        // Coalesce only after the queue ran dry. Behind a full batch the next lines are already
        // queued, and sleeping there would cap the writer at one batch per `coalesce` and drop
        // lines at high request rates.
        if !backlog {
            thread::sleep(coalesce);
        }
        while batch.len() < LOG_BATCH_MAX_BYTES {
            let Ok(line) = receiver.try_recv() else {
                break;
            };
            batch.extend_from_slice(&line);
            ends.push(batch.len());
        }
        backlog = batch.len() >= LOG_BATCH_MAX_BYTES;
        let mut written = 0;
        while written < batch.len() {
            match output.write(&batch[written..]) {
                Ok(0) => break,
                Ok(n) => written += n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        for _ in ends.iter().filter(|&&end| end > written) {
            dropped();
        }
    }
}

/// Writes access logs from one bounded queue so workers never wait on stderr.
#[derive(Clone)]
pub struct AccessLogger {
    sender: SyncSender<Vec<u8>>,
    metrics: Metrics,
}

impl AccessLogger {
    /// Start a single writer shared by all clones.
    pub fn stderr(metrics: &Metrics) -> io::Result<Self> {
        let (sender, receiver) = mpsc::sync_channel::<Vec<u8>>(LOG_QUEUE_CAPACITY);
        let writer_metrics = metrics.clone();
        thread::Builder::new()
            .name("ferrum-access-log".into())
            .spawn(move || {
                write_batches(&receiver, io::stderr(), LOG_COALESCE, || {
                    writer_metrics.record_dropped_access_log();
                });
            })?;
        Ok(Self {
            sender,
            metrics: metrics.clone(),
        })
    }

    /// Enqueue an event, dropping and counting it when the queue is full or closed.
    pub fn log(&self, record: &AccessLog<'_>) {
        if record
            .encode()
            .is_ok_and(|line| self.sender.try_send(line).is_ok())
        {
            return;
        }
        self.metrics.record_dropped_access_log();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> AccessLog<'static> {
        AccessLog {
            request_id: 5,
            route: Some("orders-v2"),
            revision: 3,
            upstream: Some("/temporary?credential=private\n"),
            status: Some(502),
            total: Duration::from_millis(40),
            upstream_time: Some(Duration::from_millis(35)),
            bytes: 18,
            error_class: Some(ErrorClass::Upstream),
            tenant: None,
        }
    }

    #[test]
    fn json_line_contains_only_safe_event_fields() {
        let mut output = Vec::new();
        event().write_json_line(&mut output).unwrap();
        assert_eq!(output.iter().filter(|&&byte| byte == b'\n').count(), 1);
        assert_eq!(output.last(), Some(&b'\n'));
        let json: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert!(json["timestamp"].as_u64().unwrap() > 0);
        assert_eq!(json["route"], "orders-v2");
        assert!(json["upstream"].is_null());
        assert_eq!(json["error_class"], "upstream");
        assert_eq!(json["status"], 502);
        assert_eq!(json["total_ms"], 40.0);
        assert_eq!(json["upstream_ms"], 35.0);
        assert_eq!(json["request_id"], 5);
        assert_eq!(json["revision"], 3);
        assert_eq!(json["bytes"], 18);
        assert!(!String::from_utf8(output).unwrap().contains("credential"));
    }

    #[test]
    fn a_full_or_closed_log_queue_counts_drops() {
        let metrics = Metrics::new(1);
        let (sender, receiver) = mpsc::sync_channel(1);
        let logger = AccessLogger {
            sender,
            metrics: metrics.clone(),
        };
        logger.log(&event());
        logger.log(&event());
        assert!(receiver.try_recv().is_ok());
        assert!(receiver.try_recv().is_err());
        assert!(
            metrics
                .render_prometheus()
                .contains("access_log_dropped_total 1\n")
        );

        drop(receiver);
        logger.log(&event());
        assert!(
            metrics
                .render_prometheus()
                .contains("access_log_dropped_total 2\n")
        );
    }

    /// Output that records every `write` call separately.
    struct CallLog(std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>);

    impl Write for CallLog {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().push(buf.to_vec());
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    // F-045: the writer groups queued lines into few writes and loses none and reorders none.
    #[test]
    fn f045_access_log_writer_batches_lines_in_order_and_flushes_on_close() {
        let (sender, receiver) = mpsc::sync_channel::<Vec<u8>>(256);
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        for i in 0..200 {
            sender.send(format!("line {i}\n").into_bytes()).unwrap();
        }
        drop(sender);
        let mut dropped = 0;
        write_batches(
            &receiver,
            CallLog(calls.clone()),
            Duration::from_millis(1),
            || dropped += 1,
        );
        let calls = calls.lock().unwrap();
        let all: Vec<u8> = calls.iter().flatten().copied().collect();
        let expected: String = (0..200).map(|i| format!("line {i}\n")).collect();
        assert_eq!(String::from_utf8(all).unwrap(), expected);
        assert_eq!(dropped, 0);
        assert!(
            calls.len() < 20,
            "200 queued lines must not cost one write each, got {} writes",
            calls.len()
        );
    }

    // F-045 (review R7-6): many concurrent producers through a small queue (back-pressure
    // included): every line arrives exactly once, whole, and in each producer's own order.
    #[test]
    fn f045_access_log_writer_keeps_every_line_whole_under_concurrent_producers() {
        const PRODUCERS: usize = 8;
        const LINES: usize = 500;
        let (sender, receiver) = mpsc::sync_channel::<Vec<u8>>(64);
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer_calls = calls.clone();
        let writer = thread::spawn(move || {
            let mut dropped = 0;
            write_batches(
                &receiver,
                CallLog(writer_calls),
                Duration::from_millis(1),
                || dropped += 1,
            );
            dropped
        });
        let producers: Vec<_> = (0..PRODUCERS)
            .map(|p| {
                let sender = sender.clone();
                thread::spawn(move || {
                    for i in 0..LINES {
                        sender
                            .send(format!("{{\"p\":{p},\"i\":{i}}}\n").into_bytes())
                            .unwrap();
                    }
                })
            })
            .collect();
        drop(sender);
        for producer in producers {
            producer.join().unwrap();
        }
        assert_eq!(writer.join().unwrap(), 0);
        let all: Vec<u8> = calls.lock().unwrap().iter().flatten().copied().collect();
        let text = String::from_utf8(all).unwrap();
        let mut next = [0usize; PRODUCERS];
        let mut total = 0;
        for line in text.lines() {
            let value: serde_json::Value = serde_json::from_str(line).expect("whole JSON line");
            let p = usize::try_from(value["p"].as_u64().unwrap()).unwrap();
            let i = usize::try_from(value["i"].as_u64().unwrap()).unwrap();
            assert_eq!(i, next[p], "producer {p} lines out of order or missing");
            next[p] += 1;
            total += 1;
        }
        assert_eq!(total, PRODUCERS * LINES);
    }

    // F-045 (lead review): with a backlog the writer drains full batches back to back. Sleeping
    // `coalesce` before every batch would cap it at one 64 KiB batch per `coalesce` (about
    // 100k lines/s at 2 ms) and drop access-log lines above that rate.
    #[test]
    fn f045_access_log_writer_drains_a_backlog_without_sleeping_per_batch() {
        let (sender, receiver) = mpsc::sync_channel::<Vec<u8>>(4096);
        let mut line = vec![b'x'; 1023];
        line.push(b'\n');
        for _ in 0..4000 {
            sender.send(line.clone()).unwrap();
        }
        drop(sender);
        let mut dropped = 0;
        let start = std::time::Instant::now();
        // about 62 full batches: sleeping 100 ms before each would take over 6 s
        write_batches(&receiver, io::sink(), Duration::from_millis(100), || {
            dropped += 1;
        });
        let elapsed = start.elapsed();
        assert_eq!(dropped, 0);
        assert!(
            elapsed < Duration::from_secs(2),
            "a queued backlog must not wait `coalesce` per batch, took {elapsed:?}"
        );
    }

    // F-045: a failing output counts every line it did not take, as the per-line writer did.
    #[test]
    fn f045_access_log_writer_counts_each_line_a_failing_output_refuses() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("closed"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (sender, receiver) = mpsc::sync_channel::<Vec<u8>>(8);
        for _ in 0..5 {
            sender.send(b"x\n".to_vec()).unwrap();
        }
        drop(sender);
        let mut dropped = 0;
        write_batches(&receiver, Broken, Duration::from_millis(1), || {
            dropped += 1;
        });
        assert_eq!(dropped, 5);
    }

    // F-030: the access log carries the owning tenant only when the route has one.
    #[test]
    fn f030_log_tenant_field_is_present_only_for_tenant_routes() {
        let mut plain = Vec::new();
        event().write_json_line(&mut plain).unwrap();
        let plain = String::from_utf8(plain).unwrap();
        assert!(
            !plain.contains("tenant"),
            "single-tenant lines must not change"
        );
        let mut tenant_event = event();
        tenant_event.tenant = Some("acme");
        let mut line = Vec::new();
        tenant_event.write_json_line(&mut line).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(json["tenant"], "acme");
        // unsafe values are dropped like every other label
        tenant_event.tenant = Some("a\nb");
        let mut unsafe_line = Vec::new();
        tenant_event.write_json_line(&mut unsafe_line).unwrap();
        assert!(!String::from_utf8(unsafe_line).unwrap().contains("a\\nb"));
    }
}
