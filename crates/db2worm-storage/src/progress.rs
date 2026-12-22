use std::time::{Duration, Instant};

use crate::backend::{TransferDirection, TransferProgress, TransferProgressCallback};

/// Minimum byte delta between intermediate progress updates (1 MiB).
const PROGRESS_MIN_BYTE_DELTA: u64 = 1024 * 1024;
/// Minimum wall-clock interval between intermediate progress updates (250 ms).
const PROGRESS_MIN_INTERVAL: Duration = Duration::from_millis(250);

/// Throttles high-frequency chunk completions into smooth, bounded UI progress events.
/// Always emits the initial `0`-byte start event and the final completion event.
pub(crate) struct ProgressThrottle {
    cb: Option<TransferProgressCallback>,
    direction: TransferDirection,
    total_bytes: u64,
    last_emitted_bytes: u64,
    last_emitted_at: Option<Instant>,
}

impl ProgressThrottle {
    #[must_use]
    pub(crate) fn new(
        cb: Option<TransferProgressCallback>,
        direction: TransferDirection,
        total_bytes: u64,
    ) -> Self {
        let mut this = Self {
            cb,
            direction,
            total_bytes,
            last_emitted_bytes: 0,
            last_emitted_at: None,
        };
        this.emit_start();
        this
    }

    fn emit_start(&mut self) {
        if let Some(ref cb) = self.cb {
            cb(TransferProgress {
                direction: self.direction,
                bytes_done: 0,
                total_bytes: self.total_bytes,
                plan: None,
            });
            self.last_emitted_at = Some(Instant::now());
        }
    }

    pub(crate) fn on_bytes(&mut self, bytes_done: u64) {
        let Some(ref cb) = self.cb else {
            return;
        };
        let now = Instant::now();
        let delta = bytes_done.saturating_sub(self.last_emitted_bytes);
        let time_due = self
            .last_emitted_at
            .is_none_or(|prev| now.duration_since(prev) >= PROGRESS_MIN_INTERVAL);
        let reached_end = self.total_bytes > 0 && bytes_done >= self.total_bytes;
        if delta >= PROGRESS_MIN_BYTE_DELTA || time_due || reached_end {
            cb(TransferProgress {
                direction: self.direction,
                bytes_done,
                total_bytes: self.total_bytes.max(bytes_done),
                plan: None,
            });
            self.last_emitted_bytes = bytes_done;
            self.last_emitted_at = Some(now);
        }
    }

    pub(crate) fn finish(&mut self, final_bytes: u64) {
        let Some(ref cb) = self.cb else {
            return;
        };
        let total = self.total_bytes.max(final_bytes);
        if self.last_emitted_bytes != final_bytes || self.last_emitted_at.is_none() {
            cb(TransferProgress {
                direction: self.direction,
                bytes_done: final_bytes,
                total_bytes: total,
                plan: None,
            });
            self.last_emitted_bytes = final_bytes;
            self.last_emitted_at = Some(Instant::now());
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[test]
    fn progress_throttle_emits_start_intermediate_and_finish_without_spam() {
        let events: Arc<Mutex<Vec<TransferProgress>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let cb: TransferProgressCallback = Arc::new(move |ev| {
            sink.lock().unwrap().push(ev);
        });

        let mut throttle =
            ProgressThrottle::new(Some(cb), TransferDirection::Upload, 3 * 1024 * 1024);
        // Small increment below 1 MiB immediately after start is suppressed
        throttle.on_bytes(64 * 1024);
        assert_eq!(events.lock().unwrap().len(), 1);

        // Crossing 1 MiB emits an intermediate event
        throttle.on_bytes(1024 * 1024);
        assert_eq!(events.lock().unwrap().len(), 2);

        // Finish emits final exact byte total once
        throttle.finish(3 * 1024 * 1024);
        throttle.finish(3 * 1024 * 1024);
        let captured = events.lock().unwrap();
        assert_eq!(captured.len(), 3);
        assert_eq!(captured[0].bytes_done, 0);
        assert_eq!(captured[1].bytes_done, 1024 * 1024);
        assert_eq!(captured[2].bytes_done, 3 * 1024 * 1024);
        assert_eq!(captured[2].total_bytes, 3 * 1024 * 1024);
        assert_eq!(captured[2].direction, TransferDirection::Upload);
    }
}
