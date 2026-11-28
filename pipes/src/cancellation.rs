use ::tokio::sync::watch;
use std::future::Future;

/// A shared signal for abandoning a pipe and waking its pending I/O.
#[derive(Clone, Default)]
pub struct PipeCancellation(watch::Sender<bool>);

impl PipeCancellation {
    pub fn cancel(&self) {
        self.0.send_replace(true);
    }

    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }

    /// Return None on cancellation. A partially read or written record must be discarded.
    pub async fn run<T>(&self, operation: impl Future<Output = T>) -> Option<T> {
        let mut cancelled = self.0.subscribe();
        ::tokio::select! {
            biased;
            _ = cancelled.wait_for(|cancelled| *cancelled) => None,
            result = operation => Some(result),
        }
    }
}
