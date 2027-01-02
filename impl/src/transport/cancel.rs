// SPDX-License-Identifier: AGPL-3.0-only
use tokio::sync::watch;

#[derive(Clone)]
pub struct CancelHandle(watch::Sender<bool>);
impl Default for CancelHandle {
    fn default() -> Self {
        Self::new()
    }
}
impl CancelHandle {
    pub fn new() -> Self {
        Self(watch::channel(false).0)
    }
    pub fn cancel(&self) {
        self.0.send_replace(true);
    }
    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }
    pub(crate) async fn cancelled(&self) {
        let mut rx = self.0.subscribe();
        loop {
            if *rx.borrow_and_update() {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }
}
