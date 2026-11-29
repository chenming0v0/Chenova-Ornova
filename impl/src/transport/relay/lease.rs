// SPDX-License-Identifier: AGPL-3.0-only
use crate::{CancelHandle, Error, Result};
use std::{
    sync::{Arc, Mutex},
    time::Instant,
};

/// 仅接受业务层已经核验的共同媒体截止；TURN Refresh不调用本接口。
#[derive(Clone)]
pub struct AllocationLease {
    deadline: Arc<Mutex<Instant>>,
    cancel: CancelHandle,
}
impl AllocationLease {
    pub(super) fn new(deadline: Instant, cancel: CancelHandle) -> Self {
        Self {
            deadline: Arc::new(Mutex::new(deadline)),
            cancel,
        }
    }
    pub fn confirm_until(&self, confirmed: Instant) -> Result<()> {
        let mut deadline = self.deadline.lock().map_err(|_| Error::Unavailable)?;
        if self.cancel.is_cancelled() || Instant::now() >= *deadline {
            self.cancel.cancel();
            return Err(Error::SessionExpired);
        }
        if confirmed < *deadline {
            return Err(Error::AuthorizationDenied);
        }
        *deadline = confirmed;
        Ok(())
    }
    pub fn is_live(&self) -> bool {
        if self.cancel.is_cancelled() || Instant::now() >= *self.deadline.lock().unwrap() {
            self.cancel.cancel();
            false
        } else {
            true
        }
    }
}
