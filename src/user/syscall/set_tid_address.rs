use super::State;
use std::sync::atomic::Ordering;

pub(super) fn handle(state: &State, tidptr: u64) -> u64 {
    state.clear_child_tid.store(tidptr, Ordering::Relaxed);
    // TODO: Clear this address and wake a futex waiter when kernel thread-exit support exists.
    u64::from(state.tid)
}
