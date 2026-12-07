mod brk;
mod set_tid_address;

use std::sync::atomic::AtomicU64;

pub(super) struct State {
    tid: u32,
    clear_child_tid: AtomicU64,
    heap: brk::Heap,
}

impl State {
    pub(super) fn new(tid: u32, program_break: usize, page_size: usize) -> Self {
        Self {
            tid,
            clear_child_tid: AtomicU64::new(0),
            heap: brk::Heap::new(program_break, page_size),
        }
    }
}

pub(super) fn dispatch(state: &State, number: u32, arguments: [u64; 6]) -> Option<u64> {
    match number {
        96 => Some(set_tid_address::handle(state, arguments[0])),
        214 => Some(brk::handle(state, arguments[0])),
        _ => None,
    }
}
