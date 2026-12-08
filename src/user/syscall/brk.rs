use super::{super::memory, State};
use nix::libc;
use std::sync::atomic::{AtomicUsize, Ordering};

unsafe extern "C" {
    static mach_task_self_: libc::mach_port_t;
    fn mach_vm_allocate(task: libc::mach_port_t, address: *mut u64, size: u64, flags: i32) -> i32;
    fn mach_vm_deallocate(task: libc::mach_port_t, address: u64, size: u64) -> i32;
}

pub(super) struct Heap {
    start: usize,
    current: AtomicUsize,
    page_size: usize,
}

impl Heap {
    pub(super) fn new(start: usize, page_size: usize) -> Self {
        debug_assert!(page_size.is_power_of_two() && start.is_multiple_of(page_size));
        Self {
            start,
            current: AtomicUsize::new(start),
            page_size,
        }
    }

    fn page_end(&self, address: usize) -> Option<usize> {
        address
            .checked_add(self.page_size - 1)
            .map(|end| end & !(self.page_size - 1))
    }
}

impl Drop for Heap {
    fn drop(&mut self) {
        let current = *self.current.get_mut();
        if let Some(end) = self.page_end(current)
            && end > self.start
            && memory::check_guest_unmap_range(self.start, end - self.start)
        {
            unsafe {
                mach_vm_deallocate(
                    mach_task_self_,
                    self.start as u64,
                    (end - self.start) as u64,
                );
            }
        }
    }
}

pub(super) fn handle(state: &State, address: u64) -> u64 {
    let heap = &state.heap;
    let current = heap.current.load(Ordering::Relaxed);
    let Ok(address) = usize::try_from(address) else {
        return current as u64;
    };
    if address < heap.start {
        return current as u64;
    }
    let Some(new_end) = heap.page_end(address) else {
        return current as u64;
    };
    let old_end = heap.page_end(current).unwrap();
    if new_end > old_end {
        let mut base = old_end as u64;
        let size = (new_end - old_end) as u64;
        let result =
            unsafe { mach_vm_allocate(mach_task_self_, &mut base, size, memory::TAG_FLAGS) };
        if result != 0 {
            return current as u64;
        }
        if base != old_end as u64 {
            unsafe { mach_vm_deallocate(mach_task_self_, base, size) };
            return current as u64;
        }
    } else if new_end < old_end
        && (!memory::check_guest_unmap_range(new_end, old_end - new_end)
            || unsafe {
                mach_vm_deallocate(mach_task_self_, new_end as u64, (old_end - new_end) as u64)
            } != 0)
    {
        return current as u64;
    }
    heap.current.store(address, Ordering::Relaxed);
    address as u64
}
