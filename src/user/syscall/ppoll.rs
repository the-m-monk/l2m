use super::{
    super::{
        memory, signals,
        wait::{
            self, Error,
            deadline::{Deadline, Timespec},
        },
    },
    State,
};
use nix::libc;
use std::{mem::size_of, sync::atomic::Ordering};

pub(super) fn handle(state: &State, arguments: [u64; 6]) -> Result<u64, &'static str> {
    let _critical = signals::Critical::enter()?;
    let [fds, count, timeout, mask, size, ..] = arguments;
    let setup = (|| {
        let timeout_value = if timeout == 0 {
            None
        } else {
            Some(read::<Timespec>(timeout)?)
        };
        let deadline = Deadline::new(timeout_value)?;
        let logical_mask = if mask == 0 {
            state.signals.mask.load(Ordering::Relaxed)
        } else {
            if size != 8 {
                return Err(Error::Linux(22));
            }
            read::<u64>(mask)? & !signals::UNBLOCKABLE
        };
        Ok((deadline, logical_mask))
    })();
    let (deadline, logical_mask) = match setup {
        Ok(value) => value,
        Err(error) => return error.result(),
    };
    let result = poll(state, fds, count as u32 as usize, &deadline, logical_mask);
    if timeout != 0 && deadline.updates_timeout() {
        match deadline.remaining() {
            Ok(Some(left)) => {
                if let Ok(address) = usize::try_from(timeout)
                    && memory::check_guest_range(address, size_of::<Timespec>(), libc::PROT_WRITE)
                {
                    unsafe { std::ptr::write_unaligned(address as *mut Timespec, left) };
                }
            }
            Err(error) => return error.result(),
            _ => (),
        }
    }
    match result {
        Ok(count) => Ok(count as u64),
        Err(error) => error.result(),
    }
}

fn read<T: Copy>(address: u64) -> Result<T, Error> {
    let address = usize::try_from(address).map_err(|_| Error::Linux(14))?;
    if !memory::check_guest_range(address, size_of::<T>(), libc::PROT_READ) {
        return Err(Error::Linux(14));
    }
    Ok(unsafe { std::ptr::read_unaligned(address as *const T) })
}

fn poll(
    state: &State,
    fds: u64,
    count: usize,
    deadline: &Deadline,
    mask: u64,
) -> Result<usize, Error> {
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return Err(Error::last());
    }
    if count as u64 > limit.rlim_cur {
        return Err(Error::Linux(22));
    }
    let address = usize::try_from(fds).map_err(|_| Error::Linux(14))?;
    let bytes = count
        .checked_mul(size_of::<wait::poll::Pollfd>())
        .ok_or(Error::Linux(14))?;
    if !memory::check_guest_range(address, bytes, libc::PROT_READ) {
        return Err(Error::Linux(14));
    }
    let mut entries = wait::poll::entries(count)?;
    for index in 0..count {
        let poll = unsafe {
            std::ptr::read_unaligned(
                (address + index * size_of::<wait::poll::Pollfd>()) as *const wait::poll::Pollfd,
            )
        };
        entries[index] = wait::poll::Entry::import(poll, index)?;
    }
    let mut backend = wait::poll::Backend::new(&state.wait, &mut entries)?;
    let mut result = backend.run(deadline, &state.signals, mask);
    for entry in backend.entries() {
        let output = address + entry.index * size_of::<wait::poll::Pollfd>() + 6;
        if !memory::check_guest_range(output, 2, libc::PROT_WRITE) {
            result = Err(Error::Linux(14));
            break;
        }
        unsafe { std::ptr::write_unaligned(output as *mut u16, entry.poll.revents) };
    }
    backend.finish()?;
    result
}
