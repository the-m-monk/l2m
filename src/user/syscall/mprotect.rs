use super::super::memory;
use super::State;
use nix::libc;

pub(super) fn handle(state: &State, arguments: [u64; 6]) -> Result<u64, &'static str> {
    let [address, length, protection, ..] = arguments;
    let native = memory::protection(protection)
        .ok_or("mprotect: only PROT_NONE, PROT_READ and PROT_WRITE are supported")?;
    if !address.is_multiple_of(state.page_size as u64) {
        return Ok((-22_i64) as u64);
    }
    if length == 0 {
        return Ok(0);
    }
    let Some((address, length)) = usize::try_from(address)
        .ok()
        .zip(usize::try_from(length).ok())
        .and_then(|(address, length)| {
            let length = length.checked_add(state.page_size - 1)? & !(state.page_size - 1);
            address.checked_add(length)?;
            (length <= isize::MAX as usize).then_some((address, length))
        })
    else {
        return Ok((-12_i64) as u64);
    };
    if !memory::check_guest_range(address, length, libc::PROT_NONE) {
        return Err("mprotect: range is not entirely guest-owned memory");
    }
    if unsafe { libc::mprotect(address as *mut libc::c_void, length, native) } == 0 {
        Ok(0)
    } else {
        memory::last_error()
    }
}
