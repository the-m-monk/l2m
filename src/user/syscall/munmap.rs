use super::{super::memory, State};
use nix::libc;

const LINUX_EINVAL: u64 = (-22_i64) as u64;

pub(super) fn handle(state: &State, arguments: [u64; 6]) -> Result<u64, &'static str> {
    let [address, length, ..] = arguments;
    if length == 0 || !address.is_multiple_of(state.page_size as u64) {
        return Ok(LINUX_EINVAL);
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
        return Ok(LINUX_EINVAL);
    };
    if !memory::check_guest_unmap_range(address, length) {
        return Err("munmap: range overlaps non-guest memory or cannot be inspected");
    }
    if unsafe { libc::munmap(address as *mut libc::c_void, length) } == 0 {
        Ok(0)
    } else {
        memory::last_error()
    }
}
