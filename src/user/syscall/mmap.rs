use super::{super::memory, State};
use nix::libc;

const MAP_PRIVATE: u64 = 0x02;
const MAP_ANONYMOUS: u64 = 0x20;
const LINUX_ENOMEM: u64 = (-12_i64) as u64;
const LINUX_EINVAL: u64 = (-22_i64) as u64;

pub(super) fn handle(state: &State, arguments: [u64; 6]) -> Result<u64, &'static str> {
    let [address, length, protection, flags, fd, offset] = arguments;
    if flags != MAP_PRIVATE | MAP_ANONYMOUS {
        return Err("mmap: only MAP_PRIVATE | MAP_ANONYMOUS is supported");
    }
    let native_protection = memory::protection(protection)
        .ok_or("mmap: only PROT_NONE, PROT_READ and PROT_WRITE are supported")?;
    if fd as u32 as i32 != -1 {
        return Err("mmap: anonymous mappings require fd=-1");
    }
    if offset != 0 {
        return Err("mmap: only offset=0 is supported");
    }
    if length == 0 {
        return Ok(LINUX_EINVAL);
    }
    let Some(length) = usize::try_from(length)
        .ok()
        .and_then(|length| length.checked_add(state.page_size - 1))
        .map(|length| length & !(state.page_size - 1))
        .filter(|length| *length <= isize::MAX as usize)
    else {
        return Ok(LINUX_ENOMEM);
    };
    let address = usize::try_from(address)
        .map_err(|_| "mmap: address exceeds the native pointer size")?
        & !(state.page_size - 1);
    let result = unsafe {
        libc::mmap(
            address as *mut libc::c_void,
            length,
            native_protection,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            memory::TAG_FLAGS,
            0,
        )
    };
    if result != libc::MAP_FAILED {
        return Ok(result as usize as u64);
    }
    memory::last_error()
}
