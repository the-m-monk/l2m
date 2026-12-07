use super::State;
use nix::libc;

const MAP_PRIVATE: u64 = 0x02;
const MAP_ANONYMOUS: u64 = 0x20;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const LINUX_ENOMEM: u64 = (-12_i64) as u64;
const LINUX_EINVAL: u64 = (-22_i64) as u64;

pub(super) fn handle(state: &State, arguments: [u64; 6]) -> Result<u64, &'static str> {
    let [address, length, protection, flags, fd, offset] = arguments;
    if flags != MAP_PRIVATE | MAP_ANONYMOUS {
        return Err("mmap: only MAP_PRIVATE | MAP_ANONYMOUS is supported");
    }
    if protection & !(PROT_READ | PROT_WRITE) != 0 {
        return Err("mmap: only PROT_NONE, PROT_READ and PROT_WRITE are supported");
    }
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
    let mut native_protection = libc::PROT_NONE;
    if protection & PROT_READ != 0 {
        native_protection |= libc::PROT_READ;
    }
    if protection & PROT_WRITE != 0 {
        native_protection |= libc::PROT_WRITE;
    }
    let result = unsafe {
        libc::mmap(
            address as *mut libc::c_void,
            length,
            native_protection,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    if result != libc::MAP_FAILED {
        return Ok(result as usize as u64);
    }
    let error = match unsafe { *libc::__error() } {
        libc::EPERM => 1,
        libc::EINTR => 4,
        libc::ENXIO => 6,
        libc::EBADF => 9,
        libc::EAGAIN => 11,
        libc::ENOMEM => 12,
        libc::EACCES => 13,
        libc::EFAULT => 14,
        libc::ENODEV => 19,
        libc::EINVAL => 22,
        libc::EMFILE => 24,
        libc::EOVERFLOW => 75,
        libc::ENOTSUP => 95,
        _ => return Err("mmap: unhandled Darwin errno"),
    };
    Ok((-i64::from(error)) as u64)
}
