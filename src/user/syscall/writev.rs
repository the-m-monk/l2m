use super::{super::memory, State, write};
use nix::libc;
use std::mem::{MaybeUninit, size_of};

const IOV_MAX: usize = 1024;
const LINUX_EBADF: u64 = (-9_i64) as u64;
const LINUX_EFAULT: u64 = (-14_i64) as u64;
const LINUX_EINVAL: u64 = (-22_i64) as u64;
const UNKNOWN_ERROR: &str = "writev: unrecognised Darwin errno";

#[repr(C)]
#[derive(Clone, Copy)]
struct Iovec {
    base: u64,
    length: u64,
}

const _: () = assert!(size_of::<Iovec>() == 16);

pub(super) fn handle(state: &State, arguments: [u64; 6]) -> Result<u64, &'static str> {
    let [fd, vectors, count, ..] = arguments;
    let fd = fd as libc::c_int;
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return write::native_result(-1, UNKNOWN_ERROR);
    }
    if flags & libc::O_ACCMODE == libc::O_RDONLY {
        return Ok(LINUX_EBADF);
    }
    let count = count as u32 as usize;
    if count > IOV_MAX {
        return Ok(LINUX_EINVAL);
    }
    if count == 0 {
        return Ok(0);
    }
    let Ok(vectors) = usize::try_from(vectors) else {
        return Ok(LINUX_EFAULT);
    };
    if !memory::check_guest_range(vectors, count * size_of::<Iovec>(), libc::PROT_READ) {
        return Ok(LINUX_EFAULT);
    }
    let mut storage = MaybeUninit::<[libc::iovec; IOV_MAX]>::uninit();
    let native = storage.as_mut_ptr().cast::<libc::iovec>();
    for index in 0..count {
        let guest = unsafe {
            std::ptr::read_unaligned((vectors + index * size_of::<Iovec>()) as *const Iovec)
        };
        if guest.length > isize::MAX as u64 {
            return Ok(LINUX_EINVAL);
        }
        let Ok(base) = usize::try_from(guest.base) else {
            return Ok(LINUX_EFAULT);
        };
        unsafe {
            native.add(index).write(libc::iovec {
                iov_base: base as *mut libc::c_void,
                iov_len: guest.length as usize,
            });
        }
    }
    let mut remaining = (i32::MAX as usize) & !(state.page_size - 1);
    let mut total = 0;
    for index in 0..count {
        let vector = unsafe { &mut *native.add(index) };
        let base = vector.iov_base as usize;
        if base.checked_add(vector.iov_len).is_none() {
            return Ok(LINUX_EFAULT);
        }
        vector.iov_len = vector.iov_len.min(remaining);
        if !memory::check_guest_range(base, vector.iov_len, libc::PROT_READ) {
            return Ok(LINUX_EFAULT);
        }
        if vector.iov_len == 0 {
            vector.iov_base = std::ptr::null_mut();
        }
        remaining -= vector.iov_len;
        total += vector.iov_len;
    }
    if total == 0 {
        return Ok(0);
    }
    let result = unsafe { libc::writev(fd, native, count as libc::c_int) };
    write::native_result(result, UNKNOWN_ERROR)
}
