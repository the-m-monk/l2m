use super::{super::memory, State};
use nix::libc;

pub(super) fn handle(state: &State, arguments: [u64; 6]) -> Result<u64, &'static str> {
    let [buffer, size, ..] = arguments;
    let mut native = [0_u8; 4096];
    if unsafe { libc::getcwd(native.as_mut_ptr().cast(), native.len()) }.is_null() {
        let error = match unsafe { *libc::__error() } {
            libc::EPERM => 1,
            libc::ENOENT => 2,
            libc::EINTR => 4,
            libc::EIO => 5,
            libc::EBADF => 9,
            libc::ENOMEM => 12,
            libc::EACCES => 13,
            libc::EFAULT => 14,
            libc::ENOTDIR => 20,
            libc::EINVAL => 22,
            libc::ERANGE => 34,
            libc::ENAMETOOLONG => 36,
            _ => return Err("getcwd: unrecognised Darwin errno"),
        };
        return Ok((-i64::from(error)) as u64);
    }
    let length = native
        .iter()
        .position(|byte| *byte == 0)
        .ok_or("getcwd: Darwin returned an unterminated pathname")?;
    let path = state.root.guest_path(&native[..length])?;
    let length = path.len() + 1;
    if size < length as u64 {
        return Ok((-34_i64) as u64);
    }
    let Ok(address) = usize::try_from(buffer) else {
        return Ok((-14_i64) as u64);
    };
    if !memory::check_guest_range(address, length, libc::PROT_WRITE) {
        return Ok((-14_i64) as u64);
    }
    unsafe {
        std::ptr::copy_nonoverlapping(path.as_ptr(), address as *mut u8, path.len());
        *((address + path.len()) as *mut u8) = 0;
    }
    Ok(length as u64)
}
