use super::super::memory;
use nix::libc;

const TIOCGWINSZ: u32 = 0x5413;

pub(super) fn handle(arguments: [u64; 6]) -> Result<u64, &'static str> {
    let [fd, request, buffer, ..] = arguments;
    if request as u32 != TIOCGWINSZ {
        return Err("ioctl: unsupported Linux request");
    }
    let mut native: libc::winsize = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(fd as libc::c_int, libc::TIOCGWINSZ, &mut native) } < 0 {
        let error = match unsafe { *libc::__error() } {
            libc::EPERM => 1,
            libc::EINTR => 4,
            libc::EIO => 5,
            libc::ENXIO => 6,
            libc::EBADF => 9,
            libc::EAGAIN => 11,
            libc::ENOMEM => 12,
            libc::EACCES => 13,
            libc::EFAULT => 14,
            libc::ENODEV => 19,
            libc::EINVAL => 22,
            libc::ENOTTY => 25,
            libc::ENOTSUP => 95,
            _ => return Err("ioctl: unrecognised Darwin errno"),
        };
        return Ok((-i64::from(error)) as u64);
    }
    let guest = [
        native.ws_row,
        native.ws_col,
        native.ws_xpixel,
        native.ws_ypixel,
    ];
    let Ok(address) = usize::try_from(buffer) else {
        return Ok((-14_i64) as u64);
    };
    if !memory::check_guest_range(address, std::mem::size_of_val(&guest), libc::PROT_WRITE) {
        return Ok((-14_i64) as u64);
    }
    unsafe { std::ptr::write_unaligned(address as *mut [u16; 4], guest) };
    Ok(0)
}
