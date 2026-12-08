mod termios;

use super::super::memory;
use nix::libc;

const TCGETS: u32 = 0x5401;
const TCSETS: u32 = 0x5402;
const TIOCGPGRP: u32 = 0x540f;
const TIOCSPGRP: u32 = 0x5410;
const TIOCGWINSZ: u32 = 0x5413;

pub(super) fn handle(arguments: [u64; 6]) -> Result<u64, &'static str> {
    let [fd, request, buffer, ..] = arguments;
    let fd = fd as libc::c_int;
    match request as u32 {
        TCGETS => termios::get(fd, buffer),
        TCSETS => termios::set(fd, buffer),
        TIOCGPGRP => {
            if unsafe { libc::isatty(fd) } == 0 {
                return native_error();
            }
            let mut group: libc::c_int = 0;
            if unsafe { libc::ioctl(fd, libc::TIOCGPGRP, &mut group) } < 0 {
                return native_error();
            }
            copy_result(buffer, group)
        }
        TIOCSPGRP => {
            if unsafe { libc::isatty(fd) } == 0 {
                return native_error();
            }
            let Ok(address) = usize::try_from(buffer) else {
                return Ok((-14_i64) as u64);
            };
            if !memory::check_guest_range(address, std::mem::size_of::<i32>(), libc::PROT_READ) {
                return Ok((-14_i64) as u64);
            }
            let group = unsafe { std::ptr::read_unaligned(address as *const i32) };
            if unsafe { libc::ioctl(fd, libc::TIOCSPGRP, &group) } < 0 {
                return native_error();
            }
            Ok(0)
        }
        TIOCGWINSZ => {
            let mut native: libc::winsize = unsafe { std::mem::zeroed() };
            if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut native) } < 0 {
                return native_error();
            }
            copy_result(
                buffer,
                [
                    native.ws_row,
                    native.ws_col,
                    native.ws_xpixel,
                    native.ws_ypixel,
                ],
            )
        }
        _ => Err("ioctl: unsupported Linux request"),
    }
}

fn native_error() -> Result<u64, &'static str> {
    let error = match unsafe { *libc::__error() } {
        libc::EPERM => 1,
        libc::ESRCH => 3,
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
    Ok((-i64::from(error)) as u64)
}

fn copy_result<T: Copy>(buffer: u64, guest: T) -> Result<u64, &'static str> {
    let Ok(address) = usize::try_from(buffer) else {
        return Ok((-14_i64) as u64);
    };
    if !memory::check_guest_range(address, std::mem::size_of_val(&guest), libc::PROT_WRITE) {
        return Ok((-14_i64) as u64);
    }
    unsafe { std::ptr::write_unaligned(address as *mut T, guest) };
    Ok(0)
}
