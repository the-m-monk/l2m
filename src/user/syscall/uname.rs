use super::super::memory;
use nix::libc;

const FIELD_SIZE: usize = 65;
const FIELD_COUNT: usize = 6;

pub(super) fn handle(buffer: u64) -> Result<u64, &'static str> {
    let Ok(address) = usize::try_from(buffer) else {
        return Ok((-14_i64) as u64);
    };
    if !memory::check_guest_range(address, FIELD_SIZE * FIELD_COUNT, libc::PROT_WRITE) {
        return Ok((-14_i64) as u64);
    }
    let mut native: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut native) } != 0 {
        let error = match unsafe { *libc::__error() } {
            libc::EPERM => 1,
            libc::EINTR => 4,
            libc::ENOMEM => 12,
            libc::EACCES => 13,
            libc::EFAULT => 14,
            libc::EINVAL => 22,
            libc::ENAMETOOLONG => 36,
            _ => return Err("uname: unrecognised Darwin errno"),
        };
        return Ok((-i64::from(error)) as u64);
    }
    let mut guest = [[0_u8; FIELD_SIZE]; FIELD_COUNT];
    for (target, source) in guest.iter_mut().zip([
        &native.sysname,
        &native.nodename,
        &native.release,
        &native.version,
        &native.machine,
    ]) {
        for (target, source) in target.iter_mut().take(FIELD_SIZE - 1).zip(source) {
            if *source == 0 {
                break;
            }
            *target = *source as u8;
        }
    }
    unsafe { std::ptr::write_unaligned(address as *mut [[u8; FIELD_SIZE]; FIELD_COUNT], guest) };
    Ok(0)
}
