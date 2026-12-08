use nix::libc;

pub(super) const GUEST_TAG: u32 = 255;
pub(super) const TAG_FLAGS: i32 = (GUEST_TAG << 24) as i32;

const VM_REGION_EXTENDED_INFO: i32 = 13;
const VM_REGION_EXTENDED_INFO_COUNT: usize = 9;

unsafe extern "C" {
    static mach_task_self_: libc::mach_port_t;
    fn mach_vm_region(
        task: libc::mach_port_t,
        address: *mut u64,
        size: *mut u64,
        flavor: i32,
        info: *mut i32,
        count: *mut u32,
        object: *mut libc::mach_port_t,
    ) -> i32;
    fn mach_port_deallocate(task: libc::mach_port_t, port: libc::mach_port_t) -> i32;
}

pub(super) fn check_guest_range(address: usize, length: usize, access: i32) -> bool {
    check_range(address, length, access, false)
}

pub(super) fn check_guest_unmap_range(address: usize, length: usize) -> bool {
    check_range(address, length, libc::PROT_NONE, true)
}

fn check_range(mut address: usize, length: usize, access: i32, allow_holes: bool) -> bool {
    let Some(end) = address.checked_add(length) else {
        return false;
    };
    while address < end {
        let mut start = address as u64;
        let mut size = 0;
        let mut info = [0_i32; VM_REGION_EXTENDED_INFO_COUNT];
        let mut count = info.len() as u32;
        let mut object = 0;
        let result = unsafe {
            mach_vm_region(
                mach_task_self_,
                &mut start,
                &mut size,
                VM_REGION_EXTENDED_INFO,
                info.as_mut_ptr(),
                &mut count,
                &mut object,
            )
        };
        if object != 0 {
            unsafe { mach_port_deallocate(mach_task_self_, object) };
        }
        if result == libc::KERN_INVALID_ADDRESS {
            return allow_holes;
        }
        if result != 0 || count != info.len() as u32 {
            return false;
        }
        if start >= end as u64 {
            return allow_holes;
        }
        let next = start
            .checked_add(size)
            .and_then(|next| usize::try_from(next).ok())
            .filter(|next| *next > address);
        if (!allow_holes && start > address as u64)
            || info[1] as u32 != GUEST_TAG
            || info[0] & access != access
            || next.is_none()
        {
            return false;
        }
        address = next.unwrap().min(end);
    }
    true
}

pub(super) fn protection(value: u64) -> Option<i32> {
    if value & !3 != 0 {
        return None;
    }
    let mut native = libc::PROT_NONE;
    if value & 1 != 0 {
        native |= libc::PROT_READ;
    }
    if value & 2 != 0 {
        native |= libc::PROT_WRITE;
    }
    Some(native)
}

pub(super) fn last_error() -> Result<u64, &'static str> {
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
        _ => return Err("Unrecognised Darwin memory syscall errno"),
    };
    Ok((-i64::from(error)) as u64)
}
