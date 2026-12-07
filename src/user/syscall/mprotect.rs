use super::super::memory;
use super::State;
use nix::libc;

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
    let Some((address, length, end)) = usize::try_from(address)
        .ok()
        .zip(usize::try_from(length).ok())
        .and_then(|(address, length)| {
            let length = length.checked_add(state.page_size - 1)? & !(state.page_size - 1);
            let end = address.checked_add(length)?;
            (length <= isize::MAX as usize).then_some((address, length, end))
        })
    else {
        return Ok((-12_i64) as u64);
    };
    check_guest_range(address, end)?;
    if unsafe { libc::mprotect(address as *mut libc::c_void, length, native) } == 0 {
        Ok(0)
    } else {
        memory::last_error()
    }
}

fn check_guest_range(mut address: usize, end: usize) -> Result<(), &'static str> {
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
        if result != 0 || count != info.len() as u32 {
            return Err("mprotect: cannot identify the target mapping");
        }
        let next = start
            .checked_add(size)
            .and_then(|next| usize::try_from(next).ok())
            .filter(|next| *next > address);
        if start > address as u64 || info[1] as u32 != memory::GUEST_TAG || next.is_none() {
            return Err("mprotect: range is not entirely guest-owned memory");
        }
        address = next.unwrap().min(end);
    }
    Ok(())
}
