use super::{breakpoints::Image, exceptions, svcpatch};
use nix::{
    fcntl::{FcntlArg, FdFlag, fcntl},
    libc,
};
use object::{
    LittleEndian, elf,
    read::elf::{FileHeader, ProgramHeader},
};
use std::{
    collections::BTreeMap,
    ffi::CStr,
    fs::{self, File},
    io::{self, Write},
    os::{fd::BorrowedFd, unix::fs::FileExt},
    path::PathBuf,
};

const BRK_IMMEDIATE: u32 = 0x4c32;
const MAGIC0: u64 = 0x4c32_4d5f_5356_4350;
const MAGIC1: u64 = 0x4252_4944_4745_5f31;
const VERSION: u64 = 1;
const PATCH: u32 = 1;
const FORGET: u32 = 2;

pub(super) unsafe fn discover(
    signal: libc::c_int,
    info: *mut libc::siginfo_t,
    context: *mut libc::c_void,
) -> bool {
    if signal != libc::SIGTRAP
        || unsafe { info.as_ref() }.is_none_or(|info| !matches!(info.si_code, 0 | 1))
    {
        return false;
    }
    let Some(context) = (unsafe { context.cast::<libc::ucontext_t>().as_mut() }) else {
        return false;
    };
    let Some(state) = (unsafe { context.uc_mcontext.as_mut() }) else {
        return false;
    };
    if state.__es.__esr >> 26 != 0x3c
        || state.__es.__esr & 0xffff != BRK_IMMEDIATE
        || state.__ss.__x[0] != MAGIC0
        || state.__ss.__x[1] != MAGIC1
        || state.__ss.__x[2] != VERSION
    {
        return false;
    }
    let Some(pc) = state.__ss.__pc.checked_add(4) else {
        return false;
    };
    state.__ss.__x[0] = entry as *const () as u64;
    state.__ss.__pc = pc;
    true
}

#[unsafe(naked)]
unsafe extern "C" fn entry(
    _operation: u32,
    _fd: libc::c_int,
    _name: *const libc::c_char,
    _bias: usize,
    _map: usize,
    _size: usize,
) -> libc::c_int {
    std::arch::naked_asm!(
        "stp x29, x30, [sp, #-96]!",
        "mov x29, sp",
        "stp x19, x20, [sp, #16]",
        "stp x0, x1, [sp, #32]",
        "stp x2, x3, [sp, #48]",
        "stp x4, x5, [sp, #64]",
        "mrs x19, tpidr_el0",
        "mov x20, x18",
        "mov x16, #20",
        "svc #0x80",
        "ldp x0, x1, [sp, #32]",
        "ldp x2, x3, [sp, #48]",
        "ldp x4, x5, [sp, #64]",
        "bl {execute}",
        "msr tpidr_el0, x19",
        "mov x18, x20",
        "ldp x19, x20, [sp, #16]",
        "ldp x29, x30, [sp], #96",
        "ret",
        execute = sym execute,
    );
}

unsafe extern "C" fn execute(
    operation: u32,
    fd: libc::c_int,
    name: *const libc::c_char,
    bias: usize,
    map: usize,
    size: usize,
) -> libc::c_int {
    let result = std::panic::catch_unwind(|| -> io::Result<()> {
        let end = map
            .checked_add(size)
            .filter(|end| *end > map)
            .ok_or_else(|| invalid("Invalid rtld mapping range"))?;
        match operation {
            PATCH => {
                let name = if name.is_null() {
                    format!("<rtld fd {fd}>")
                } else {
                    unsafe { CStr::from_ptr(name) }
                        .to_string_lossy()
                        .into_owned()
                };
                unsafe { patch_mapping(fd, name, bias, map, end) }
            }
            FORGET => exceptions::update_image(None, map, end),
            _ => Err(invalid("Unknown rtld bridge operation")),
        }
    });
    match result {
        Ok(Ok(())) => 0,
        Ok(Err(error)) => {
            eprintln!("l2m rtld bridge: {error}");
            -1
        }
        Err(_) => {
            eprintln!("l2m rtld bridge: native callback panicked");
            -1
        }
    }
}

struct Scratch {
    path: PathBuf,
    file: File,
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn copy_fd(fd: libc::c_int) -> io::Result<Scratch> {
    if fd < 0 || unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        return Err(invalid("rtld must pass an open native file descriptor"));
    }
    let input = File::from(unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned()?);
    if !input.metadata()?.is_file() {
        return Err(invalid("rtld ELF descriptor is not a regular file"));
    }
    let template = std::env::temp_dir().join("l2m-svcpatch-XXXXXX");
    let (output, path) = nix::unistd::mkstemp(&template)?;
    let mut scratch = Scratch {
        path,
        file: File::from(output),
    };
    fcntl(&scratch.file, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
    let mut offset = 0;
    let mut buffer = [0; 65536];
    loop {
        let count = input.read_at(&mut buffer, offset)?;
        if count == 0 {
            break;
        }
        scratch.file.write_all(&buffer[..count])?;
        offset += count as u64;
    }
    Ok(scratch)
}

struct Segment {
    start: usize,
    end: usize,
    file_offset: usize,
    file_size: usize,
    protection: i32,
}

unsafe fn patch_mapping(
    fd: libc::c_int,
    name: String,
    bias: usize,
    map: usize,
    end: usize,
) -> io::Result<()> {
    let page_size = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) })
        .ok()
        .filter(|size| size.is_power_of_two())
        .ok_or_else(|| invalid("Cannot determine native page size"))?;
    if !map.is_multiple_of(page_size) || !end.is_multiple_of(page_size) {
        return Err(invalid("rtld mapping is not aligned to native pages"));
    }
    let scratch = copy_fd(fd)?;
    let mut patched = svcpatch::patch(&scratch.path)?;
    let header = elf::FileHeader64::<LittleEndian>::parse(&*patched.elf)
        .map_err(|error| invalid(format!("Invalid rtld ELF header: {error}")))?;
    let headers = header
        .program_headers(LittleEndian, &*patched.elf)
        .map_err(|error| invalid(format!("Invalid rtld program headers: {error}")))?;
    let mut segments = Vec::new();
    for header in headers {
        if header.p_type(LittleEndian) != elf::PT_LOAD || header.p_memsz(LittleEndian) == 0 {
            continue;
        }
        let address = number(header.p_vaddr(LittleEndian))?;
        let start = bias
            .checked_add(address)
            .ok_or_else(|| invalid("PT_LOAD address overflows"))?;
        let stop = start
            .checked_add(number(header.p_memsz(LittleEndian))?)
            .filter(|stop| *stop <= end && start >= map)
            .ok_or_else(|| invalid("PT_LOAD exceeds rtld mapping"))?;
        let file_offset = number(header.p_offset(LittleEndian))?;
        let file_size = number(header.p_filesz(LittleEndian))?;
        if file_size > stop - start
            || file_offset
                .checked_add(file_size)
                .is_none_or(|stop| stop > patched.elf.len())
        {
            return Err(invalid("Invalid rtld PT_LOAD file range"));
        }
        let flags = header.p_flags(LittleEndian);
        let protection = if flags.contains(elf::PF_R) {
            libc::PROT_READ
        } else {
            0
        } | if flags.contains(elf::PF_W) {
            libc::PROT_WRITE
        } else {
            0
        } | if flags.contains(elf::PF_X) {
            libc::PROT_EXEC
        } else {
            0
        };
        segments.push(Segment {
            start,
            end: stop,
            file_offset,
            file_size,
            protection,
        });
    }
    if segments.is_empty() {
        return Err(invalid("rtld ELF has no loadable segments"));
    }
    let mut pages = BTreeMap::new();
    for breakpoint in &mut patched.breakpoints {
        let address = bias
            .checked_add(number(breakpoint.address)?)
            .ok_or_else(|| invalid("rtld breakpoint address overflows"))?;
        if !segments.iter().any(|segment| {
            address.checked_sub(segment.start).is_some_and(|offset| {
                segment.protection & libc::PROT_EXEC != 0
                    && offset
                        .checked_add(4)
                        .is_some_and(|stop| stop <= segment.file_size)
                    && segment.file_offset.checked_add(offset) == Some(breakpoint.file_offset)
            })
        }) {
            return Err(invalid(
                "rtld breakpoint is outside executable file-backed memory",
            ));
        }
        let page = address & !(page_size - 1);
        let protection = segments
            .iter()
            .rev()
            .find(|segment| page >= (segment.start & !(page_size - 1)) && page < segment.end)
            .map(|segment| segment.protection)
            .filter(|protection| protection & libc::PROT_EXEC != 0)
            .ok_or_else(|| invalid("rtld breakpoint page is not executable"))?;
        pages.insert(page, protection);
        breakpoint.runtime_address = Some(address);
    }
    let mut writable = Vec::new();
    for (address, protection) in pages {
        writable.push(WritablePage::new(address, page_size, protection)?);
    }
    for breakpoint in &patched.breakpoints {
        let address = breakpoint.runtime_address.unwrap();
        let actual = unsafe { std::ptr::read(address as *const [u8; 4]) };
        if actual != breakpoint.original_instruction && actual != breakpoint.patched_instruction {
            return Err(invalid(
                "Mapped rtld instruction bytes do not match the source ELF",
            ));
        }
    }
    for breakpoint in &patched.breakpoints {
        unsafe {
            std::ptr::write(
                breakpoint.runtime_address.unwrap() as *mut [u8; 4],
                breakpoint.patched_instruction,
            );
        }
    }
    for page in &mut writable {
        page.restore()?;
    }
    exceptions::update_image(
        Some(Image {
            path: name.into_boxed_str(),
            load_bias: bias,
            start: map,
            end,
            breakpoints: patched.breakpoints.into_boxed_slice(),
        }),
        map,
        end,
    )
}

struct WritablePage {
    address: usize,
    size: usize,
    protection: i32,
    restored: bool,
}

impl WritablePage {
    fn new(address: usize, size: usize, protection: i32) -> io::Result<Self> {
        if unsafe {
            libc::mprotect(
                address as *mut libc::c_void,
                size,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            address,
            size,
            protection,
            restored: false,
        })
    }
    fn restore(&mut self) -> io::Result<()> {
        if unsafe {
            libc::mprotect(
                self.address as *mut libc::c_void,
                self.size,
                self.protection,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        unsafe extern "C" {
            fn sys_icache_invalidate(address: *mut libc::c_void, size: usize);
        }
        unsafe { sys_icache_invalidate(self.address as *mut libc::c_void, self.size) };
        self.restored = true;
        Ok(())
    }
}

impl Drop for WritablePage {
    fn drop(&mut self) {
        if !self.restored {
            let _ = self.restore();
        }
    }
}

fn number(value: u64) -> io::Result<usize> {
    usize::try_from(value).map_err(|_| invalid("rtld ELF value exceeds native address size"))
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}
