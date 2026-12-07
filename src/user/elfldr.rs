#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use super::memory::TAG_FLAGS as ANONYMOUS_FD;
use super::svcpatch;
use crate::auxtypes::{Arm64Registers, ElfContext, InitialStack, LoadedElf, LoadedSegment};
use nix::libc;
use object::{
    LittleEndian, elf,
    read::elf::{FileHeader, ProgramHeader},
};
use std::{
    collections::VecDeque,
    env,
    ffi::{CStr, CString, OsStr, OsString},
    fs, io,
    os::unix::ffi::OsStrExt,
    path::{Component, Path, PathBuf},
    ptr::NonNull,
};

const STACK_SIZE: usize = 8 * 1024 * 1024;
#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
const ANONYMOUS_FD: i32 = -1;
const AT_NULL: usize = 0;
const AT_PHDR: usize = 3;
const AT_PHENT: usize = 4;
const AT_PHNUM: usize = 5;
const AT_PAGESZ: usize = 6;
const AT_BASE: usize = 7;
const AT_FLAGS: usize = 8;
const AT_ENTRY: usize = 9;
const AT_UID: usize = 11;
const AT_EUID: usize = 12;
const AT_GID: usize = 13;
const AT_EGID: usize = 14;
const AT_PLATFORM: usize = 15;
const AT_HWCAP: usize = 16;
const AT_CLKTCK: usize = 17;
const AT_SECURE: usize = 23;
const AT_RANDOM: usize = 25;
const AT_HWCAP2: usize = 26;
const AT_EXECFN: usize = 31;
const HWCAP_FP: usize = 1;
const HWCAP_ASIMD: usize = 1 << 1;

pub fn load(prefix: &Path, path: &Path) -> io::Result<ElfContext> {
    let argv = [path.as_os_str().to_owned()];
    load_with_argv(prefix, path, &argv)
}

pub fn load_with_argv(prefix: &Path, path: &Path, argv: &[OsString]) -> io::Result<ElfContext> {
    let envp: Vec<_> = env::vars_os()
        .map(|(key, value)| {
            let mut variable = key;
            variable.push("=");
            variable.push(value);
            variable
        })
        .collect();
    load_with_args(prefix, path, argv, &envp)
}

pub fn load_with_args(
    prefix: &Path,
    path: &Path,
    argv: &[OsString],
    envp: &[OsString],
) -> io::Result<ElfContext> {
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_size = usize::try_from(page_size)
        .ok()
        .filter(|size| size.is_power_of_two())
        .ok_or_else(|| invalid("Cannot determine host page size"))?;
    let executable_path = resolve(prefix, path)?;
    let (executable, spec) = load_image(executable_path, page_size)?;
    let interpreter = if let Some(interpreter_path) = &spec.interpreter {
        let (image, interpreter_spec) = load_image(resolve(prefix, interpreter_path)?, page_size)?;
        if interpreter_spec.interpreter.is_some() {
            return Err(invalid("ELF interpreter has its own PT_INTERP"));
        }
        Some(image)
    } else {
        None
    };
    if interpreter.is_some() && executable.program_headers == 0 {
        return Err(invalid(
            "Dynamic executable does not map its program headers",
        ));
    }
    let initial_brk = align_up(
        executable
            .segments
            .iter()
            .map(|segment| segment.address + segment.memory_size)
            .max()
            .ok_or_else(|| invalid("ELF has no loadable segments"))?,
        page_size,
    )?;
    let pc = interpreter.as_ref().unwrap_or(&executable).entry;
    let stack = initial_stack(
        path,
        argv,
        envp,
        &executable,
        interpreter.as_ref(),
        page_size,
        spec.executable_stack,
    )?;
    let registers = Arm64Registers {
        x: [0; 31],
        sp: stack.pointer as u64,
        pc: pc as u64,
        pstate: 0,
        tpidr_el0: 0,
        v: [0; 32],
        fpcr: 0,
        fpsr: 0,
    };
    Ok(ElfContext {
        executable,
        interpreter,
        stack,
        registers,
        initial_brk,
        page_size,
    })
}

struct ElfSpec {
    kind: elf::FileType,
    entry: usize,
    phoff: usize,
    phent: usize,
    phnum: usize,
    interpreter: Option<PathBuf>,
    executable_stack: bool,
    alignment: usize,
    segments: Vec<SegmentSpec>,
}

struct SegmentSpec {
    address: usize,
    memory_size: usize,
    file_offset: usize,
    file_size: usize,
    flags: u32,
}

impl ElfSpec {
    fn parse(bytes: &[u8], page_size: usize) -> io::Result<Self> {
        let endian = LittleEndian;
        let header = elf::FileHeader64::<LittleEndian>::parse(bytes)
            .map_err(|error| invalid(format!("Invalid ELF header: {error}")))?;
        if !header.is_little_endian()
            || header.e_machine(endian) != elf::EM_AARCH64
            || header.e_version(endian) != u32::from(elf::EV_CURRENT.0)
            || !matches!(header.e_type(endian), elf::ET_EXEC | elf::ET_DYN)
        {
            return Err(invalid(
                "Expected an ARM64 little-endian ET_EXEC or ET_DYN ELF",
            ));
        }
        let headers = header
            .program_headers(endian, bytes)
            .map_err(|error| invalid(format!("Invalid ELF program headers: {error}")))?;
        if headers.is_empty() || std::mem::size_of_val(headers) > 65536 {
            return Err(invalid("Invalid ELF program header count"));
        }
        let mut spec = Self {
            kind: header.e_type(endian),
            entry: number(header.e_entry(endian))?,
            phoff: number(header.e_phoff(endian))?,
            phent: usize::from(header.e_phentsize(endian)),
            phnum: headers.len(),
            interpreter: None,
            executable_stack: false,
            alignment: page_size,
            segments: Vec::new(),
        };
        for program in headers {
            match program.p_type(endian) {
                elf::PT_INTERP => {
                    if spec.interpreter.is_some() {
                        return Err(invalid("ELF has multiple PT_INTERP segments"));
                    }
                    let data = program
                        .data(endian, bytes)
                        .map_err(|_| invalid("Invalid PT_INTERP file range"))?;
                    if data.len() < 2 || data.len() > 4096 {
                        return Err(invalid("Invalid PT_INTERP path length"));
                    }
                    let interpreter = CStr::from_bytes_with_nul(data)
                        .map_err(|_| invalid("PT_INTERP must be a NUL-terminated path"))?;
                    spec.interpreter =
                        Some(PathBuf::from(OsStr::from_bytes(interpreter.to_bytes())));
                }
                elf::PT_GNU_STACK => {
                    spec.executable_stack = program.p_flags(endian).contains(elf::PF_X);
                }
                elf::PT_LOAD => {
                    let segment = SegmentSpec {
                        address: number(program.p_vaddr(endian))?,
                        memory_size: number(program.p_memsz(endian))?,
                        file_offset: number(program.p_offset(endian))?,
                        file_size: number(program.p_filesz(endian))?,
                        flags: program.p_flags(endian).0,
                    };
                    let alignment = number(program.p_align(endian))?;
                    if segment.file_size > segment.memory_size
                        || segment
                            .file_offset
                            .checked_add(segment.file_size)
                            .is_none_or(|end| end > bytes.len())
                        || segment.address.checked_add(segment.memory_size).is_none()
                        || segment.address % page_size != segment.file_offset % page_size
                        || (alignment > 1
                            && (!alignment.is_power_of_two()
                                || segment.address % alignment != segment.file_offset % alignment))
                    {
                        return Err(invalid("Invalid PT_LOAD size, file range, or alignment"));
                    }
                    spec.alignment = spec.alignment.max(alignment);
                    if segment.memory_size != 0 {
                        spec.segments.push(segment);
                    }
                }
                _ => {}
            }
        }
        if spec.segments.is_empty() {
            return Err(invalid("ELF has no loadable segments"));
        }
        Ok(spec)
    }
}

fn load_image(path: PathBuf, page_size: usize) -> io::Result<(LoadedElf, ElfSpec)> {
    if !fs::metadata(&path)?.is_file() {
        return Err(invalid(format!(
            "ELF is not a regular file: {}",
            path.display()
        )));
    }
    let filename = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| invalid("ELF path contains a NUL byte"))?;
    if unsafe { libc::access(filename.as_ptr(), libc::X_OK) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut patched = svcpatch::patch(&path)?;
    let spec = ElfSpec::parse(&patched.elf, page_size)?;
    let minimum = spec
        .segments
        .iter()
        .map(|segment| align_down(segment.address, page_size))
        .min()
        .unwrap();
    let maximum = align_up(
        spec.segments
            .iter()
            .map(|segment| segment.address + segment.memory_size)
            .max()
            .unwrap(),
        page_size,
    )?;
    let span = maximum - minimum;
    let (mapping, base) = if spec.kind == elf::ET_EXEC {
        let mapping = Mapping::reserve(Some(minimum), span)?;
        (mapping, minimum)
    } else {
        let length = span
            .checked_add(spec.alignment)
            .ok_or_else(|| invalid("ELF mapping size overflows"))?;
        let mapping = Mapping::reserve(None, length)?;
        let adjustment = minimum.wrapping_sub(mapping.address()) & (spec.alignment - 1);
        let base = mapping
            .address()
            .checked_add(adjustment)
            .ok_or_else(|| invalid("ELF mapping address overflows"))?;
        (mapping.trim(base, span)?, base)
    };
    let load_bias = base
        .checked_sub(minimum)
        .ok_or_else(|| invalid("Cannot place ET_DYN at a nonnegative load bias"))?;
    let mut segments = Vec::new();
    let mut page_ranges = Vec::new();
    for segment in &spec.segments {
        let address = load_bias
            .checked_add(segment.address)
            .ok_or_else(|| invalid("PT_LOAD address overflows"))?;
        let end = address
            .checked_add(segment.memory_size)
            .ok_or_else(|| invalid("PT_LOAD end address overflows"))?;
        let page_start = align_down(address, page_size);
        let page_end = align_up(end, page_size)?;
        mapping.replace(page_start, page_end - page_start)?;
        if segment.file_size != 0 {
            let file_start = align_down(segment.file_offset, page_size);
            let file_end = align_up(segment.file_offset + segment.file_size, page_size)?
                .min(patched.elf.len());
            mapping.copy(page_start, &patched.elf[file_start..file_end])?;
            if segment.memory_size > segment.file_size {
                let zero_start = address + segment.file_size;
                let zero_end = align_up(zero_start, page_size)?.min(page_end);
                mapping.zero(zero_start, zero_end - zero_start)?;
            }
        }
        let protection = protection(segment.flags);
        page_ranges.push((page_start, page_end, protection));
        segments.push(LoadedSegment {
            address,
            memory_size: segment.memory_size,
            file_offset: segment.file_offset,
            file_size: segment.file_size,
            flags: segment.flags,
        });
    }
    let entry = load_bias
        .checked_add(spec.entry)
        .ok_or_else(|| invalid("ELF entry address overflows"))?;
    if entry % 4 != 0
        || !segments.iter().any(|segment| {
            segment.flags & elf::PF_X.0 != 0
                && entry >= segment.address
                && entry < segment.address + segment.memory_size
        })
        || page_ranges
            .iter()
            .rev()
            .find(|(start, end, _)| entry >= *start && entry < *end)
            .is_none_or(|(_, _, protection)| protection & libc::PROT_EXEC == 0)
    {
        return Err(invalid("ELF entry is not in executable mapped memory"));
    }
    let phsize = spec.phnum * spec.phent;
    let program_headers = segments
        .iter()
        .rev()
        .find_map(|segment| {
            let offset = spec.phoff.checked_sub(segment.file_offset)?;
            (offset.checked_add(phsize)? <= segment.file_size).then(|| segment.address + offset)
        })
        .unwrap_or(0);
    for breakpoint in &mut patched.breakpoints {
        let address = number(breakpoint.address)?;
        if !spec.segments.iter().any(|segment| {
            let Some(offset) = address.checked_sub(segment.address) else {
                return false;
            };
            segment.flags & elf::PF_X.0 != 0
                && offset
                    .checked_add(4)
                    .is_some_and(|end| end <= segment.file_size)
                && segment.file_offset.checked_add(offset) == Some(breakpoint.file_offset)
        }) {
            return Err(invalid(
                "Patched SVC is not in an executable PT_LOAD segment",
            ));
        }
        let runtime_address = load_bias
            .checked_add(address)
            .ok_or_else(|| invalid("Breakpoint runtime address overflows"))?;
        let instruction = unsafe { std::slice::from_raw_parts(runtime_address as *const u8, 4) };
        if instruction != breakpoint.patched_instruction {
            return Err(invalid(
                "Overlapping PT_LOAD segments overwrote a patched SVC",
            ));
        }
        breakpoint.runtime_address = Some(runtime_address);
    }
    let mut boundaries: Vec<_> = page_ranges
        .iter()
        .flat_map(|(start, end, _)| [*start, *end])
        .collect();
    boundaries.sort_unstable();
    boundaries.dedup();
    for window in boundaries.windows(2) {
        if let Some((_, _, protection)) = page_ranges
            .iter()
            .rev()
            .find(|(start, end, _)| window[0] >= *start && window[0] < *end)
        {
            mapping.protect(window[0], window[1] - window[0], *protection)?;
            if protection & libc::PROT_EXEC != 0 {
                flush_instructions(window[0], window[1] - window[0]);
            }
        }
    }
    Ok((
        LoadedElf {
            path,
            elf: patched.elf,
            breakpoints: patched.breakpoints,
            mapping,
            load_bias,
            entry,
            program_headers,
            program_header_size: spec.phent,
            program_header_count: spec.phnum,
            segments,
        },
        spec,
    ))
}

fn protection(flags: u32) -> i32 {
    let mut protection = libc::PROT_NONE;
    for (flag, host) in [
        (elf::PF_R.0, libc::PROT_READ),
        (elf::PF_W.0, libc::PROT_WRITE),
        (elf::PF_X.0, libc::PROT_EXEC),
    ] {
        if flags & flag != 0 {
            protection |= host;
        }
    }
    protection
}

pub struct Mapping {
    address: NonNull<libc::c_void>,
    size: usize,
}

impl Mapping {
    fn reserve(address: Option<usize>, size: usize) -> io::Result<Self> {
        if size == 0 || size > isize::MAX as usize {
            return Err(invalid("Invalid virtual memory reservation size"));
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        if address.is_some_and(|address| address < 0x1_0000_0000) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "ARM64 macOS cannot map ET_EXEC below 4 GiB",
            ));
        }
        #[cfg(target_os = "macos")]
        if let Some(address) = address {
            unsafe extern "C" {
                static mach_task_self_: libc::mach_port_t;
                fn mach_vm_allocate(
                    task: libc::mach_port_t,
                    address: *mut u64,
                    size: u64,
                    flags: i32,
                ) -> i32;
            }
            let mut base = address as u64;
            let result = unsafe { mach_vm_allocate(mach_task_self_, &mut base, size as u64, 0) };
            if result != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("Cannot reserve ET_EXEC address {address:#x}: Mach error {result}"),
                ));
            }
            let Some(pointer) = NonNull::new(base as *mut libc::c_void) else {
                unsafe { libc::munmap(base as *mut libc::c_void, size) };
                return Err(invalid("Fixed memory reservation returned address zero"));
            };
            let mapping = Self {
                address: pointer,
                size,
            };
            mapping.protect(address, size, libc::PROT_NONE)?;
            return Ok(mapping);
        }
        let pointer = unsafe {
            libc::mmap(
                address.unwrap_or(0) as *mut libc::c_void,
                size,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if pointer == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let Some(pointer) = NonNull::new(pointer) else {
            unsafe { libc::munmap(pointer, size) };
            return Err(invalid("Virtual memory reservation returned address zero"));
        };
        let mapping = Self {
            address: pointer,
            size,
        };
        if address.is_some_and(|address| address != mapping.address()) {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "ET_EXEC requires unavailable fixed address {:#x}",
                    address.unwrap()
                ),
            ));
        }
        Ok(mapping)
    }

    pub fn address(&self) -> usize {
        self.address.as_ptr() as usize
    }

    pub fn size(&self) -> usize {
        self.size
    }

    fn trim(mut self, address: usize, size: usize) -> io::Result<Self> {
        self.check(address, size)?;
        let leading = address - self.address();
        if leading != 0 {
            if unsafe { libc::munmap(self.address.as_ptr(), leading) } != 0 {
                return Err(io::Error::last_os_error());
            }
            self.address = NonNull::new(address as *mut libc::c_void).unwrap();
            self.size -= leading;
        }
        let trailing = self.size - size;
        if trailing != 0 {
            if unsafe { libc::munmap((address + size) as *mut libc::c_void, trailing) } != 0 {
                return Err(io::Error::last_os_error());
            }
            self.size = size;
        }
        Ok(self)
    }

    fn check(&self, address: usize, size: usize) -> io::Result<()> {
        if address < self.address()
            || address
                .checked_add(size)
                .is_none_or(|end| end > self.address() + self.size)
        {
            return Err(invalid("Memory operation exceeds its reserved mapping"));
        }
        Ok(())
    }

    fn replace(&self, address: usize, size: usize) -> io::Result<()> {
        self.check(address, size)?;
        let pointer = unsafe {
            libc::mmap(
                address as *mut libc::c_void,
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                ANONYMOUS_FD,
                0,
            )
        };
        if pointer == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn protect(&self, address: usize, size: usize, protection: i32) -> io::Result<()> {
        self.check(address, size)?;
        if unsafe { libc::mprotect(address as *mut libc::c_void, size, protection) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn copy(&self, address: usize, bytes: &[u8]) -> io::Result<()> {
        self.check(address, bytes.len())?;
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len()) };
        Ok(())
    }

    fn zero(&self, address: usize, size: usize) -> io::Result<()> {
        self.check(address, size)?;
        unsafe { std::ptr::write_bytes(address as *mut u8, 0, size) };
        Ok(())
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.address.as_ptr(), self.size) };
    }
}

#[cfg(target_os = "macos")]
fn flush_instructions(address: usize, size: usize) {
    unsafe extern "C" {
        fn sys_icache_invalidate(address: *mut libc::c_void, size: usize);
    }
    unsafe { sys_icache_invalidate(address as *mut libc::c_void, size) };
}

#[cfg(not(target_os = "macos"))]
fn flush_instructions(_address: usize, _size: usize) {}

struct StackBuilder {
    mapping: Mapping,
    bottom: usize,
    cursor: usize,
}

impl StackBuilder {
    fn push(&mut self, bytes: &[u8], alignment: usize) -> io::Result<usize> {
        let address = self
            .cursor
            .checked_sub(bytes.len())
            .map(|address| align_down(address, alignment))
            .filter(|address| *address >= self.bottom)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::ArgumentListTooLong, "Initial stack is full")
            })?;
        self.mapping.copy(address, bytes)?;
        self.cursor = address;
        Ok(address)
    }

    fn string(&mut self, string: &OsStr, page_size: usize) -> io::Result<usize> {
        let string = CString::new(string.as_bytes())
            .map_err(|_| invalid("Initial stack strings must not contain NUL bytes"))?;
        if string.as_bytes_with_nul().len() > 32 * page_size {
            return Err(io::Error::new(
                io::ErrorKind::ArgumentListTooLong,
                "Initial stack string exceeds MAX_ARG_STRLEN",
            ));
        }
        self.push(string.as_bytes_with_nul(), 1)
    }
}

fn initial_stack(
    path: &Path,
    argv: &[OsString],
    envp: &[OsString],
    executable: &LoadedElf,
    interpreter: Option<&LoadedElf>,
    page_size: usize,
    executable_stack: bool,
) -> io::Result<InitialStack> {
    let too_long = || {
        io::Error::new(
            io::ErrorKind::ArgumentListTooLong,
            "Initial arguments and environment exceed ARG_MAX",
        )
    };
    let mut argument_size = argv
        .len()
        .max(1)
        .checked_add(envp.len())
        .and_then(|count| count.checked_mul(8))
        .ok_or_else(too_long)?;
    for string in argv.iter().chain(envp) {
        argument_size = argument_size
            .checked_add(string.as_bytes().len())
            .and_then(|size| size.checked_add(1))
            .ok_or_else(too_long)?;
    }
    if argument_size > STACK_SIZE / 4 {
        return Err(too_long());
    }
    let stack_size = align_up(STACK_SIZE, page_size)?;
    let mapping = Mapping::reserve(None, stack_size + page_size)?;
    let bottom = mapping.address() + page_size;
    mapping.replace(bottom, stack_size)?;
    let cursor = bottom + stack_size;
    let mut builder = StackBuilder {
        mapping,
        bottom,
        cursor,
    };
    let execfn = builder.string(path.as_os_str(), page_size)?;
    let platform = builder.push(b"aarch64\0", 1)?;
    let mut random = [0_u8; 16];
    if unsafe { libc::getentropy(random.as_mut_ptr().cast(), random.len()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let random = builder.push(&random, 1)?;
    let mut envp = envp
        .iter()
        .rev()
        .map(|value| builder.string(value, page_size))
        .collect::<io::Result<Vec<_>>>()?;
    envp.reverse();
    let mut argv = if argv.is_empty() {
        vec![builder.string(OsStr::new(""), page_size)?]
    } else {
        argv.iter()
            .rev()
            .map(|value| builder.string(value, page_size))
            .collect::<io::Result<Vec<_>>>()?
    };
    argv.reverse();
    let (uid, euid, gid, egid) = unsafe {
        (
            libc::getuid(),
            libc::geteuid(),
            libc::getgid(),
            libc::getegid(),
        )
    };
    let auxv = vec![
        (AT_HWCAP, HWCAP_FP | HWCAP_ASIMD),
        (AT_PAGESZ, page_size),
        (AT_CLKTCK, 100),
        (AT_PHDR, executable.program_headers),
        (AT_PHENT, executable.program_header_size),
        (AT_PHNUM, executable.program_header_count),
        (AT_BASE, interpreter.map_or(0, |image| image.load_bias)),
        (AT_FLAGS, 0),
        (AT_ENTRY, executable.entry),
        (AT_UID, uid as usize),
        (AT_EUID, euid as usize),
        (AT_GID, gid as usize),
        (AT_EGID, egid as usize),
        (AT_SECURE, usize::from(uid != euid || gid != egid)),
        (AT_RANDOM, random),
        (AT_HWCAP2, 0),
        (AT_EXECFN, execfn),
        (AT_PLATFORM, platform),
        (AT_NULL, 0),
    ];
    let mut words = Vec::new();
    words.push(argv.len());
    words.extend_from_slice(&argv);
    words.push(0);
    words.extend_from_slice(&envp);
    words.push(0);
    words.extend(auxv.iter().flat_map(|(key, value)| [*key, *value]));
    let bytes: Vec<_> = words
        .iter()
        .flat_map(|word| (*word as u64).to_le_bytes())
        .collect();
    let pointer = builder.push(&bytes, 16)?;
    let protection =
        libc::PROT_READ | libc::PROT_WRITE | if executable_stack { libc::PROT_EXEC } else { 0 };
    builder.mapping.protect(bottom, stack_size, protection)?;
    Ok(InitialStack {
        mapping: builder.mapping,
        pointer,
        argv,
        envp,
        auxv,
    })
}

fn align_down(value: usize, alignment: usize) -> usize {
    value & !(alignment - 1)
}

fn align_up(value: usize, alignment: usize) -> io::Result<usize> {
    value
        .checked_add(alignment - 1)
        .map(|value| align_down(value, alignment))
        .ok_or_else(|| invalid("ELF address alignment overflows"))
}

fn number(value: u64) -> io::Result<usize> {
    usize::try_from(value).map_err(|_| invalid("ELF value exceeds the host address size"))
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn resolve(prefix: &Path, path: &Path) -> io::Result<PathBuf> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ELF path must be absolute within the rootfs",
        ));
    }

    let root = prefix.canonicalize()?;
    let mut resolved = root.clone();
    let mut pending: VecDeque<_> = path
        .components()
        .map(|component| component.as_os_str().to_owned())
        .collect();
    let mut symlinks = 0;

    while let Some(part) = pending.pop_front() {
        match Path::new(&part).components().next().unwrap() {
            Component::RootDir => resolved.clone_from(&root),
            Component::CurDir => {}
            Component::ParentDir => {
                if resolved != root {
                    resolved.pop();
                }
            }
            Component::Normal(_) => {
                resolved.push(&part);
                if fs::symlink_metadata(&resolved)?.file_type().is_symlink() {
                    symlinks += 1;
                    if symlinks > 40 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Too many symlinks resolving ELF path within the rootfs",
                        ));
                    }
                    let target = fs::read_link(&resolved)?;
                    resolved.pop();
                    for component in target.components().rev() {
                        pending.push_front(component.as_os_str().to_owned());
                    }
                }
            }
            Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Unsupported rootfs path prefix",
                ));
            }
        }
    }

    Ok(resolved)
}
