use super::{super::memory, State, fs::Error};
use nix::libc;
use std::{
    mem::{offset_of, size_of},
    ptr,
    sync::atomic::{AtomicBool, AtomicPtr, Ordering},
};

const BATCH_SIZE: usize = 8192;
const NATIVE_NAME: usize = offset_of!(libc::dirent, d_name);
const LINUX_NAME: usize = 19;
const _: () = assert!(
    offset_of!(libc::dirent, d_ino) == 0
        && offset_of!(libc::dirent, d_seekoff) == 8
        && offset_of!(libc::dirent, d_reclen) == 16
        && offset_of!(libc::dirent, d_namlen) == 18
        && offset_of!(libc::dirent, d_type) == 20
        && NATIVE_NAME == 21
);

unsafe extern "C" {
    #[link_name = "__getdirentries64"]
    fn native_getdirentries64(
        fd: libc::c_int,
        buffer: *mut libc::c_void,
        length: libc::size_t,
        position: *mut libc::off_t,
    ) -> libc::ssize_t;
}

struct Cursor {
    device: libc::dev_t,
    inode: libc::ino_t,
    references: usize,
    native_position: libc::off_t,
    position: i64,
    offset: usize,
    length: usize,
    bytes: [u8; BATCH_SIZE],
}

struct Descriptor {
    fd: i32,
    cursor: *mut Cursor,
    next: *mut Descriptor,
}

pub(super) struct Directories {
    head: AtomicPtr<Descriptor>,
    busy: AtomicBool,
}

impl Directories {
    pub(super) const fn new() -> Self {
        Self {
            head: AtomicPtr::new(ptr::null_mut()),
            busy: AtomicBool::new(false),
        }
    }

    fn acquire(&self) -> Result<Lease<'_>, Error> {
        if self.busy.swap(true, Ordering::Acquire) {
            return Err(Error::Unsupported(
                "getdents64: concurrent directory cursor access is unsupported",
            ));
        }
        Ok(Lease { directories: self })
    }

    pub(super) fn duplicate(&self, source: i32, target: i32) -> Result<(), Error> {
        let stat = stat(source)?;
        if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Ok(());
        }
        let lease = self.acquire()?;
        let cursor = lease.cursor(source, &stat)?;
        lease.attach(target, cursor)
    }

    pub(super) fn forget(&self, fd: i32) -> Result<(), &'static str> {
        let lease = self
            .acquire()
            .map_err(|_| "close: directory cursor access is busy")?;
        lease.detach(fd);
        Ok(())
    }
}

impl Drop for Directories {
    fn drop(&mut self) {
        let mut descriptor = *self.head.get_mut();
        while !descriptor.is_null() {
            unsafe {
                let next = (*descriptor).next;
                release((*descriptor).cursor);
                free(descriptor);
                descriptor = next;
            }
        }
    }
}

struct Lease<'a> {
    directories: &'a Directories,
}

impl Lease<'_> {
    fn cursor(&self, fd: i32, stat: &libc::stat) -> Result<*mut Cursor, Error> {
        let mut descriptor = self.directories.head.load(Ordering::Relaxed);
        while !descriptor.is_null() {
            unsafe {
                if (*descriptor).fd == fd {
                    let cursor = (*descriptor).cursor;
                    if (*cursor).device != stat.st_dev || (*cursor).inode != stat.st_ino {
                        return Err(Error::Unsupported(
                            "getdents64: directory descriptor changed outside the translated interface",
                        ));
                    }
                    return Ok(cursor);
                }
                descriptor = (*descriptor).next;
            }
        }
        let position = native_position(fd)?;
        let cursor = unsafe { allocate_zeroed::<Cursor>()? };
        unsafe {
            (*cursor).device = stat.st_dev;
            (*cursor).inode = stat.st_ino;
            (*cursor).native_position = position;
        }
        if let Err(error) = self.attach(fd, cursor) {
            unsafe { free(cursor) };
            return Err(error);
        }
        Ok(cursor)
    }

    fn attach(&self, fd: i32, cursor: *mut Cursor) -> Result<(), Error> {
        let descriptor = unsafe { allocate_zeroed::<Descriptor>()? };
        unsafe {
            descriptor.write(Descriptor {
                fd,
                cursor,
                next: self.directories.head.load(Ordering::Relaxed),
            });
            (*cursor).references += 1;
        }
        self.directories.head.store(descriptor, Ordering::Relaxed);
        Ok(())
    }

    fn detach(&self, fd: i32) {
        let mut descriptor = self.directories.head.load(Ordering::Relaxed);
        let mut previous: *mut Descriptor = ptr::null_mut();
        while !descriptor.is_null() {
            unsafe {
                let next = (*descriptor).next;
                if (*descriptor).fd == fd {
                    if previous.is_null() {
                        self.directories.head.store(next, Ordering::Relaxed);
                    } else {
                        (*previous).next = next;
                    }
                    release((*descriptor).cursor);
                    free(descriptor);
                    return;
                }
                previous = descriptor;
                descriptor = next;
            }
        }
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        self.directories.busy.store(false, Ordering::Release);
    }
}

unsafe fn allocate_zeroed<T>() -> Result<*mut T, Error> {
    let pointer = unsafe {
        libc::mmap(
            ptr::null_mut(),
            size_of::<T>(),
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    if pointer == libc::MAP_FAILED {
        return Err(Error::last());
    }
    unsafe { ptr::write_bytes(pointer.cast::<u8>(), 0, size_of::<T>()) };
    Ok(pointer.cast())
}

unsafe fn free<T>(pointer: *mut T) {
    unsafe { libc::munmap(pointer.cast(), size_of::<T>()) };
}

unsafe fn release(cursor: *mut Cursor) {
    unsafe {
        (*cursor).references -= 1;
        if (*cursor).references == 0 {
            free(cursor);
        }
    }
}

fn stat(fd: i32) -> Result<libc::stat, Error> {
    let mut stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        return Err(Error::last());
    }
    Ok(stat)
}

fn removed(fd: i32, original: &libc::stat) -> bool {
    if original.st_nlink == 0 {
        return true;
    }
    let mut path = [0_u8; libc::PATH_MAX as usize];
    if unsafe { libc::fcntl(fd, libc::F_GETPATH, path.as_mut_ptr()) } < 0 {
        return false;
    }
    if !path.contains(&0) {
        return false;
    }
    let mut current: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::stat(path.as_ptr().cast(), &mut current) } == 0 {
        current.st_dev != original.st_dev || current.st_ino != original.st_ino
    } else {
        matches!(unsafe { *libc::__error() }, libc::ENOENT | libc::ENOTDIR)
    }
}

fn native_position(fd: i32) -> Result<libc::off_t, Error> {
    let position = unsafe { libc::lseek(fd, 0, libc::SEEK_CUR) };
    if position == -1 {
        Err(Error::last())
    } else {
        Ok(position)
    }
}

struct Entry<'a> {
    inode: u64,
    length: usize,
    kind: u8,
    name: &'a [u8],
}

impl<'a> Entry<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() < NATIVE_NAME + 1 {
            return Err(Error::Linux(5));
        }
        let inode = u64::from_ne_bytes(bytes[..8].try_into().unwrap());
        let length = u16::from_ne_bytes(bytes[16..18].try_into().unwrap()) as usize;
        let name_length = u16::from_ne_bytes(bytes[18..20].try_into().unwrap()) as usize;
        if length < NATIVE_NAME + 1
            || !length.is_multiple_of(4)
            || length > bytes.len()
            || name_length >= libc::MAXPATHLEN as usize
            || NATIVE_NAME + name_length + 1 > length
        {
            return Err(Error::Linux(5));
        }
        let name = &bytes[NATIVE_NAME..NATIVE_NAME + name_length];
        if inode != 0
            && (name.is_empty()
                || name.contains(&0)
                || name.contains(&b'/')
                || bytes[NATIVE_NAME + name_length] != 0)
        {
            return Err(Error::Linux(5));
        }
        Ok(Self {
            inode,
            length,
            kind: bytes[20],
            name,
        })
    }

    fn linux_kind(&self) -> Result<u8, Error> {
        Ok(match self.kind {
            libc::DT_UNKNOWN => 0,
            libc::DT_FIFO => 1,
            libc::DT_CHR => 2,
            libc::DT_DIR => 4,
            libc::DT_BLK => 6,
            libc::DT_REG => 8,
            libc::DT_LNK => 10,
            libc::DT_SOCK => 12,
            _ => {
                return Err(Error::Unsupported(
                    "getdents64: unsupported native directory entry type",
                ));
            }
        })
    }
}

pub(super) fn handle(state: &State, arguments: [u64; 6]) -> Result<u64, &'static str> {
    let [fd, buffer, count, ..] = arguments;
    let mut written = 0;
    let result = (|| {
        let fd = fd as i32;
        let stat = stat(fd)?;
        if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(Error::Linux(20));
        }
        if removed(fd, &stat) {
            return Err(Error::Linux(2));
        }
        let count = count as u32 as usize;
        if count > i32::MAX as usize {
            return Err(Error::Linux(22));
        }
        let lease = state.directories.acquire()?;
        let cursor = unsafe { &mut *lease.cursor(fd, &stat)? };
        if native_position(fd)? != cursor.native_position {
            return Err(Error::Unsupported(
                "getdents64: directory position changed outside the translated interface",
            ));
        }
        loop {
            if cursor.offset == cursor.length {
                let expected = cursor.native_position;
                let mut base = 0;
                let length = unsafe {
                    native_getdirentries64(
                        fd,
                        cursor.bytes.as_mut_ptr().cast(),
                        BATCH_SIZE,
                        &mut base,
                    )
                };
                if length < 0 {
                    return Err(Error::last());
                }
                cursor.native_position = native_position(fd)?;
                if base != expected || length as usize > BATCH_SIZE {
                    return Err(Error::Unsupported(
                        "getdents64: invalid native directory batch",
                    ));
                }
                cursor.offset = 0;
                cursor.length = length as usize;
                if length == 0 {
                    return Ok(());
                }
            }
            let entry = Entry::parse(&cursor.bytes[cursor.offset..cursor.length])?;
            let next = cursor.position.checked_add(1).ok_or(Error::Linux(75))?;
            if entry.inode == 0 {
                cursor.offset += entry.length;
                cursor.position = next;
                continue;
            }
            let length = (LINUX_NAME + entry.name.len() + 1 + 7) & !7;
            if length > count - written {
                return Err(Error::Linux(22));
            }
            let kind = entry.linux_kind()?;
            let address = usize::try_from(buffer)
                .ok()
                .and_then(|address| address.checked_add(written))
                .filter(|address| memory::check_guest_range(*address, length, libc::PROT_WRITE))
                .ok_or(Error::Linux(14))?;
            let inode = if entry.name == b".." && state.root.is_root(&stat) {
                stat.st_ino
            } else {
                entry.inode
            };
            unsafe {
                let output = address as *mut u8;
                ptr::write_bytes(output, 0, length);
                ptr::write_unaligned(output.cast::<u64>(), inode);
                ptr::write_unaligned(output.add(8).cast::<i64>(), next);
                ptr::write_unaligned(output.add(16).cast::<u16>(), length as u16);
                output.add(18).write(kind);
                ptr::copy_nonoverlapping(
                    entry.name.as_ptr(),
                    output.add(LINUX_NAME),
                    entry.name.len(),
                );
            }
            cursor.offset += entry.length;
            cursor.position = next;
            written += length;
            if written == count {
                return Ok(());
            }
        }
    })();
    match result {
        Ok(()) => Ok(written as u64),
        Err(Error::Linux(_)) if written != 0 => Ok(written as u64),
        Err(Error::Linux(error)) => Ok((-i64::from(error)) as u64),
        Err(Error::Unsupported(reason)) => Err(reason),
    }
}
