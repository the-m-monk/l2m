use super::{super::memory, State};
use nix::libc;
use std::{
    ffi::{CStr, CString},
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::Path,
};

const AT_FDCWD: i32 = -100;
const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
const AT_NO_AUTOMOUNT: u32 = 0x800;
const AT_EMPTY_PATH: u32 = 0x1000;
const PATH_MAX: usize = 4096;

pub(super) struct Root {
    fd: OwnedFd,
    path: [u8; libc::PATH_MAX as usize],
    path_length: usize,
    device: libc::dev_t,
    inode: libc::ino_t,
}

impl Root {
    pub(super) fn set_working_directory(&self) -> io::Result<()> {
        if unsafe { libc::fchdir(self.fd.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn guest_path<'a>(&self, native: &'a [u8]) -> Result<&'a [u8], &'static str> {
        let prefix = &self.path[..self.path_length];
        if native == prefix {
            return Ok(b"/");
        }
        if prefix == b"/" && native.starts_with(b"/") {
            return Ok(native);
        }
        native
            .strip_prefix(prefix)
            .filter(|path| path.starts_with(b"/"))
            .ok_or("getcwd: native working directory is outside the rootfs")
    }

    pub(super) fn new(prefix: &Path) -> io::Result<Self> {
        let path = CString::new(prefix.as_os_str().as_bytes())?;
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_SEARCH | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut path = [0; libc::PATH_MAX as usize];
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETPATH, path.as_mut_ptr()) } < 0
            || unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let path_length = path.iter().position(|byte| *byte == 0).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "Rootfs path is not terminated")
        })?;
        Ok(Self {
            fd,
            path,
            path_length,
            device: stat.st_dev,
            inode: stat.st_ino,
        })
    }

    fn directory(&self, fd: i32) -> Result<OwnedFd, Error> {
        let copy = if fd == AT_FDCWD {
            unsafe { libc::open(c".".as_ptr(), libc::O_SEARCH | libc::O_CLOEXEC) }
        } else {
            unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) }
        };
        if copy < 0 {
            return Err(Error::last());
        }
        let copy = unsafe { OwnedFd::from_raw_fd(copy) };
        let stat = fstat(copy.as_raw_fd())?;
        if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(Error::Linux(20));
        }
        let mut path = [0; libc::PATH_MAX as usize];
        if unsafe { libc::fcntl(copy.as_raw_fd(), libc::F_GETPATH, path.as_mut_ptr()) } < 0 {
            return Err(Error::last());
        }
        if self.path_length != 1
            && (!path.starts_with(&self.path[..self.path_length])
                || !matches!(path[self.path_length], 0 | b'/'))
        {
            return Err(Error::Unsupported(
                "newfstatat: directory fd is outside the rootfs",
            ));
        }
        Ok(copy)
    }

    fn lookup(
        &self,
        fd: i32,
        path: &mut [u8; PATH_MAX],
        mut length: usize,
        flags: u32,
    ) -> Result<libc::stat, Error> {
        if length == 0 {
            return if flags & AT_EMPTY_PATH != 0 {
                if fd == AT_FDCWD {
                    fstat(self.directory(AT_FDCWD)?.as_raw_fd())
                } else {
                    fstat(fd)
                }
            } else {
                Err(Error::Linux(2))
            };
        }
        let mut directory = self.directory(if path[0] == b'/' {
            self.fd.as_raw_fd()
        } else {
            fd
        })?;
        let mut symlinks = 0;
        loop {
            let leading = path[..length]
                .iter()
                .take_while(|byte| **byte == b'/')
                .count();
            path.copy_within(leading..length, 0);
            length -= leading;
            if length == 0 {
                return fstat(directory.as_raw_fd());
            }
            let end = path[..length]
                .iter()
                .position(|byte| *byte == b'/')
                .unwrap_or(length);
            if end > 255 {
                return Err(Error::Linux(36));
            }
            let mut name = [0; 256];
            name[..end].copy_from_slice(&path[..end]);
            let name = CStr::from_bytes_until_nul(&name).unwrap();
            if name.to_bytes() == b"." || name.to_bytes() == b".." {
                let stat = fstat(directory.as_raw_fd())?;
                if name.to_bytes() == b".."
                    && (stat.st_dev != self.device || stat.st_ino != self.inode)
                {
                    directory = open_directory(directory.as_raw_fd(), name)?;
                }
            } else {
                let mut stat: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(
                        directory.as_raw_fd(),
                        name.as_ptr(),
                        &mut stat,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } < 0
                {
                    return Err(Error::last());
                }
                if stat.st_mode & libc::S_IFMT == libc::S_IFLNK
                    && (end < length || flags & AT_SYMLINK_NOFOLLOW == 0)
                {
                    symlinks += 1;
                    if symlinks > 40 {
                        return Err(Error::Linux(40));
                    }
                    let mut target = [0; PATH_MAX];
                    let size = unsafe {
                        libc::readlinkat(
                            directory.as_raw_fd(),
                            name.as_ptr(),
                            target.as_mut_ptr().cast(),
                            target.len(),
                        )
                    };
                    if size < 0 {
                        return Err(Error::last());
                    }
                    let size = size as usize;
                    let total = size + length - end;
                    if total >= PATH_MAX {
                        return Err(Error::Linux(36));
                    }
                    path.copy_within(end..length, size);
                    path[..size].copy_from_slice(&target[..size]);
                    length = total;
                    if path[0] == b'/' {
                        directory = self.directory(self.fd.as_raw_fd())?;
                    }
                    continue;
                }
                if end == length {
                    return Ok(stat);
                }
                directory = open_directory(directory.as_raw_fd(), name)?;
            }
            path.copy_within(end..length, 0);
            length -= end;
        }
    }
}

fn open_directory(fd: i32, name: &CStr) -> Result<OwnedFd, Error> {
    let fd = unsafe {
        libc::openat(
            fd,
            name.as_ptr(),
            libc::O_SEARCH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        Err(Error::last())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

fn fstat(fd: i32) -> Result<libc::stat, Error> {
    let mut stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } < 0 {
        Err(Error::last())
    } else {
        Ok(stat)
    }
}

enum Error {
    Linux(i32),
    Unsupported(&'static str),
}

impl Error {
    fn last() -> Self {
        let error = match unsafe { *libc::__error() } {
            libc::EPERM => 1,
            libc::ENOENT => 2,
            libc::EINTR => 4,
            libc::EIO => 5,
            libc::ENXIO => 6,
            libc::EBADF => 9,
            libc::ENOMEM => 12,
            libc::EACCES => 13,
            libc::EFAULT => 14,
            libc::ENOTDIR => 20,
            libc::EINVAL => 22,
            libc::ENFILE => 23,
            libc::EMFILE => 24,
            libc::ENAMETOOLONG => 36,
            libc::ELOOP => 40,
            libc::EOVERFLOW => 75,
            libc::ENOTSUP => 95,
            libc::ESTALE => 116,
            _ => return Self::Unsupported("newfstatat: unrecognised Darwin errno"),
        };
        Self::Linux(error)
    }
}

#[repr(C)]
struct Stat {
    device: u64,
    inode: u64,
    mode: u32,
    links: u32,
    uid: u32,
    gid: u32,
    rdev: u64,
    pad: u64,
    size: i64,
    block_size: i32,
    pad2: u32,
    blocks: i64,
    atime: i64,
    atime_nsec: u64,
    mtime: i64,
    mtime_nsec: u64,
    ctime: i64,
    ctime_nsec: u64,
    unused: [u32; 2],
}

const _: () = assert!(std::mem::size_of::<Stat>() == 128);

fn device(native: libc::dev_t) -> u64 {
    let major = libc::major(native) as u64;
    let minor = libc::minor(native) as u64;
    ((major & 0xfff) << 8) | (minor & 0xff) | ((major & !0xfff) << 32) | ((minor & !0xff) << 12)
}

fn translate(native: libc::stat) -> Result<Stat, Error> {
    let kind = match native.st_mode & libc::S_IFMT {
        libc::S_IFIFO => 0o010000,
        libc::S_IFCHR => 0o020000,
        libc::S_IFDIR => 0o040000,
        libc::S_IFBLK => 0o060000,
        libc::S_IFREG => 0o100000,
        libc::S_IFLNK => 0o120000,
        libc::S_IFSOCK => 0o140000,
        _ => {
            return Err(Error::Unsupported(
                "newfstatat: unsupported Darwin file type",
            ));
        }
    };
    Ok(Stat {
        device: device(native.st_dev),
        inode: native.st_ino,
        mode: kind | u32::from(native.st_mode & 0o7777),
        links: u32::from(native.st_nlink),
        uid: native.st_uid,
        gid: native.st_gid,
        rdev: device(native.st_rdev),
        pad: 0,
        size: native.st_size,
        block_size: native.st_blksize,
        pad2: 0,
        blocks: native.st_blocks,
        atime: native.st_atime,
        atime_nsec: native.st_atime_nsec as u64,
        mtime: native.st_mtime,
        mtime_nsec: native.st_mtime_nsec as u64,
        ctime: native.st_ctime,
        ctime_nsec: native.st_ctime_nsec as u64,
        unused: [0; 2],
    })
}

fn pathname(address: u64, path: &mut [u8; PATH_MAX], page_size: usize) -> Result<usize, Error> {
    let mut length = 0;
    while length < path.len() {
        let address = usize::try_from(address)
            .ok()
            .and_then(|address| address.checked_add(length))
            .ok_or(Error::Linux(14))?;
        let size = (page_size - address % page_size).min(path.len() - length);
        if !memory::check_guest_range(address, size, libc::PROT_READ) {
            return Err(Error::Linux(14));
        }
        let bytes = unsafe { std::slice::from_raw_parts(address as *const u8, size) };
        if let Some(end) = bytes.iter().position(|byte| *byte == 0) {
            path[length..length + end].copy_from_slice(&bytes[..end]);
            return Ok(length + end);
        }
        path[length..length + size].copy_from_slice(bytes);
        length += size;
    }
    Err(Error::Linux(36))
}

pub(super) fn handle(state: &State, arguments: [u64; 6]) -> Result<u64, &'static str> {
    let [fd, name, buffer, flags, ..] = arguments;
    let flags = flags as u32;
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH) != 0 {
        return Err("newfstatat: unsupported flags");
    }
    let result = (|| {
        let mut path = [0; PATH_MAX];
        let length = if name == 0 && flags & AT_EMPTY_PATH != 0 {
            0
        } else {
            pathname(name, &mut path, state.page_size)?
        };
        let stat = translate(state.root.lookup(fd as i32, &mut path, length, flags)?)?;
        let address = usize::try_from(buffer).map_err(|_| Error::Linux(14))?;
        if !memory::check_guest_range(address, std::mem::size_of::<Stat>(), libc::PROT_WRITE) {
            return Err(Error::Linux(14));
        }
        unsafe { std::ptr::write_unaligned(address as *mut Stat, stat) };
        Ok(())
    })();
    match result {
        Ok(()) => Ok(0),
        Err(Error::Linux(error)) => Ok((-i64::from(error)) as u64),
        Err(Error::Unsupported(reason)) => Err(reason),
    }
}
