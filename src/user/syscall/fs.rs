use super::super::memory;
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

pub(super) const AT_FDCWD: i32 = -100;
pub(super) const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
pub(super) const AT_NO_AUTOMOUNT: u32 = 0x800;
pub(super) const AT_EMPTY_PATH: u32 = 0x1000;
pub(super) const PATH_MAX: usize = 4096;

pub(super) struct Root {
    fd: OwnedFd,
    path: [u8; libc::PATH_MAX as usize],
    path_length: usize,
    device: libc::dev_t,
    inode: libc::ino_t,
}

impl Root {
    pub(super) fn is_root(&self, stat: &libc::stat) -> bool {
        stat.st_dev == self.device && stat.st_ino == self.inode
    }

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
                "filesystem: directory fd is outside the rootfs",
            ));
        }
        Ok(copy)
    }

    pub(super) fn stat(
        &self,
        fd: i32,
        path: &mut [u8; PATH_MAX],
        length: usize,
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
        self.walk(
            fd,
            path,
            length,
            flags & AT_SYMLINK_NOFOLLOW == 0,
            false,
            |_, _, stat| stat.ok_or(Error::Linux(2)),
        )
    }

    pub(super) fn open(
        &self,
        fd: i32,
        path: &mut [u8; PATH_MAX],
        length: usize,
        flags: i32,
        mode: libc::mode_t,
    ) -> Result<i32, Error> {
        if length == 0 {
            return Err(Error::Linux(2));
        }
        let create = flags & libc::O_CREAT != 0;
        let follow = flags & libc::O_NOFOLLOW == 0 && !(create && flags & libc::O_EXCL != 0);
        self.walk(fd, path, length, follow, create, |directory, name, _| {
            let fd = unsafe {
                libc::openat(
                    directory,
                    name.as_ptr(),
                    flags | libc::O_NOFOLLOW,
                    mode as libc::c_uint,
                )
            };
            if fd < 0 { Err(Error::last()) } else { Ok(fd) }
        })
    }

    fn walk<T>(
        &self,
        fd: i32,
        path: &mut [u8; PATH_MAX],
        mut length: usize,
        follow_final: bool,
        allow_missing: bool,
        finish: impl FnOnce(i32, &CStr, Option<libc::stat>) -> Result<T, Error>,
    ) -> Result<T, Error> {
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
                return finish(
                    directory.as_raw_fd(),
                    c".",
                    Some(fstat(directory.as_raw_fd())?),
                );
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
                    let error = Error::last();
                    if end == length && allow_missing && matches!(error, Error::Linux(2)) {
                        return finish(directory.as_raw_fd(), name, None);
                    }
                    return Err(error);
                }
                if stat.st_mode & libc::S_IFMT == libc::S_IFLNK && (end < length || follow_final) {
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
                    return finish(directory.as_raw_fd(), name, Some(stat));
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

pub(super) enum Error {
    Linux(i32),
    Unsupported(&'static str),
}

impl Error {
    pub(super) fn last() -> Self {
        let error = match unsafe { *libc::__error() } {
            libc::EPERM => 1,
            libc::ENOENT => 2,
            libc::EINTR => 4,
            libc::EIO => 5,
            libc::ENXIO => 6,
            libc::EBADF => 9,
            libc::EAGAIN => 11,
            libc::ENOMEM => 12,
            libc::EACCES => 13,
            libc::EFAULT => 14,
            libc::EBUSY => 16,
            libc::EEXIST => 17,
            libc::ENODEV => 19,
            libc::ENOTDIR => 20,
            libc::EISDIR => 21,
            libc::EINVAL => 22,
            libc::ENFILE => 23,
            libc::EMFILE => 24,
            libc::ETXTBSY => 26,
            libc::EFBIG => 27,
            libc::ENOSPC => 28,
            libc::EROFS => 30,
            libc::EMLINK => 31,
            libc::ENAMETOOLONG => 36,
            libc::ELOOP => 40,
            libc::EOVERFLOW => 75,
            libc::ENOTSUP => 95,
            libc::ESTALE => 116,
            libc::EDQUOT => 122,
            _ => return Self::Unsupported("filesystem: unrecognised Darwin errno"),
        };
        Self::Linux(error)
    }
}

pub(super) fn pathname(
    address: u64,
    path: &mut [u8; PATH_MAX],
    page_size: usize,
) -> Result<usize, Error> {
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
