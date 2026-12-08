pub(super) mod deadline;
pub(super) mod poll;

use nix::libc;
use std::{
    io,
    mem::size_of,
    ops::{Deref, DerefMut},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    ptr::NonNull,
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Debug)]
pub(super) enum Error {
    Linux(i32),
    Unsupported(&'static str),
}

impl Error {
    pub(super) fn last() -> Self {
        Self::native(unsafe { *libc::__error() })
    }
    pub(super) fn native(error: i32) -> Self {
        Self::Linux(match error {
            libc::EPERM => 1,
            libc::ENOENT => 2,
            libc::EINTR => 4,
            libc::EIO => 5,
            libc::EBADF => 9,
            libc::EAGAIN | libc::ENOMEM => 12,
            libc::EACCES => 13,
            libc::EFAULT => 14,
            libc::EINVAL => 22,
            libc::ENFILE => 23,
            libc::EMFILE => 24,
            libc::ENOTSUP => 95,
            _ => return Self::Unsupported("Guest wait encountered an unrecognised Darwin errno"),
        })
    }
    pub(super) fn result(self) -> Result<u64, &'static str> {
        match self {
            Self::Linux(e) => Ok((-i64::from(e)) as u64),
            Self::Unsupported(e) => Err(e),
        }
    }
}

pub(super) struct Thread {
    queue: OwnedFd,
    active: AtomicBool,
    poisoned: AtomicBool,
}

impl Thread {
    pub(super) fn new() -> io::Result<Self> {
        let fd = unsafe { libc::kqueue() };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let queue = unsafe { OwnedFd::from_raw_fd(fd) };
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            queue,
            active: AtomicBool::new(false),
            poisoned: AtomicBool::new(false),
        })
    }
    fn acquire(&self) -> Result<Lease<'_>, Error> {
        if self.poisoned.load(Ordering::Relaxed) {
            return Err(Error::Unsupported("Guest wait queue cleanup failed"));
        }
        if self.active.swap(true, Ordering::AcqRel) {
            return Err(Error::Unsupported(
                "Concurrent guest waits require kernel thread management",
            ));
        }
        Ok(Lease { owner: self })
    }
}

struct Lease<'a> {
    owner: &'a Thread,
}
impl Lease<'_> {
    fn fd(&self) -> i32 {
        self.owner.queue.as_raw_fd()
    }
}
impl Drop for Lease<'_> {
    fn drop(&mut self) {
        self.owner.active.store(false, Ordering::Release);
    }
}

struct Buffer<T: Copy> {
    pointer: NonNull<T>,
    length: usize,
    bytes: usize,
}

impl<T: Copy> Buffer<T> {
    fn new(length: usize, initial: T) -> Result<Self, Error> {
        let bytes = length
            .checked_mul(size_of::<T>())
            .filter(|bytes| *bytes <= isize::MAX as usize)
            .ok_or(Error::Linux(12))?;
        if bytes == 0 {
            return Ok(Self {
                pointer: NonNull::dangling(),
                length,
                bytes,
            });
        }
        let pointer = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if pointer == libc::MAP_FAILED {
            return Err(Error::last());
        }
        let pointer = NonNull::new(pointer.cast::<T>()).ok_or(Error::Linux(12))?;
        for index in 0..length {
            unsafe { pointer.as_ptr().add(index).write(initial) };
        }
        Ok(Self {
            pointer,
            length,
            bytes,
        })
    }
}
impl<T: Copy> Deref for Buffer<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        unsafe { std::slice::from_raw_parts(self.pointer.as_ptr(), self.length) }
    }
}
impl<T: Copy> DerefMut for Buffer<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        unsafe { std::slice::from_raw_parts_mut(self.pointer.as_ptr(), self.length) }
    }
}
impl<T: Copy> Drop for Buffer<T> {
    fn drop(&mut self) {
        if self.bytes != 0 {
            unsafe { libc::munmap(self.pointer.as_ptr().cast(), self.bytes) };
        }
    }
}

unsafe extern "C" {
    #[link_name = "pselect$DARWIN_EXTSN"]
    fn pselect_unlimited(
        nfds: libc::c_int,
        read: *mut libc::fd_set,
        write: *mut libc::fd_set,
        except: *mut libc::fd_set,
        timeout: *const libc::timespec,
        mask: *const libc::sigset_t,
    ) -> libc::c_int;
}
