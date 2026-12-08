use super::{Buffer, Error, Lease, Thread, deadline::Deadline, pselect_unlimited};
use crate::user::signals;
use nix::libc;
use std::{mem::size_of, sync::atomic::Ordering};

pub(in crate::user) const INPUT: u16 = 0x001 | 0x040;
pub(in crate::user) const OUTPUT: u16 = 0x004 | 0x100;
const PRI: u16 = 0x002;
const ERR: u16 = 0x008;
const HUP: u16 = 0x010;
const NVAL: u16 = 0x020;
const RDHUP: u16 = 0x2000;
const KNOWN: u16 = INPUT | OUTPUT | PRI | ERR | HUP | NVAL | 0x400 | RDHUP;
const IGNORE: u8 = 0;
const INVALID: u8 = 1;
const ALWAYS: u8 = 2;
const PIPE: u8 = 3;
const TTY: u8 = 4;
const MASTER: u8 = 5;
const STREAM: u8 = 6;
const DATAGRAM: u8 = 7;

#[repr(C)]
#[derive(Clone, Copy)]
pub(in crate::user) struct Pollfd {
    pub fd: i32,
    pub events: u16,
    pub revents: u16,
}
const _: () = assert!(size_of::<Pollfd>() == 8);

#[derive(Clone, Copy)]
pub(in crate::user) struct Entry {
    pub poll: Pollfd,
    pub index: usize,
    group: usize,
    kind: u8,
    access: i32,
    registered: u8,
    read_eof: bool,
    write_eof: bool,
    write_ready: bool,
    read_bytes: i64,
    error: bool,
    urgent: bool,
    unconnected: bool,
}

impl Entry {
    pub(in crate::user) const EMPTY: Self = Self {
        poll: Pollfd {
            fd: -1,
            events: 0,
            revents: 0,
        },
        index: 0,
        group: 0,
        kind: IGNORE,
        access: 0,
        registered: 0,
        read_eof: false,
        write_eof: false,
        write_ready: false,
        read_bytes: 0,
        error: false,
        urgent: false,
        unconnected: false,
    };
    pub(in crate::user) fn import(poll: Pollfd, index: usize) -> Result<Self, Error> {
        if poll.fd >= 0 && poll.events & !KNOWN != 0 {
            return Err(Error::Unsupported(
                "ppoll: unsupported Linux poll event flags",
            ));
        }
        Ok(Self {
            poll: Pollfd { revents: 0, ..poll },
            index,
            ..Self::EMPTY
        })
    }
}

pub(in crate::user) fn entries(
    count: usize,
) -> Result<impl std::ops::DerefMut<Target = [Entry]>, Error> {
    Buffer::new(count, Entry::EMPTY)
}

pub(in crate::user) struct Backend<'a> {
    lease: Lease<'a>,
    entries: &'a mut [Entry],
    native: Buffer<libc::pollfd>,
    bits: Buffer<u32>,
    cleaned: bool,
}

fn event(fd: i32, filter: i16, flags: u16, index: usize) -> libc::kevent64_s {
    libc::kevent64_s {
        ident: fd as u64,
        filter,
        flags,
        fflags: if filter == libc::EVFILT_EXCEPT {
            libc::NOTE_OOB
        } else {
            0
        },
        data: 0,
        udata: index as u64,
        ext: [0; 2],
    }
}

impl<'a> Backend<'a> {
    pub(in crate::user) fn new(
        thread: &'a Thread,
        entries: &'a mut [Entry],
    ) -> Result<Self, Error> {
        entries.sort_unstable_by_key(|entry| (entry.poll.fd, entry.index));
        let lease = thread.acquire()?;
        let bits = Buffer::new(lease.fd() as usize / 32 + 1, 0)?;
        let native = Buffer::new(
            entries.len(),
            libc::pollfd {
                fd: -1,
                events: 0,
                revents: 0,
            },
        )?;
        let mut backend = Self {
            lease,
            entries,
            native,
            bits,
            cleaned: false,
        };
        for index in 0..backend.entries.len() {
            let fd = backend.entries[index].poll.fd;
            if fd < 0 {
                continue;
            }
            if index > 0 && backend.entries[index - 1].poll.fd == fd {
                backend.entries[index].group = backend.entries[index - 1].group;
                continue;
            }
            backend.entries[index].group = index;
            let kind = backend.classify(index)?;
            backend.entries[index].kind = kind;
            if matches!(kind, PIPE | TTY | MASTER | STREAM | DATAGRAM) {
                backend.registration(index, false)?;
            }
        }
        Ok(backend)
    }

    fn classify(&mut self, index: usize) -> Result<u8, Error> {
        let fd = self.entries[index].poll.fd;
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut stat) } < 0 {
            return if unsafe { *libc::__error() } == libc::EBADF {
                Ok(INVALID)
            } else {
                Err(Error::last())
            };
        }
        let access = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if access < 0 {
            return Err(Error::last());
        }
        self.entries[index].access = access & libc::O_ACCMODE;
        match stat.st_mode & libc::S_IFMT {
            libc::S_IFREG | libc::S_IFDIR => Ok(ALWAYS),
            libc::S_IFIFO => Ok(PIPE),
            libc::S_IFSOCK => {
                let mut kind: libc::c_int = 0;
                let mut size = size_of::<libc::c_int>() as libc::socklen_t;
                if unsafe {
                    libc::getsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_TYPE,
                        (&mut kind as *mut libc::c_int).cast(),
                        &mut size,
                    )
                } < 0
                {
                    return Err(Error::last());
                }
                if kind == libc::SOCK_DGRAM {
                    return Ok(DATAGRAM);
                }
                if kind != libc::SOCK_STREAM {
                    return Err(Error::Unsupported("ppoll: unsupported native socket type"));
                }
                let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                let mut length = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                if unsafe {
                    libc::getpeername(
                        fd,
                        (&mut address as *mut libc::sockaddr_storage).cast(),
                        &mut length,
                    )
                } < 0
                {
                    if !matches!(unsafe { *libc::__error() }, libc::ENOTCONN | libc::EINVAL) {
                        return Err(Error::last());
                    }
                    self.entries[index].unconnected = true;
                }
                Ok(STREAM)
            }
            libc::S_IFCHR => {
                if unsafe { libc::isatty(fd) } != 0 {
                    let mut path = [0_u8; 1024];
                    if unsafe { libc::fcntl(fd, libc::F_GETPATH, path.as_mut_ptr()) } >= 0
                        && path.starts_with(b"/dev/ptmx\0")
                    {
                        return Ok(MASTER);
                    }
                    return Ok(TTY);
                }
                for name in [c"/dev/null", c"/dev/zero"] {
                    let mut device: libc::stat = unsafe { std::mem::zeroed() };
                    if unsafe { libc::stat(name.as_ptr(), &mut device) } == 0
                        && stat.st_rdev == device.st_rdev
                    {
                        return Ok(ALWAYS);
                    }
                }
                Err(Error::Unsupported(
                    "ppoll: unsupported native character device",
                ))
            }
            _ => Err(Error::Unsupported(
                "ppoll: unsupported native descriptor type",
            )),
        }
    }

    fn registration(&mut self, index: usize, delete: bool) -> Result<(), Error> {
        let entry = self.entries[index];
        let mut changes: [libc::kevent64_s; 3] = unsafe { std::mem::zeroed() };
        let mut receipts: [libc::kevent64_s; 3] = unsafe { std::mem::zeroed() };
        let mut count = 0;
        let priority = self.entries[index..]
            .iter()
            .take_while(|e| e.poll.fd == entry.poll.fd)
            .any(|e| e.poll.events & PRI != 0);
        if !delete && priority && matches!(entry.kind, TTY | MASTER) {
            return Err(Error::Unsupported(
                "ppoll: terminal priority polling requires packet-mode support",
            ));
        }
        for (bit, filter) in [
            (1, libc::EVFILT_READ),
            (2, libc::EVFILT_WRITE),
            (4, libc::EVFILT_EXCEPT),
        ] {
            if delete {
                if entry.registered & bit == 0 {
                    continue;
                }
            } else if bit == 4 && !(priority && entry.kind == STREAM) {
                continue;
            }
            changes[count] = event(
                entry.poll.fd,
                filter,
                libc::EV_RECEIPT
                    | if delete {
                        libc::EV_DELETE
                    } else {
                        libc::EV_ADD | libc::EV_CLEAR
                    },
                index,
            );
            if !delete {
                self.entries[index].registered |= bit;
            }
            count += 1;
        }
        if count == 0 {
            return Ok(());
        }
        let zero = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let result = unsafe {
            libc::kevent64(
                self.lease.fd(),
                changes.as_ptr(),
                count as i32,
                receipts.as_mut_ptr(),
                count as i32,
                0,
                &zero,
            )
        };
        if result < 0 {
            return Err(Error::last());
        }
        if result as usize != count {
            return Err(Error::Unsupported(
                "Guest wait queue returned incomplete registration receipts",
            ));
        }
        for receipt in &receipts[..count] {
            if receipt.flags & libc::EV_ERROR == 0 {
                return Err(Error::Unsupported(
                    "Guest wait queue returned an invalid registration receipt",
                ));
            }
            let error = receipt.data as i32;
            if error == 0 || (delete && matches!(error, libc::ENOENT | libc::EBADF)) {
                continue;
            }
            if !delete && error == libc::EBADF {
                self.entries[index].kind = INVALID;
                continue;
            }
            if matches!(error, libc::EINVAL | libc::ENODEV | libc::ENOTSUP) {
                return Err(Error::Unsupported(
                    "ppoll: native descriptor does not support the required event filters",
                ));
            }
            return Err(Error::native(error));
        }
        if delete {
            self.entries[index].registered = 0;
        }
        Ok(())
    }

    fn drain(&mut self) -> Result<(), Error> {
        let mut events: [libc::kevent64_s; 64] = unsafe { std::mem::zeroed() };
        let zero = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let mut budget = self.entries.len().saturating_mul(3).max(64);
        while budget != 0 {
            let count = unsafe {
                libc::kevent64(
                    self.lease.fd(),
                    std::ptr::null(),
                    0,
                    events.as_mut_ptr(),
                    events.len() as i32,
                    0,
                    &zero,
                )
            };
            if count < 0 {
                return Err(Error::last());
            }
            for event in &events[..count as usize] {
                let Some(entry) = self.entries.get_mut(event.udata as usize) else {
                    return Err(Error::Unsupported(
                        "Guest wait queue returned an invalid descriptor index",
                    ));
                };
                if entry.poll.fd as u64 != event.ident {
                    return Err(Error::Unsupported(
                        "Guest wait queue descriptor identity changed",
                    ));
                }
                if event.flags & libc::EV_ERROR != 0 {
                    return Err(Error::native(event.data as i32));
                }
                let eof = event.flags & libc::EV_EOF != 0;
                if matches!(entry.kind, STREAM | DATAGRAM)
                    && event.fflags != 0
                    && event.filter != libc::EVFILT_EXCEPT
                {
                    entry.error = true;
                }
                match event.filter {
                    libc::EVFILT_READ => {
                        entry.read_eof |= eof;
                        entry.read_bytes = event.data;
                    }
                    libc::EVFILT_WRITE => {
                        entry.write_eof |= eof;
                        if !eof {
                            entry.write_ready = event.data > 0;
                        }
                    }
                    libc::EVFILT_EXCEPT => entry.urgent = event.fflags & libc::NOTE_OOB != 0,
                    _ => {
                        return Err(Error::Unsupported(
                            "Guest wait queue returned an unsupported filter",
                        ));
                    }
                }
            }
            if count as usize != events.len() {
                break;
            }
            budget = budget.saturating_sub(count as usize);
        }
        Ok(())
    }

    fn probe(&mut self) -> Result<usize, Error> {
        self.drain()?;
        self.native.fill(libc::pollfd {
            fd: -1,
            events: 0,
            revents: 0,
        });
        for index in 0..self.entries.len() {
            let entry = self.entries[index];
            let kind = self.entries[entry.group].kind;
            if entry.poll.fd < 0 || matches!(kind, IGNORE | INVALID | ALWAYS) {
                continue;
            }
            let poll = &mut self.native[entry.group];
            poll.fd = entry.poll.fd;
            poll.events |= libc::POLLHUP;
            if entry.poll.events & INPUT != 0 {
                poll.events |= libc::POLLIN;
            }
            if entry.poll.events & OUTPUT != 0 {
                poll.events |= libc::POLLOUT;
            }
            if entry.poll.events & PRI != 0 {
                poll.events |= libc::POLLPRI;
            }
        }
        for chunk in self.native.chunks_mut(1024) {
            if unsafe { libc::poll(chunk.as_mut_ptr(), chunk.len() as libc::nfds_t, 0) } < 0 {
                return Err(Error::last());
            }
        }
        let mut count = 0;
        for index in 0..self.entries.len() {
            let entry = self.entries[index];
            if entry.poll.fd < 0 {
                self.entries[index].poll.revents = 0;
                continue;
            }
            let meta = self.entries[entry.group];
            let native = self.native[entry.group].revents;
            let mut always = if native & libc::POLLERR != 0 || meta.error {
                ERR
            } else {
                0
            };
            let mut ready = 0;
            match meta.kind {
                INVALID => always = NVAL,
                ALWAYS => ready = INPUT | OUTPUT,
                PIPE => {
                    if meta.access != libc::O_WRONLY {
                        if native & libc::POLLIN != 0 {
                            ready |= INPUT;
                        }
                        if meta.read_eof {
                            always |= HUP;
                            if meta.read_bytes <= 0 {
                                ready &= !INPUT;
                            }
                        }
                    }
                    if meta.access != libc::O_RDONLY {
                        if native & libc::POLLOUT != 0 {
                            ready |= OUTPUT;
                        }
                        if meta.write_eof {
                            always |= ERR;
                            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
                            if unsafe { libc::fstat(entry.poll.fd, &mut stat) } < 0 {
                                return Err(Error::last());
                            }
                            if stat.st_size == 0 || meta.write_ready {
                                ready |= OUTPUT;
                            } else if entry.poll.events & OUTPUT != 0 {
                                return Err(Error::Unsupported(
                                    "ppoll: broken pipe capacity cannot be inferred accurately from Darwin",
                                ));
                            }
                        }
                    }
                }
                TTY | MASTER => {
                    if native & libc::POLLIN != 0 {
                        ready |= INPUT;
                    }
                    if native & libc::POLLOUT != 0 {
                        ready |= OUTPUT;
                    }
                    if meta.read_eof || meta.write_eof || native & libc::POLLHUP != 0 {
                        always |= HUP;
                        if meta.kind == TTY {
                            always |= ERR;
                            ready |= INPUT | OUTPUT;
                        } else if meta.read_bytes <= 0 {
                            ready &= !INPUT;
                        }
                    }
                }
                STREAM | DATAGRAM => {
                    if meta.unconnected && !(meta.read_eof && meta.write_eof) {
                        return Err(Error::Unsupported(
                            "ppoll: unconnected, connecting or listening stream sockets are unsupported",
                        ));
                    }
                    if native & libc::POLLIN != 0 || meta.read_eof {
                        ready |= INPUT;
                    }
                    if native & libc::POLLOUT != 0 || meta.write_ready || meta.write_eof {
                        ready |= OUTPUT;
                    }
                    if meta.read_eof {
                        ready |= RDHUP;
                    }
                    if meta.read_eof && meta.write_eof {
                        always |= HUP;
                    }
                    if meta.urgent {
                        ready |= PRI;
                    }
                }
                _ => (),
            }
            if native & libc::POLLNVAL != 0 {
                return Err(Error::Unsupported(
                    "ppoll: Darwin rejected a descriptor classified as pollable",
                ));
            }
            let revents = always | (ready & entry.poll.events);
            self.entries[index].poll.revents = revents;
            count += usize::from(revents != 0);
        }
        Ok(count)
    }

    pub(in crate::user) fn run(
        &mut self,
        deadline: &Deadline,
        signals: &signals::Thread,
        mask: u64,
    ) -> Result<usize, Error> {
        loop {
            let ready = self.probe()?;
            if ready != 0 {
                return Ok(ready);
            }
            let left = deadline.remaining()?;
            let expired = left
                .as_ref()
                .is_some_and(|time| time.seconds == 0 && time.nanoseconds == 0);
            self.bits.fill(0);
            let fd = self.lease.fd() as usize;
            self.bits[fd / 32] = 1 << (fd % 32);
            let time = left.map(|time| libc::timespec {
                tv_sec: time.seconds,
                tv_nsec: time.nanoseconds,
            });
            let mut native_mask = 0;
            if unsafe {
                libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut native_mask)
            } != 0
            {
                return Err(Error::Unsupported(
                    "Cannot query native mask for guest wait",
                ));
            }
            signals::update_native_mask(mask, &mut native_mask);
            let armed = signals.arm(mask).map_err(Error::Unsupported)?;
            let result = if expired {
                let mut pending = 0;
                if unsafe { libc::sigpending(&mut pending) } != 0 {
                    Err(Error::last())
                } else if pending & !native_mask != 0 {
                    let error = unsafe {
                        libc::pthread_sigmask(libc::SIG_SETMASK, &native_mask, std::ptr::null_mut())
                    };
                    if error != 0 {
                        Err(Error::native(error))
                    } else {
                        Ok(())
                    }
                } else {
                    Ok(())
                }
            } else {
                let result = unsafe {
                    pselect_unlimited(
                        self.lease.fd() + 1,
                        self.bits.as_mut_ptr().cast(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        time.as_ref().map_or(std::ptr::null(), std::ptr::from_ref),
                        &native_mask,
                    )
                };
                if result < 0 {
                    Err(Error::last())
                } else {
                    Ok(())
                }
            };
            let interrupted = armed.finish().map_err(Error::Unsupported)?;
            result?;
            if interrupted {
                return Err(Error::Linux(4));
            }
            if expired {
                return Ok(0);
            }
        }
    }

    pub(in crate::user) fn entries(&self) -> &[Entry] {
        self.entries
    }
    fn cleanup(&mut self) -> Result<(), Error> {
        let mut result = Ok(());
        for index in 0..self.entries.len() {
            if self.entries[index].registered != 0
                && let Err(error) = self.registration(index, true)
            {
                result = Err(error);
            }
        }
        if result.is_err() {
            self.lease.owner.poisoned.store(true, Ordering::Relaxed);
        }
        self.cleaned = true;
        result
    }
    pub(in crate::user) fn finish(mut self) -> Result<(), Error> {
        self.cleanup()
    }
}

impl Drop for Backend<'_> {
    fn drop(&mut self) {
        if !self.cleaned {
            let _ = self.cleanup();
        }
    }
}
