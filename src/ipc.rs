use nix::{
    errno::Errno,
    fcntl::{FcntlArg, FdFlag, fcntl},
    sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg},
};
use std::{
    io::{self, IoSlice, IoSliceMut},
    os::{
        fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd},
        unix::net::UnixStream,
    },
};

pub fn send_fd(stream: &UnixStream, fd: BorrowedFd<'_>) -> io::Result<()> {
    let fds = [fd.as_raw_fd()];
    let data = [IoSlice::new(&[0])];
    loop {
        match sendmsg::<()>(
            stream.as_raw_fd(),
            &data,
            &[ControlMessage::ScmRights(&fds)],
            MsgFlags::empty(),
            None,
        ) {
            Ok(1) => return Ok(()),
            Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
            Err(Errno::EINTR) => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

pub fn recv_fd(stream: &UnixStream) -> io::Result<Option<OwnedFd>> {
    let mut marker = [0];
    let mut data = [IoSliceMut::new(&mut marker)];
    let mut control = nix::cmsg_space!([RawFd; 256]);
    let message = loop {
        match recvmsg::<()>(
            stream.as_raw_fd(),
            &mut data,
            Some(&mut control),
            MsgFlags::empty(),
        ) {
            Ok(message) => break message,
            Err(Errno::EINTR) => continue,
            Err(error) => return Err(error.into()),
        }
    };

    let mut received = Vec::new();
    for control in message.cmsgs()? {
        if let ControlMessageOwned::ScmRights(fds) = control {
            for fd in fds {
                received.push(unsafe { OwnedFd::from_raw_fd(fd) });
            }
        }
    }

    if message.bytes == 0 && received.is_empty() {
        return Ok(None);
    }
    if received.len() != 1 || marker != [0] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Expected one file descriptor and its marker",
        ));
    }

    let fd = received.pop().unwrap();
    fcntl(&fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
    Ok(Some(fd))
}
