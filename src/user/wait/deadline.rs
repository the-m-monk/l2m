use super::Error;
use nix::libc;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(in crate::user) struct Timespec {
    pub seconds: i64,
    pub nanoseconds: i64,
}

pub(in crate::user) struct Deadline {
    end: Option<i128>,
    zero: bool,
}

fn now() -> Result<i128, Error> {
    let mut time: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_UPTIME_RAW, &mut time) } != 0 {
        return Err(Error::last());
    }
    Ok(i128::from(time.tv_sec) * 1_000_000_000 + i128::from(time.tv_nsec))
}

impl Deadline {
    pub(in crate::user) fn new(timeout: Option<Timespec>) -> Result<Self, Error> {
        let Some(time) = timeout else {
            return Ok(Self {
                end: None,
                zero: false,
            });
        };
        if time.seconds < 0 || !(0..1_000_000_000).contains(&time.nanoseconds) {
            return Err(Error::Linux(22));
        }
        let duration = i128::from(time.seconds) * 1_000_000_000 + i128::from(time.nanoseconds);
        Ok(Self {
            end: Some((now()? + duration).min(i128::from(i64::MAX))),
            zero: duration == 0,
        })
    }
    pub(in crate::user) fn remaining(&self) -> Result<Option<Timespec>, Error> {
        let Some(end) = self.end else {
            return Ok(None);
        };
        let left = (end - now()?).max(0);
        Ok(Some(Timespec {
            seconds: (left / 1_000_000_000) as i64,
            nanoseconds: (left % 1_000_000_000) as i64,
        }))
    }
    pub(in crate::user) fn updates_timeout(&self) -> bool {
        self.end.is_some() && !self.zero
    }
}
