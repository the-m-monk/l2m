use crate::auxtypes::Breakpoint;
use std::{
    io,
    ops::Deref,
    pin::Pin,
    sync::{
        Mutex,
        atomic::{AtomicPtr, AtomicUsize, Ordering},
    },
};

#[derive(Clone)]
pub(super) struct Image {
    pub path: Box<str>,
    pub load_bias: usize,
    pub start: usize,
    pub end: usize,
    pub breakpoints: Box<[Breakpoint]>,
}

pub(super) struct Snapshot {
    pub addresses: Box<[usize]>,
    pub images: Vec<Image>,
}

impl Snapshot {
    fn new(images: Vec<Image>) -> io::Result<Self> {
        let mut addresses = images
            .iter()
            .flat_map(|image| &image.breakpoints)
            .map(|breakpoint| {
                breakpoint.runtime_address.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Breakpoint has no runtime address",
                    )
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        addresses.sort_unstable();
        addresses.dedup();
        Ok(Self {
            addresses: addresses.into_boxed_slice(),
            images,
        })
    }
}

pub(super) struct Registry {
    current: AtomicPtr<Snapshot>,
    readers: AtomicUsize,
    retired: Mutex<Vec<Pin<Box<Snapshot>>>>,
}

impl Registry {
    pub fn new(images: Vec<Image>) -> io::Result<Self> {
        Ok(Self {
            current: AtomicPtr::new(Box::into_raw(Box::new(Snapshot::new(images)?))),
            readers: AtomicUsize::new(0),
            retired: Mutex::new(Vec::new()),
        })
    }

    pub fn read(&self) -> Guard<'_> {
        self.readers.fetch_add(1, Ordering::SeqCst);
        Guard {
            registry: self,
            snapshot: self.current.load(Ordering::SeqCst),
        }
    }

    pub fn replace_image(&self, image: Option<Image>, start: usize, end: usize) -> io::Result<()> {
        let mut retired = self
            .retired
            .lock()
            .map_err(|_| io::Error::other("Breakpoint registry lock is poisoned"))?;
        let mut images = unsafe { &*self.current.load(Ordering::SeqCst) }
            .images
            .clone();
        images.retain(|image| image.end <= start || image.start >= end);
        if let Some(image) = image {
            images.push(image);
        }
        let next = Box::into_raw(Box::new(Snapshot::new(images)?));
        let previous = self.current.swap(next, Ordering::SeqCst);
        retired.push(Box::into_pin(unsafe { Box::from_raw(previous) }));
        if self.readers.load(Ordering::SeqCst) == 0 {
            retired.clear();
        }
        Ok(())
    }
}

impl Drop for Registry {
    fn drop(&mut self) {
        unsafe { drop(Box::from_raw(*self.current.get_mut())) };
    }
}

pub(super) struct Guard<'a> {
    registry: &'a Registry,
    snapshot: *const Snapshot,
}

impl Deref for Guard<'_> {
    type Target = Snapshot;
    fn deref(&self) -> &Snapshot {
        unsafe { &*self.snapshot }
    }
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.registry.readers.fetch_sub(1, Ordering::SeqCst);
    }
}
