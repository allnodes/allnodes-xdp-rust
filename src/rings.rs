
use {
    bytes::Bytes,
    std::{io, os::fd::RawFd, time::Duration},
};

pub(crate) const SERVICE_STEP: Duration = Duration::from_micros(50);

pub(crate) trait RxRing: Send {
    fn pop(&mut self) -> Option<(usize, usize)>;
    fn frame(&self, f: usize) -> &[u8];
    fn release(&mut self, f: usize);
    fn take(&mut self, f: usize, at: usize, len: usize) -> Bytes;
    fn refill(&mut self) -> usize;
    fn fill_needs_wakeup(&self) -> bool;
    fn wake(&self) -> io::Result<()>;
}

pub(crate) trait RingProbe: Send + Sync {
    fn rx_pending(&self) -> bool;
    fn fill_wants_wakeup(&self) -> bool;
    fn fd(&self) -> RawFd;
    fn statistics(&self) -> Option<io::Result<libc::xdp_statistics>>;
    fn retire(&self);
}

impl<T: RxRing + ?Sized> RxRing for Box<T> {
    fn pop(&mut self) -> Option<(usize, usize)> {
        (**self).pop()
    }
    fn frame(&self, f: usize) -> &[u8] {
        (**self).frame(f)
    }
    fn release(&mut self, f: usize) {
        (**self).release(f);
    }
    fn take(&mut self, f: usize, at: usize, len: usize) -> Bytes {
        (**self).take(f, at, len)
    }
    fn refill(&mut self) -> usize {
        (**self).refill()
    }
    fn fill_needs_wakeup(&self) -> bool {
        (**self).fill_needs_wakeup()
    }
    fn wake(&self) -> io::Result<()> {
        (**self).wake()
    }
}

pub(crate) struct Arrived<'a, R: RxRing + ?Sized> {
    rx: &'a mut R,
    f: usize,
    len: usize,
    taken: bool,
}

impl<R: RxRing + ?Sized> Arrived<'_, R> {
    #[inline]
    pub(crate) fn frame(&self) -> Option<&[u8]> {
        self.rx.frame(self.f).get(..self.len)
    }

    #[inline]
    pub(crate) fn take(mut self, at: usize, len: usize) -> Bytes {
        self.taken = true;
        self.rx.take(self.f, at, len)
    }
}

impl<R: RxRing + ?Sized> Drop for Arrived<'_, R> {
    #[inline]
    fn drop(&mut self) {
        if !self.taken {
            self.rx.release(self.f);
        }
    }
}

#[inline]
pub(crate) fn drain<R: RxRing + ?Sized>(
    rx: &mut R,
    max: usize,
    mut each: impl FnMut(Arrived<'_, R>),
) -> usize {
    let mut n = 0;
    while n < max {
        let Some((f, len)) = rx.pop() else { break };
        n += 1;
        each(Arrived {
            rx: &mut *rx,
            f,
            len,
            taken: false,
        });
    }
    n
}

impl<T: RingProbe + ?Sized> RingProbe for Box<T> {
    fn rx_pending(&self) -> bool {
        (**self).rx_pending()
    }
    fn fill_wants_wakeup(&self) -> bool {
        (**self).fill_wants_wakeup()
    }
    fn fd(&self) -> RawFd {
        (**self).fd()
    }
    fn statistics(&self) -> Option<io::Result<libc::xdp_statistics>> {
        (**self).statistics()
    }
    fn retire(&self) {
        (**self).retire();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WakeOutcome {
    Retry,
    LinkDown,
    Fatal,
    Gone,
}

pub(crate) fn classify_wake_error(e: &io::Error) -> WakeOutcome {
    match e.raw_os_error() {
        Some(libc::EAGAIN | libc::EBUSY | libc::ENOBUFS | libc::EINTR) => WakeOutcome::Retry,
        Some(libc::ENETDOWN) => WakeOutcome::LinkDown,
        Some(libc::ENXIO | libc::ENODEV) => WakeOutcome::Gone,
        _ => WakeOutcome::Fatal,
    }
}

pub(crate) fn errno_name(e: &io::Error) -> &'static str {
    match e.raw_os_error() {
        Some(libc::ENXIO) => "ENXIO",
        Some(libc::ENODEV) => "ENODEV",
        Some(libc::EBADF) => "EBADF",
        Some(libc::EINVAL) => "EINVAL",
        Some(libc::EFAULT) => "EFAULT",
        Some(libc::ENOTCONN) => "ENOTCONN",
        Some(libc::EOPNOTSUPP) => "EOPNOTSUPP",
        Some(libc::ENOMEM) => "ENOMEM",
        Some(libc::EPERM) => "EPERM",
        Some(libc::EAGAIN) => "EAGAIN",
        Some(libc::EBUSY) => "EBUSY",
        Some(libc::ENOBUFS) => "ENOBUFS",
        Some(libc::EINTR) => "EINTR",
        Some(libc::ENETDOWN) => "ENETDOWN",
        Some(_) => "errno",
        None => "not an OS error",
    }
}

#[cfg(target_os = "linux")]
pub(crate) use real::{XskProbe, XskRx};
#[cfg(target_os = "linux")]
pub(crate) use real::{place_frame_memory, split};

#[cfg(target_os = "linux")]
mod real {
    use {
        super::{RingProbe, RxRing},
        crate::{
            setup::BoundQueue,
            device::{RingMmap, RxFillRing, mmap_ring},
            socket,
            umem::{Frame, OwnedUmem, OwnedUmemFrame, Umem},
        },
        bytes::Bytes,
        crossbeam_queue::ArrayQueue,
        parking_lot::Mutex,
        std::{
            io, mem,
            os::fd::{AsFd, AsRawFd, RawFd},
            ptr, slice,
            sync::{
                Arc,
                atomic::{AtomicBool, AtomicU32, Ordering},
            },
        },
    };

    struct XskOwner {
        _socket: socket::Socket<OwnedUmem>,
        base: usize,
        len: usize,
        frame_size: usize,
    }

    // SAFETY: after the split the owner is only read for the fd and UMEM bounds.
    unsafe impl Sync for XskOwner {}

    impl XskOwner {
        fn bytes(&self, at: usize, len: usize) -> Option<*mut u8> {
            (at.checked_add(len)? <= self.len).then(|| (self.base + at) as *mut u8)
        }
    }

    pub(crate) struct XskRx {
        fill: RxFillRing<OwnedUmemFrame>,
        ring: socket::RxRing,
        free: Vec<usize>,
        fd: RawFd,
        #[cfg(debug_assertions)]
        pool: Vec<bool>,
        owner: Arc<XskOwner>,
        returns: Arc<Returns>,
        lent: usize,
        lendable: usize,
    }

    struct Returns {
        owner: Arc<XskOwner>,
        frames: ArrayQueue<usize>,
    }

    struct Loan {
        home: Arc<Returns>,
        at: usize,
        len: usize,
    }

    impl AsRef<[u8]> for Loan {
        fn as_ref(&self) -> &[u8] {
            match self.home.owner.bytes(self.at, self.len) {
                // SAFETY: the kernel cannot rewrite a frame that is on none of its rings.
                Some(p) => unsafe { slice::from_raw_parts(p.cast_const(), self.len) },
                None => &[],
            }
        }
    }

    impl Drop for Loan {
        fn drop(&mut self) {
            let c = chunk(self.at, self.home.owner.frame_size);
            let back = self.home.frames.push(c);
            debug_assert!(back.is_ok(), "frame {c} came back twice");
        }
    }

    pub(crate) struct XskProbe {
        rx: Idx,
        fill: Idx,
        maps: Vec<RingMmap<u64>>,
        fd: RawFd,
        owner: Mutex<Option<Arc<XskOwner>>>,
    }

    #[derive(Clone, Copy)]
    struct Idx {
        producer: *const AtomicU32,
        consumer: *const AtomicU32,
        flags: *const AtomicU32,
    }

    static INERT: AtomicU32 = AtomicU32::new(0);

    impl Idx {
        const fn of(m: &RingMmap<u64>) -> Self {
            Self {
                producer: m.producer.cast_const(),
                consumer: m.consumer.cast_const(),
                flags: m.flags.cast_const(),
            }
        }

        const fn inert() -> Self {
            Self {
                producer: &raw const INERT,
                consumer: &raw const INERT,
                flags: &raw const INERT,
            }
        }
    }

    impl XskProbe {
        pub(crate) const fn inert() -> Self {
            Self {
                rx: Idx::inert(),
                fill: Idx::inert(),
                maps: Vec::new(),
                fd: -1,
                owner: Mutex::new(None),
            }
        }
    }

    // SAFETY: atomic loads through pointers into pages mapped for the probe's life, or `INERT`.
    unsafe impl Sync for XskProbe {}
    unsafe impl Send for XskProbe {}

    #[cfg(debug_assertions)]
    fn in_pool(pool: &[bool], f: usize, frame_size: usize) -> bool {
        f.is_multiple_of(frame_size) && pool.get(f / frame_size).copied().unwrap_or(false)
    }

    const fn chunk(f: usize, frame_size: usize) -> usize {
        f & !(frame_size - 1)
    }

    pub(crate) fn split(bound: BoundQueue) -> io::Result<(XskRx, XskProbe)> {
        let BoundQueue {
            rx,
            socket,
            queue,
            sizing,
            ..
        } = bound;
        let ring = rx.ring.ok_or_else(|| {
            io::Error::other(format!("queue {queue}: the socket has no receive ring"))
        })?;
        let umem = socket.umem();
        let frames = umem.capacity();
        let mut free = Vec::with_capacity(frames);
        while let Some(f) = umem.reserve() {
            free.push(f.offset().0);
        }
        #[cfg(debug_assertions)]
        let pool = vec![true; umem.capacity()];
        let fd = socket.as_fd().as_raw_fd();
        let offsets = mmap_offsets(fd)?;
        let owner = Arc::new(XskOwner {
            base: umem.as_ptr() as usize,
            len: umem.len(),
            frame_size: umem.frame_size(),
            _socket: socket,
        });
        // SAFETY: maps only the index pages (size 0 after `desc`) of rings this socket has.
        let (prx, pfill) = unsafe {
            (
                mmap_ring::<u64>(fd, 0, &offsets.rx, libc::XDP_PGOFF_RX_RING as u64)?,
                mmap_ring::<u64>(fd, 0, &offsets.fr, libc::XDP_UMEM_PGOFF_FILL_RING)?,
            )
        };
        let returns = Arc::new(Returns {
            owner: Arc::clone(&owner),
            frames: ArrayQueue::new(frames.max(1)),
        });
        Ok((
            XskRx {
                fill: rx.fill,
                ring,
                free,
                fd,
                #[cfg(debug_assertions)]
                pool,
                owner: Arc::clone(&owner),
                returns,
                lent: 0,
                lendable: sizing.lendable(),
            },
            XskProbe {
                rx: Idx::of(&prx),
                fill: Idx::of(&pfill),
                maps: vec![prx, pfill],
                fd,
                owner: Mutex::new(Some(owner)),
            },
        ))
    }

    fn mmap_offsets(fd: RawFd) -> io::Result<libc::xdp_mmap_offsets> {
        // SAFETY: zeroed C struct; getsockopt writes at most `len` bytes.
        let mut off: libc::xdp_mmap_offsets = unsafe { mem::zeroed() };
        let mut len = size_of::<libc::xdp_mmap_offsets>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_XDP,
                libc::XDP_MMAP_OFFSETS,
                (&raw mut off).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(off)
    }

    impl XskRx {
        pub(crate) const fn fd(&self) -> RawFd {
            self.fd
        }
    }

    impl RxRing for XskRx {
        #[inline]
        fn pop(&mut self) -> Option<(usize, usize)> {
            let d = match self.ring.read() {
                Some(d) => d,
                None => {
                    self.ring.sync(true);
                    self.ring.read()?
                }
            };
            Some((d.addr as usize, d.len as usize))
        }

        #[inline]
        fn frame(&self, f: usize) -> &[u8] {
            let o = &*self.owner;
            let end = chunk(f, o.frame_size) + o.frame_size;
            match end
                .checked_sub(f)
                .and_then(|len| o.bytes(f, len).map(|p| (p, len)))
            {
                // SAFETY: the kernel does not rewrite this frame until it is back on the fill ring.
                Some((p, len)) => unsafe { slice::from_raw_parts(p.cast_const(), len) },
                None => &[],
            }
        }

        #[inline]
        fn release(&mut self, f: usize) {
            let c = chunk(f, self.owner.frame_size);
            #[cfg(debug_assertions)]
            debug_assert!(
                in_pool(&self.pool, c, self.owner.frame_size),
                "frame {c} is not in the receive pool"
            );
            self.free.push(c);
        }

        fn take(&mut self, f: usize, at: usize, len: usize) -> Bytes {
            let Some(end) = at.checked_add(len).filter(|end| *end <= self.frame(f).len()) else {
                self.release(f);
                return Bytes::new();
            };
            if self.lent < self.lendable {
                self.lent += 1;
                return Bytes::from_owner(Loan {
                    home: Arc::clone(&self.returns),
                    at: f + at,
                    len,
                });
            }
            let copy = Bytes::copy_from_slice(&self.frame(f)[at..end]);
            self.release(f);
            copy
        }

        fn refill(&mut self) -> usize {
            while let Some(c) = self.returns.frames.pop() {
                self.lent = self.lent.saturating_sub(1);
                self.release(c);
            }
            self.ring.commit();
            self.fill.sync(false);
            let mut n = 0;
            while let Some(f) = self.free.pop() {
                if self.fill.write(OwnedUmemFrame::from_offset(f, 0)).is_err() {
                    self.free.push(f);
                    break;
                }
                n += 1;
            }
            if n > 0 {
                self.fill.commit();
            }
            n
        }

        #[inline]
        fn fill_needs_wakeup(&self) -> bool {
            self.fill.needs_wakeup()
        }

        fn wake(&self) -> io::Result<()> {
            // SAFETY: a zero-length non-blocking receive on our own descriptor.
            let rc = unsafe {
                libc::recvfrom(
                    self.fd,
                    ptr::null_mut(),
                    0,
                    libc::MSG_DONTWAIT,
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }

    fn nonempty(m: &Idx) -> bool {
        // SAFETY: `m` points into a live index page or `INERT`; atomic loads only.
        unsafe { (*m.producer).load(Ordering::Acquire) != (*m.consumer).load(Ordering::Acquire) }
    }

    impl RingProbe for XskProbe {
        fn rx_pending(&self) -> bool {
            nonempty(&self.rx)
        }

        fn fill_wants_wakeup(&self) -> bool {
            // SAFETY: as in `nonempty`.
            let flagged = unsafe {
                (*self.fill.flags).load(Ordering::Acquire) & libc::XDP_RING_NEED_WAKEUP != 0
            };
            flagged && nonempty(&self.fill)
        }

        fn fd(&self) -> RawFd {
            self.fd
        }

        fn statistics(&self) -> Option<io::Result<libc::xdp_statistics>> {
            let g = self.owner.lock();
            g.as_ref()?;
            Some(xdp_statistics(self.fd))
        }

        fn retire(&self) {
            drop(self.owner.lock().take());
            for m in &self.maps {
                // SAFETY: replaces the probe's mapping with zeroed anonymous memory; atomic.
                // A failed one may leave the range unmapped before kernel 6.12.
                let p = unsafe {
                    libc::mmap(
                        m.mmap.cast_mut().cast(),
                        m.mmap_len,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_FIXED | libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                        -1,
                        0,
                    )
                };
                if p == libc::MAP_FAILED {
                    tracing::error!(
                        operation = "replace_ring_mapping",
                        error = %io::Error::last_os_error(),
                        risk = "range may be unmapped (kernels before 6.12)",
                        leftover = "socket stays open",
                        "XDP socket ring mapping replace failed"
                    );
                }
            }
        }
    }

    fn xdp_statistics(fd: RawFd) -> io::Result<libc::xdp_statistics> {
        // SAFETY: zeroed C struct; getsockopt writes at most `len` bytes.
        let mut st: libc::xdp_statistics = unsafe { mem::zeroed() };
        let mut len = size_of::<libc::xdp_statistics>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_XDP,
                libc::XDP_STATISTICS,
                (&raw mut st).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(st)
    }

    const MPOL_MF_MOVE: libc::c_uint = 1 << 1;
    static MBIND_LOGGED: AtomicBool = AtomicBool::new(false);

    fn numa_node(device: &str) -> Option<u32> {
        let s =
            std::fs::read_to_string(format!("/sys/class/net/{device}/device/numa_node")).ok()?;
        s.trim()
            .parse::<i32>()
            .ok()
            .and_then(|n| u32::try_from(n).ok())
    }

    pub(crate) fn place_frame_memory(mem: &[u8], device: &str) -> io::Result<()> {
        let (ptr, len) = (mem.as_ptr(), mem.len());
        if let Some(node) = numa_node(device) {
            let mut mask = [0u64; 16];
            let maxnode = mask.len() * 64;
            let moved = match mask.get_mut(node as usize / 64) {
                Some(w) => {
                    *w |= 1 << (node % 64);
                    // SAFETY: `ptr..ptr+len` is our own page-aligned mapping.
                    let rc = unsafe {
                        libc::syscall(
                            libc::SYS_mbind,
                            ptr,
                            len,
                            libc::MPOL_PREFERRED,
                            mask.as_ptr(),
                            maxnode + 1,
                            MPOL_MF_MOVE,
                        )
                    };
                    if rc == 0 {
                        Ok(())
                    } else {
                        Err(io::Error::last_os_error())
                    }
                }
                None => Err(io::Error::other(format!(
                    "NUMA node {node} is beyond {maxnode}"
                ))),
            };
            if let Err(e) = moved
                && !MBIND_LOGGED.swap(true, Ordering::Relaxed)
            {
                tracing::warn!(
                    device = %device,
                    numa_node = node,
                    operation = "mbind",
                    error = %e,
                    outcome = "skipped",
                    "XDP socket frame memory NUMA placement failed"
                );
            }
        }
        // SAFETY: locks our own mapping.
        if unsafe { libc::mlock(ptr.cast(), len) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
