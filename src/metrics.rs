
use {
    crate::error::DropReason,
    std::{
        ops::Index,
        sync::atomic::{AtomicU64, Ordering::Relaxed},
    },
};

#[cfg(target_os = "linux")]
#[cold]
pub(crate) fn dropped_since(last_total: &AtomicU64, total: u64) -> u64 {
    total.saturating_sub(last_total.swap(total, Relaxed))
}

#[cfg(target_os = "linux")]
pub(crate) fn rate_limited(last: &AtomicU64, epoch: std::time::Instant) -> bool {
    let now = epoch.elapsed().as_secs() + 1;
    let prev = last.load(Relaxed);
    now > prev && last.compare_exchange(prev, now, Relaxed, Relaxed).is_ok()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DropCounts(pub [u64; DropReason::COUNT]);

impl Index<DropReason> for DropCounts {
    type Output = u64;

    fn index(&self, r: DropReason) -> &u64 {
        &self.0[r.index()]
    }
}

impl DropCounts {
    pub fn total(&self) -> u64 {
        self.0.iter().sum()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XdpStatistics {
    /// Dropped for reasons other than an invalid descriptor (for example no fill frame).
    pub rx_dropped: u64,
    pub rx_invalid_descs: u64,
    pub tx_invalid_descs: u64,
    pub rx_ring_full: u64,
    pub rx_fill_ring_empty_descs: u64,
    pub tx_ring_empty_descs: u64,
}

impl XdpStatistics {
    #[cfg(target_os = "linux")]
    pub(crate) fn sum(all: &[libc::xdp_statistics]) -> Self {
        let mut t = Self::default();
        for s in all {
            t.rx_dropped += s.rx_dropped;
            t.rx_invalid_descs += s.rx_invalid_descs;
            t.tx_invalid_descs += s.tx_invalid_descs;
            t.rx_ring_full += s.rx_ring_full;
            t.rx_fill_ring_empty_descs += s.rx_fill_ring_empty_descs;
            t.tx_ring_empty_descs += s.tx_ring_empty_descs;
        }
        t
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SocketMetrics {
    pub rx_xdp: u64,
    pub tx_xdp: u64,
    pub kernel_served: u64,
    pub kernel_sent: u64,
    pub rx_dropped: DropCounts,
    pub tx_dropped: DropCounts,
    /// Not drops: quinn retries.
    pub tx_ring_full: u64,
    pub route_refresh_errors: u64,
}

/// Drops for a known endpoint (`InboxFull`) are in that socket's `rx_dropped`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PumpMetrics {
    pub delivered: u64,
    pub unknown_destination: u64,
    /// Includes receive wake-ups that found the link down.
    pub rx_dropped: DropCounts,
}

#[derive(Default)]
pub(crate) struct DropCounters([AtomicU64; DropReason::COUNT]);

impl DropCounters {
    #[inline]
    pub(crate) fn add(&self, r: DropReason) {
        self.0[r.index()].fetch_add(1, Relaxed);
    }

    pub(crate) fn of(&self, r: DropReason) -> u64 {
        self.0[r.index()].load(Relaxed)
    }

    pub(crate) fn counts(&self) -> DropCounts {
        let mut out = [0; DropReason::COUNT];
        for (o, c) in out.iter_mut().zip(&self.0) {
            *o = c.load(Relaxed);
        }
        DropCounts(out)
    }
}

#[derive(Default)]
#[repr(align(128))]
struct Side {
    packets: AtomicU64,
    kernel: AtomicU64,
    full: AtomicU64,
    dropped: DropCounters,
}

#[derive(Default)]
pub(crate) struct Metrics {
    rx: Side,
    tx: Side,
}

impl Metrics {
    #[inline]
    pub(crate) fn rx_xdp(&self, n: u64) {
        self.rx.packets.fetch_add(n, Relaxed);
    }

    #[inline]
    pub(crate) fn tx_xdp(&self) {
        self.tx.packets.fetch_add(1, Relaxed);
    }

    #[inline]
    pub(crate) fn kernel_served(&self) {
        self.rx.kernel.fetch_add(1, Relaxed);
    }

    #[inline]
    pub(crate) fn kernel_sent(&self) {
        self.tx.kernel.fetch_add(1, Relaxed);
    }

    #[inline]
    pub(crate) fn rx_drop(&self, r: DropReason) {
        self.rx.dropped.add(r);
    }

    #[inline]
    pub(crate) fn tx_drop(&self, r: DropReason) {
        self.tx.dropped.add(r);
    }

    #[cold]
    pub(crate) fn rx_dropped_of(&self, r: DropReason) -> u64 {
        self.rx.dropped.of(r)
    }

    #[cold]
    pub(crate) fn tx_dropped_of(&self, r: DropReason) -> u64 {
        self.tx.dropped.of(r)
    }

    #[cold]
    pub(crate) fn tx_ring_full(&self) {
        self.tx.full.fetch_add(1, Relaxed);
    }

    pub(crate) fn snapshot(&self) -> SocketMetrics {
        SocketMetrics {
            rx_xdp: self.rx.packets.load(Relaxed),
            tx_xdp: self.tx.packets.load(Relaxed),
            kernel_served: self.rx.kernel.load(Relaxed),
            kernel_sent: self.tx.kernel.load(Relaxed),
            rx_dropped: self.rx.dropped.counts(),
            tx_dropped: self.tx.dropped.counts(),
            tx_ring_full: self.tx.full.load(Relaxed),
            route_refresh_errors: 0,
        }
    }
}
