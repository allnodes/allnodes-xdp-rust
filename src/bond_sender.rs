
use super::{BytesTxPacket, TrySendError};
use std::io;

#[cfg(target_os = "linux")]
type Sender<T> = crossbeam_channel::Sender<T>;

#[cfg(target_os = "linux")]
#[derive(Clone)]
pub(super) struct Loop {
    pub(super) tx: Sender<BytesTxPacket>,
    pub(super) umem: std::sync::Arc<crate::umem::OwnedUmem>,
}

#[derive(Clone)]
pub struct XdpSender {
    #[cfg(target_os = "linux")]
    pub(super) slaves: Vec<Vec<Loop>>,
    #[cfg(target_os = "linux")]
    pub(super) live: std::sync::Arc<[std::sync::atomic::AtomicBool]>,
}

impl XdpSender {
    #[cfg(target_os = "linux")]
    pub fn disconnected() -> Self {
        Self {
            slaves: Vec::new(),
            live: Vec::new().into(),
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn disconnected() -> Self {
        Self {}
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn liveness(&self) -> SlaveLiveness {
        SlaveLiveness(self.live.clone())
    }

    pub fn validate_subset_positions(
        positions: &[usize],
        sender_count: usize,
    ) -> Result<(), io::Error> {
        fn invalid_input(message: impl Into<String>) -> io::Error {
            io::Error::new(io::ErrorKind::InvalidInput, message.into())
        }

        if positions.is_empty() {
            return Err(invalid_input("XDP sender subset cannot be empty"));
        }
        if let Some(&position) = positions.iter().find(|&&position| position >= sender_count) {
            return Err(invalid_input(format!(
                "XDP sender subset position {position} is out of range for {sender_count} \
                 configured XDP sender(s)"
            )));
        }
        if let Some((_, &position)) = positions
            .iter()
            .enumerate()
            .find(|(i, position)| positions[..*i].contains(position))
        {
            return Err(invalid_input(format!(
                "XDP sender subset position {position} is repeated"
            )));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn subset(&self, positions: &[usize]) -> Result<Self, io::Error> {
        Self::validate_subset_positions(positions, self.len())?;

        let n = self.slaves.len();
        if n == 0 {
            return Ok(self.clone());
        }
        let mut slaves: Vec<Vec<Loop>> = vec![Vec::new(); n];
        for &position in positions {
            let (slave, nth) = crate::tx_layout::turn(position, n);
            let sender = self.slaves[slave].get(nth).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("XDP sender subset position {position} is not one of this subset's"),
                )
            })?;
            slaves[slave].push(sender.clone());
        }
        Ok(Self {
            slaves,
            live: self.live.clone(),
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn subset(&self, _positions: &[usize]) -> Result<Self, io::Error> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "XDP is only supported on Linux",
        ))
    }

    #[cfg(target_os = "linux")]
    #[inline]
    pub fn try_send(
        &self,
        sender_index: usize,
        packet: BytesTxPacket,
    ) -> Result<(), TrySendError<BytesTxPacket>> {
        match self.pick(sender_index) {
            Some(l) => l.tx.try_send(packet),
            None => Ok(()),
        }
    }

    /// Sends `payload` to `dst` with one copy: straight into a frame of the loop that sends it,
    /// which then writes only the headers. `Full` when that loop has no frame to spare or no
    /// room in its channel. The packet may exceed the route MTU (the caller sized it).
    #[cfg(target_os = "linux")]
    pub fn try_send_payload(
        &self,
        sender_index: usize,
        src: std::net::SocketAddrV4,
        dst: std::net::SocketAddr,
        ecn: Option<crate::ecn_codepoint::EcnCodepoint>,
        payload: &[u8],
    ) -> Result<(), TrySendError<()>> {
        let Some(l) = self.pick(sender_index) else {
            return Ok(());
        };
        let Some(packet) = BytesTxPacket::in_frame(&l.umem, src, dst, ecn, payload) else {
            return Err(TrySendError::Full(()));
        };
        l.tx.try_send(packet).map_err(|e| {
            let (e, packet) = match e {
                TrySendError::Full(p) => (TrySendError::Full(()), p),
                TrySendError::Disconnected(p) => (TrySendError::Disconnected(()), p),
            };
            packet.release_frame(&l.umem);
            e
        })
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn pick(&self, sender_index: usize) -> Option<&Loop> {
        use std::sync::atomic::Ordering;

        let n = self.slaves.len();
        if n == 0 {
            return None;
        }
        if n == 1 {
            return match self.slaves[0].as_slice() {
                [] => None,
                group => Some(&group[sender_index % group.len()]),
            };
        }
        let start = sender_index % n;
        let live = (0..n)
            .map(|off| (start + off) % n)
            .find(|&s| !self.slaves[s].is_empty() && self.live[s].load(Ordering::Relaxed));
        let any = || (0..n).map(|off| (start + off) % n).find(|&s| !self.slaves[s].is_empty());
        let group = &self.slaves[live.or_else(any)?];
        Some(&group[(sender_index / n) % group.len()])
    }

    #[cfg(target_os = "linux")]
    pub fn slaves_up(&self) -> usize {
        self.live
            .iter()
            .zip(self.slaves.iter())
            .filter(|(live, group)| {
                !group.is_empty() && live.load(std::sync::atomic::Ordering::Relaxed)
            })
            .count()
    }

    #[cfg(target_os = "linux")]
    pub fn len(&self) -> usize {
        self.slaves.iter().map(|group| group.len()).sum()
    }

    #[cfg(target_os = "linux")]
    pub fn is_empty(&self) -> bool {
        self.slaves.iter().all(|group| group.is_empty())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn try_send_payload(
        &self,
        _sender_index: usize,
        _src: std::net::SocketAddrV4,
        _dst: std::net::SocketAddr,
        _ecn: Option<crate::ecn_codepoint::EcnCodepoint>,
        _payload: &[u8],
    ) -> Result<(), TrySendError<()>> {
        Err(TrySendError::Disconnected(()))
    }

    #[cfg(not(target_os = "linux"))]
    pub fn try_send(
        &self,
        _sender_index: usize,
        packet: BytesTxPacket,
    ) -> Result<(), TrySendError<BytesTxPacket>> {
        Err(TrySendError::Disconnected(packet))
    }

    #[cfg(not(target_os = "linux"))]
    pub fn slaves_up(&self) -> usize {
        0
    }

    #[cfg(not(target_os = "linux"))]
    pub fn len(&self) -> usize {
        0
    }

    #[cfg(not(target_os = "linux"))]
    pub fn is_empty(&self) -> bool {
        true
    }
}

#[cfg(target_os = "linux")]
pub(crate) struct SlaveLiveness(pub(super) std::sync::Arc<[std::sync::atomic::AtomicBool]>);

#[cfg(target_os = "linux")]
impl SlaveLiveness {
    pub(crate) fn publish(&self, mask: u64) {
        for (i, live) in self.0.iter().enumerate() {
            let up = crate::slaves::has_slave(mask, i);
            live.store(up, std::sync::atomic::Ordering::Relaxed);
        }
    }
}
