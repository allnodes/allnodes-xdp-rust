// Derived from Agave's `xdp` crate (https://github.com/anza-xyz/agave, Apache-2.0);
// changed by Allnodes. See NOTICE.
#![allow(clippy::arithmetic_side_effects)]

use {
    crate::{
        device::{DeviceQueue, NetworkDevice, QueueId, RingSizes, TxCompletionRing},
        ecn_codepoint::EcnCodepoint,
        gre::{
            construct_gre_packet, gre_packet_size,
            packet::{GRE_HEADER_BASE_SIZE, INNER_PACKET_HEADER_SIZE},
        },
        netlink::MacAddress,
        packet::{
            IP_HEADER_SIZE, PACKET_HEADER_SIZE, UDP_HEADER_SIZE, VLAN_PACKET_HEADER_SIZE,
            construct_packet, construct_vlan_packet,
        },
        route::NextHop,
        socket::{Socket, Tx, TxRing},
        umem::{Frame, OwnedUmem, PageAlignedMemory, Umem},
    },
    crate::cpu_affinity::set_cpu_affinity,
    crossbeam_channel::{Receiver, TryRecvError},
    libc::{_SC_PAGESIZE, sysconf},
    std::{
        io,
        net::{IpAddr, SocketAddr, SocketAddrV4},
        time::Duration,
    },
};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TxLoopError {
    #[error("failed to read MAC address of {interface}: {source}")]
    ReadMacAddress {
        interface: String,
        source: io::Error,
    },
    #[error("failed to allocate UMEM for {interface} queue {queue_id:?}: {source}")]
    AllocateUmem {
        interface: String,
        queue_id: QueueId,
        source: io::Error,
    },
    #[error("failed to create AF_XDP TX socket for queue {queue_id:?} on CPU {cpu_id}: {source}")]
    CreateSocket {
        queue_id: QueueId,
        cpu_id: usize,
        source: io::Error,
    },
}

pub struct TxLoopConfigBuilder {
    zero_copy: bool,
    maybe_src_mac: Option<MacAddress>,
}

impl TxLoopConfigBuilder {
    pub fn new() -> Self {
        Self {
            zero_copy: false,
            maybe_src_mac: None,
        }
    }

    pub fn zero_copy(&mut self, enable: bool) -> &mut Self {
        self.zero_copy = enable;
        self
    }

    pub fn override_src_mac(&mut self, mac: MacAddress) -> &mut Self {
        self.maybe_src_mac = Some(mac);
        self
    }

    pub fn build_with_src_device(
        self,
        src_device: &NetworkDevice,
    ) -> Result<TxLoopConfig, TxLoopError> {
        let Self {
            zero_copy,
            maybe_src_mac,
        } = self;

        // If no source MAC is provided, use the device's MAC address.
        let src_mac = match maybe_src_mac {
            Some(src_mac) => src_mac,
            None => src_device
                .mac_addr()
                .map_err(|source| TxLoopError::ReadMacAddress {
                    interface: src_device.name().to_string(),
                    source,
                })?,
        };

        Ok(TxLoopConfig { zero_copy, src_mac })
    }
}

impl Default for TxLoopConfigBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Debug)]
pub struct TxLoopConfig {
    zero_copy: bool,
    src_mac: MacAddress,
}

pub struct TxLoopBuilder<U: Umem> {
    cpu_id: usize,
    zero_copy: bool,
    src_mac: MacAddress,
    queue: DeviceQueue,
    tx_size: usize,
    umem: U,
}

impl TxLoopBuilder<OwnedUmem> {
    pub fn new(
        cpu_id: usize,
        queue_id: QueueId,
        config: TxLoopConfig,
        dev: &NetworkDevice,
    ) -> Result<TxLoopBuilder<OwnedUmem>, TxLoopError> {
        let TxLoopConfig { zero_copy, src_mac } = config;

        tracing::info!(
            "starting xdp loop on {} queue {queue_id:?} cpu {cpu_id}",
            dev.name()
        );

        // We don't support MTUs larger than page size due to AF_XDP limitations in single-buffer
        // mode and a possible workaround might be to use multi-buffer TX.

        let frame_size = frame_size();

        let queue = dev.open_queue(queue_id);
        let reported = queue.ring_sizes();
        if reported.is_none() {
            tracing::info!(
                "using default ring sizes for {} queue {queue_id:?}",
                dev.name()
            );
        }
        let ring_sizes = loop_rings(reported, zero_copy);
        if let Some(reported) = reported
            && reported != ring_sizes
        {
            tracing::warn!(
                "{} queue {queue_id:?} reports ring sizes {reported:?}, which AF_XDP \
                 rejects as not a power of two; using {ring_sizes:?}",
                dev.name()
            );
        }
        let tx_size = ring_sizes.tx;
        let frame_count = frame_count(ring_sizes);

        // try to allocate huge pages first, then fall back to regular pages
        const HUGE_2MB: usize = 2 * 1024 * 1024;
        let memory =
            PageAlignedMemory::alloc_with_page_size(frame_size, frame_count, HUGE_2MB, true)
                .or_else(|_| {
                    tracing::warn!("huge page alloc failed, falling back to regular page size");
                    PageAlignedMemory::alloc(frame_size, frame_count)
                })
                .map_err(|e| TxLoopError::AllocateUmem {
                    interface: dev.name().to_string(),
                    queue_id,
                    source: e.0,
                })?;
        let umem = OwnedUmem::new(memory, frame_size as u32);

        Ok(TxLoopBuilder {
            cpu_id,
            zero_copy,
            src_mac,
            queue,
            tx_size,
            umem,
        })
    }

    pub fn build(self) -> Result<TxLoop<std::sync::Arc<OwnedUmem>>, TxLoopError> {
        let TxLoopBuilder {
            cpu_id,
            zero_copy,
            src_mac,
            queue,
            tx_size,
            umem,
        } = self;

        let queue_id = queue.id();
        let umem = std::sync::Arc::new(umem);
        let (socket, tx) =
            Socket::tx(queue, umem, zero_copy, completion_size(tx_size), tx_size).map_err(|source| {
                TxLoopError::CreateSocket {
                    queue_id,
                    cpu_id,
                    source,
                }
            })?;

        let Tx {
            // this is where we'll queue frames
            ring,
            // this is where we'll get completion events once frames have been picked up by the NIC
            completion,
        } = tx;
        let ring = ring.expect("Socket::tx always creates a TX ring");

        Ok(TxLoop {
            cpu_id,
            src_mac,
            frames: crate::tx_frames::LoopFrames::split(
                std::sync::Arc::clone(socket.umem()),
                frames_out(tx_size),
            ),
            socket,
            ring,
            completion,
            progress: std::sync::Arc::default(),
        })
    }
}

// some drivers require frame_size=page_size
fn frame_size() -> usize {
    unsafe { sysconf(_SC_PAGESIZE) as usize }
}

fn loop_rings(reported: Option<RingSizes>, zero_copy: bool) -> RingSizes {
    let ring_sizes = reported.unwrap_or_default();
    // Align the ring sizes reported by buggy drivers. Only in copy mode, where the AF_XDP rings
    // are decoupled from the hardware rings.
    if zero_copy {
        ring_sizes
    } else {
        align_ring_sizes(ring_sizes)
    }
}

const fn frame_count(RingSizes { rx, tx }: RingSizes) -> usize {
    (rx + 2 * frames_out(tx)).next_power_of_two()
}

pub(crate) fn pool_bytes(dev: &NetworkDevice, zero_copy: bool) -> u64 {
    let rings = loop_rings(NetworkDevice::ring_sizes(dev.name()).ok(), zero_copy);
    frame_count(rings) as u64 * frame_size() as u64
}

const fn completion_size(tx_size: usize) -> usize {
    tx_size * 2
}

const fn frames_out(tx_size: usize) -> usize {
    tx_size + completion_size(tx_size)
}

/// Rounds up ring sizes from drivers that report a depth AF_XDP rejects, like bnxt_en's 511. Zero
/// means "no ring" and is left alone.
fn align_ring_sizes(RingSizes { rx, tx }: RingSizes) -> RingSizes {
    fn align(size: usize) -> usize {
        if size == 0 {
            0
        } else {
            size.next_power_of_two()
        }
    }

    RingSizes {
        rx: align(rx),
        tx: align(tx),
    }
}

pub struct TxLoop<U: Umem> {
    cpu_id: usize,
    src_mac: MacAddress,
    socket: Socket<U>,
    frames: crate::tx_frames::LoopFrames,
    ring: TxRing<U::Frame>,
    completion: TxCompletionRing,
    progress: std::sync::Arc<TxProgress>,
}

#[derive(Debug, Default)]
pub struct TxProgress {
    committed: std::sync::atomic::AtomicU64,
    completed: std::sync::atomic::AtomicU64,
}

impl TxProgress {
    pub fn get(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        (self.committed.load(Relaxed), self.completed.load(Relaxed))
    }

    fn publish(&self, committed: u64, completed: u64) {
        use std::sync::atomic::Ordering::Relaxed;
        self.committed.store(committed, Relaxed);
        self.completed.store(completed, Relaxed);
    }
}

/// [`TxPacket`] represents a packet to transmit via XDP to a list of addresses with the provided
/// `payload` and source address.
pub trait TxPacket {
    type Addrs: AsRef<[SocketAddr]>;
    type Payload: AsRef<[u8]>;

    /// List of destination addresses to which the packet should be sent.
    fn dst_addrs(&self) -> &Self::Addrs;

    /// Payload of the packet to be sent.
    fn payload(&self) -> &Self::Payload;

    /// Source address used when sending the packet.
    fn src_addr(&self) -> SocketAddrV4;

    /// Explicit congestion notification bits to set on the packet.
    fn ecn(&self) -> Option<EcnCodepoint>;

    /// Returns true when this packet is expected to occasionally exceed the route MTU.
    fn allow_mtu_overflow(&self) -> bool;

    fn take_frame(&mut self) -> Option<crate::umem::OwnedUmemFrame> {
        None
    }
}

pub(crate) const TX_HEADROOM: usize = PACKET_HEADER_SIZE;

pub(crate) fn max_frame_packet() -> usize {
    frame_size() - crate::packet::ETH_HEADER_SIZE
}

#[derive(Default)]
struct TxStats {
    tx: u64,
    drop_no_route: u64,
    drop_no_mac: u64,
    drop_gre: u64,
    drop_no_frame: u64,
    commit_full: u64,
    commit_idle: u64,
    commit_ring: u64,
    commit_residual: u64,
    committed: u64,
    drop_ring_stalled: u64,
}

impl TxStats {
    fn is_empty(&self) -> bool {
        self.tx == 0
            && self.drop_no_route == 0
            && self.drop_no_mac == 0
            && self.drop_gre == 0
            && self.drop_no_frame == 0
            && self.drop_ring_stalled == 0
    }
}

impl<U: Umem> TxLoop<U> {
    pub fn queue(&self) -> (u32, u64) {
        (self.socket.queue().if_index(), self.socket.queue().id().0)
    }

    pub fn progress(&self) -> std::sync::Arc<TxProgress> {
        std::sync::Arc::clone(&self.progress)
    }
}

impl TxLoop<std::sync::Arc<OwnedUmem>> {
    pub(crate) fn umem(&self) -> std::sync::Arc<OwnedUmem> {
        std::sync::Arc::clone(self.socket.umem())
    }

    pub fn run<T, D, R>(self, receiver: Receiver<T>, mut drop_item: D, mut route_fn: R)
    where
        T: TxPacket,
        D: FnMut(T),
        R: FnMut(&IpAddr, &mut NextHop) -> bool,
    {
        const BATCH_SIZE: usize = 63;

        let TxLoop {
            cpu_id,
            src_mac,
            socket: _socket,
            frames: mut umem,
            mut ring,
            mut completion,
            progress,
        } = self;
        let mut committed_before: u64 = 0;

        // each queue is bound to its own CPU core
        set_cpu_affinity(None, [crate::cpu_affinity::CpuId::new(cpu_id).unwrap()]).unwrap();

        let umem_frame_size = umem.frame_size();
        let mut completed: u64 = 0;
        let mut lent_staging = vec![0u8; umem_frame_size];
        let mut hop_slot = NextHop::UNSET;

        let mut batched_items = Vec::with_capacity(BATCH_SIZE);

        let mut batched_packets = 0;
        // How many descriptors are written into the TX ring but not yet committed.
        let mut written_uncommitted = 0;

        const REPORT_INTERVAL: Duration = Duration::from_secs(10);
        let mut stats = TxStats::default();
        let mut last_report = std::time::Instant::now();

        const PARK_TIMEOUT: Duration = Duration::from_micros(100);

        const SPIN_DWELL: Duration = Duration::from_micros(20);
        const SPIN_REPROBE_EVERY: u32 = 256;
        let mut park = crossbeam_channel::Select::new();
        park.recv(&receiver);

        let mut spin_dwell = SPIN_DWELL;
        let mut fruitless: u32 = 0;
        loop {
            let mut channel_drained = false;
            match receiver.try_recv() {
                Ok(item) => {
                    batched_packets += item.dst_addrs().as_ref().len();
                    batched_items.push(item);
                    if batched_packets < BATCH_SIZE {
                        continue;
                    }
                }
                Err(TryRecvError::Empty) => {
                    channel_drained = true;
                }
                Err(TryRecvError::Disconnected) => {
                    if batched_packets == 0 {
                        break;
                    }
                }
            };

            for mut item in batched_items.drain(..) {
                let src_addr = item.src_addr();
                let src_ip = src_addr.ip();
                let src_port = src_addr.port();
                let ecn = item.ecn();
                let can_overflow_mtu = item.allow_mtu_overflow();
                let mut lent = item.take_frame();
                for addr in item.dst_addrs().as_ref() {
                    if ring.available() == 0 || (lent.is_none() && umem.available() == 0) {
                        let pending = written_uncommitted;
                        commit_pending(&mut ring, &mut written_uncommitted);
                        if pending > 0 {
                            stats.commit_ring += 1;
                            stats.committed += pending as u64;
                        }
                        kick(&ring);

                        if !wait_for_ring_slot(
                            &mut ring,
                            &mut completion,
                            &mut umem,
                            lent.is_none(),
                            &mut completed,
                        ) {
                            stats.drop_ring_stalled += 1;
                            batched_packets -= 1;
                            if let Some(frame) = lent.take() {
                                umem.release(frame);
                            }
                            continue;
                        }
                    }

                    // at this point we're guaranteed to have a frame to write the next packet into and
                    // a slot in the ring to submit it
                    let in_place = lent.is_some();
                    let mut frame = match lent.take() {
                        Some(frame) => frame,
                        None => umem.reserve().unwrap(),
                    };
                    let IpAddr::V4(dst_ip) = addr.ip() else {
                        panic!("IPv6 not supported");
                    };

                    let payload = item.payload().as_ref();
                    let len = payload.len();

                    let dst = addr.ip();
                    if !route_fn(&dst, &mut hop_slot) {
                        tracing::warn!("dropping packet: no route for peer {addr}");
                        stats.drop_no_route += 1;
                        batched_packets -= 1;
                        umem.release(frame);
                        continue;
                    }
                    let next_hop = &hop_slot;

                    let payload = if in_place
                        && (next_hop.gre.is_some() || next_hop.vlan.is_some())
                    {
                        let Some(staged) =
                            restage_lent(&mut umem, &mut frame, payload, &mut lent_staging)
                        else {
                            stats.drop_no_frame += 1;
                            batched_packets -= 1;
                            umem.release(frame);
                            continue;
                        };
                        staged
                    } else {
                        payload
                    };

                    if let Some(gre) = &next_hop.gre {
                        let Some(dest_mac) = gre.underlay_mac_addr else {
                            tracing::warn!(
                                "dropping packet: GRE peer {addr} must be routed through {} on \
                                 if{} which has no known MAC address",
                                gre.underlay_ip_addr,
                                gre.underlay_if_index
                            );
                            stats.drop_no_mac += 1;
                            batched_packets -= 1;
                            umem.release(frame);
                            continue;
                        };

                        let l3_inner_packet_len = INNER_PACKET_HEADER_SIZE + len;
                        let l3_outer_gre_packet_len =
                            IP_HEADER_SIZE + GRE_HEADER_BASE_SIZE + l3_inner_packet_len;

                        if l3_inner_packet_len > gre.mtu as usize
                            || l3_outer_gre_packet_len > next_hop.mtu as usize
                        {
                            if !can_overflow_mtu {
                                tracing::warn!(
                                    "dropping packet: GRE payload exceeds MTU for {addr}: L3 \
                                     inner packet length {l3_inner_packet_len}, L3 outer GRE \
                                     packet length {l3_outer_gre_packet_len}, MTU: {mtu}, \
                                     underlay_mtu: {underlay_mtu}.",
                                    mtu = gre.mtu,
                                    underlay_mtu = next_hop.mtu
                                );
                            }
                            batched_packets -= 1;
                            umem.release(frame);
                            continue;
                        }

                        let packet_len = gre_packet_size(len);
                        if packet_len > umem_frame_size {
                            tracing::warn!(
                                "dropping packet: GRE packet size {packet_len} exceeds frame size \
                                 {umem_frame_size} for {addr}"
                            );
                            batched_packets -= 1;
                            umem.release(frame);
                            continue;
                        }

                        frame.set_len(packet_len);
                        let mut packet = umem.map_frame_mut(frame);
                        let inner_src_ip = next_hop.preferred_src_ip.as_ref().unwrap_or(src_ip);
                        if let Err(err) = construct_gre_packet(
                            &mut packet,
                            &src_mac,
                            &dest_mac,
                            inner_src_ip,
                            &dst_ip,
                            src_port,
                            addr.port(),
                            payload,
                            ecn,
                            &gre.tunnel_info,
                        ) {
                            tracing::warn!("dropping packet: {err}");
                            stats.drop_gre += 1;
                            batched_packets -= 1;
                            umem.release(packet.into_frame());
                            continue;
                        }
                        frame = packet.into_frame();
                    } else if let Some(vlan) = &next_hop.vlan {
                        // we need the MAC address to send the packet
                        let Some(dest_mac) = next_hop.mac_addr else {
                            tracing::warn!(
                                "dropping packet: peer {addr} must be routed through {} which has \
                                 no known MAC address",
                                next_hop.ip_addr
                            );
                            stats.drop_no_mac += 1;
                            batched_packets -= 1;
                            umem.release(frame);
                            continue;
                        };

                        // The 802.1Q tag is added at L2, so the L3 size compared against the MTU
                        // is the same as the untagged path.
                        let l3_packet_len = IP_HEADER_SIZE + UDP_HEADER_SIZE + len;
                        if l3_packet_len > next_hop.mtu as usize {
                            if !can_overflow_mtu {
                                tracing::warn!(
                                    "dropping packet: packet size {l3_packet_len} exceeds MTU \
                                     {mtu} for {addr}",
                                    mtu = next_hop.mtu
                                );
                            }
                            batched_packets -= 1;
                            umem.release(frame);
                            continue;
                        }

                        let packet_len = VLAN_PACKET_HEADER_SIZE + len;
                        if packet_len > umem_frame_size {
                            tracing::warn!(
                                "dropping packet: VLAN packet size {packet_len} exceeds frame \
                                 size {umem_frame_size} for {addr}"
                            );
                            batched_packets -= 1;
                            umem.release(frame);
                            continue;
                        }

                        frame.set_len(packet_len);
                        let mut packet = umem.map_frame_mut(frame);

                        // The route's preferred src is the IP assigned to the VLAN sub-interface,
                        // which is the right inner src for traffic egressing this VLAN. Fall back
                        // to the device's src IP if the route did not carry one.
                        let inner_src_ip = next_hop.preferred_src_ip.as_ref().unwrap_or(src_ip);

                        if !construct_vlan_packet(
                            &mut packet,
                            &src_mac.0,
                            &dest_mac.0,
                            inner_src_ip,
                            &dst_ip,
                            src_port,
                            addr.port(),
                            vlan.vid,
                            vlan.pcp,
                            payload,
                            ecn,
                        ) {
                            tracing::warn!("dropping packet: VLAN frame did not fit in UMEM slot");
                            batched_packets -= 1;
                            umem.release(packet.into_frame());
                            continue;
                        }
                        frame = packet.into_frame();
                    } else {
                        // we need the MAC address to send the packet
                        let Some(dest_mac) = next_hop.mac_addr else {
                            tracing::warn!(
                                "dropping packet: peer {addr} must be routed through {} which has \
                                 no known MAC address",
                                next_hop.ip_addr
                            );
                            stats.drop_no_mac += 1;
                            batched_packets -= 1;
                            umem.release(frame);
                            continue;
                        };

                        let l3_packet_len = IP_HEADER_SIZE + UDP_HEADER_SIZE + len;
                        if l3_packet_len > next_hop.mtu as usize {
                            if !can_overflow_mtu {
                                tracing::warn!(
                                    "dropping packet: packet size {l3_packet_len} exceeds MTU \
                                     {mtu} for {addr}",
                                    mtu = next_hop.mtu
                                );
                            }
                            batched_packets -= 1;
                            umem.release(frame);
                            continue;
                        }

                        let packet_len = PACKET_HEADER_SIZE + len;
                        if packet_len > umem_frame_size {
                            tracing::warn!(
                                "dropping packet: packet size {packet_len} exceeds frame size \
                                 {umem_frame_size} for {addr}"
                            );
                            batched_packets -= 1;
                            umem.release(frame);
                            continue;
                        }

                        frame.set_len(packet_len);
                        let mut packet = umem.map_frame_mut(frame);

                        let written = if in_place {
                            crate::packet::write_udp_headers(
                                &mut packet,
                                &src_mac.0,
                                &dest_mac.0,
                                src_ip,
                                &dst_ip,
                                src_port,
                                addr.port(),
                                len,
                                ecn,
                            )
                        } else {
                            construct_packet(
                                &mut packet,
                                &src_mac.0,
                                &dest_mac.0,
                                src_ip,
                                &dst_ip,
                                src_port,
                                addr.port(),
                                payload,
                                ecn,
                            )
                        };
                        if !written {
                            tracing::warn!("dropping packet: frame did not fit in UMEM slot");
                            batched_packets -= 1;
                            umem.release(packet.into_frame());
                            continue;
                        }
                        frame = packet.into_frame();
                    }

                    ring.write(frame, 0)
                        .map_err(|_| "ring full")
                        // this should never happen as we check for available slots above
                        .expect("failed to write to ring");

                    stats.tx += 1;
                    batched_packets -= 1;
                    written_uncommitted += 1;

                    // check if it's time to publish descriptors and kick the driver
                    if written_uncommitted >= BATCH_SIZE {
                        stats.commit_full += 1;
                        stats.committed += written_uncommitted as u64;
                        commit_pending(&mut ring, &mut written_uncommitted);
                        kick(&ring);
                    }
                }
                drop_item(item);
            }
            debug_assert_eq!(batched_packets, 0);

            let pending = written_uncommitted;
            commit_pending(&mut ring, &mut written_uncommitted);
            if pending > 0 {
                if channel_drained {
                    stats.commit_idle += 1;
                } else {
                    stats.commit_residual += 1;
                }
                stats.committed += pending as u64;
            }
            if pending > 0 || channel_drained {
                kick(&ring);
            }

            if channel_drained {
                reap_completions(&mut completion, &mut umem, &mut completed);
                ring.sync(false);

                if spin_dwell.is_zero() {
                    fruitless = fruitless.wrapping_add(1);
                    if fruitless.is_multiple_of(SPIN_REPROBE_EVERY) {
                        spin_dwell = SPIN_DWELL;
                    }
                }
                if !spin_dwell.is_zero() {
                    let until = std::time::Instant::now().checked_add(spin_dwell);
                    let mut ticks: u32 = 0;
                    while receiver.is_empty() {
                        ticks = ticks.wrapping_add(1);
                        if ticks & 63 == 0
                            && until.is_none_or(|until| std::time::Instant::now() >= until)
                        {
                            break;
                        }
                        std::hint::spin_loop();
                    }
                    if receiver.is_empty() {
                        spin_dwell /= 2;
                    } else {
                        spin_dwell = SPIN_DWELL;
                        fruitless = 0;
                    }
                }

                let _ = park.ready_timeout(PARK_TIMEOUT);
            }

            progress.publish(committed_before + stats.committed, completed);
            if last_report.elapsed() >= REPORT_INTERVAL {
                if !stats.is_empty() {
                    let publishes = stats
                        .commit_full
                        .saturating_add(stats.commit_idle)
                        .saturating_add(stats.commit_ring)
                        .saturating_add(stats.commit_residual);
                    tracing::debug!(
                        "xdp tx cpu {cpu_id}: sent {} dropped(no_route {} no_mac {} gre {} \
                         no_frame {}) \
                         published {} times (batch_full {} idle {} ring_full {} residual {}), \
                         ring_stalled_drops {}, {:.1} descriptors per publication",
                        stats.tx,
                        stats.drop_no_route,
                        stats.drop_no_mac,
                        stats.drop_gre,
                        stats.drop_no_frame,
                        publishes,
                        stats.commit_full,
                        stats.commit_idle,
                        stats.commit_ring,
                        stats.commit_residual,
                        stats.drop_ring_stalled,
                        stats.committed as f64 / publishes.max(1) as f64,
                    );
                    committed_before += stats.committed;
                    stats = TxStats::default();
                }
                last_report = std::time::Instant::now();
            }
        }
        assert_eq!(batched_packets, 0);
        let pending = written_uncommitted;
        commit_pending(&mut ring, &mut written_uncommitted);
        kick(&ring);
        let committed = committed_before + stats.committed + pending as u64;

        // drain the ring
        while completed < committed || ring.available() < ring.capacity() {
            tracing::debug!(
                "draining xdp ring completed {completed}/{committed} ring {}/{}",
                ring.available(),
                ring.capacity()
            );

            reap_completions(&mut completion, &mut umem, &mut completed);

            ring.sync(false);
            kick(&ring);
        }
    }
}

#[cold]
#[inline(never)]
fn restage_lent<'s>(
    umem: &mut crate::tx_frames::LoopFrames,
    frame: &mut crate::umem::OwnedUmemFrame,
    payload: &[u8],
    staging: &'s mut [u8],
) -> Option<&'s [u8]> {
    let own = umem.reserve()?;
    let staged = &mut staging[..payload.len()];
    staged.copy_from_slice(payload);
    umem.release(std::mem::replace(frame, own));
    Some(staged)
}

fn reap_completions(
    completion: &mut TxCompletionRing,
    umem: &mut crate::tx_frames::LoopFrames,
    completed: &mut u64,
) {
    completion.sync(true);
    while let Some(frame_offset) = completion.read() {
        umem.release_completed(frame_offset);
        *completed += 1;
    }
}

#[cold]
#[inline(never)]
fn wait_for_ring_slot(
    ring: &mut TxRing<crate::umem::OwnedUmemFrame>,
    completion: &mut TxCompletionRing,
    umem: &mut crate::tx_frames::LoopFrames,
    needs_frame: bool,
    completed: &mut u64,
) -> bool {
    const RING_STALL_LIMIT: Duration = Duration::from_millis(5);
    let mut deadline = None;
    let mut pass: u32 = 0;
    loop {
        // check if any frames were completed
        reap_completions(completion, umem, completed);
        // we haven't written any frames so we only need to sync the consumer position
        ring.sync(false);

        if ring.available() > 0 && (!needs_frame || umem.available() > 0) {
            return true;
        }

        // queues are full, if NEEDS_WAKEUP is set kick the driver so hopefully it'll
        // complete some work
        kick(ring);

        pass = pass.wrapping_add(1);
        if pass.is_multiple_of(64) {
            let now = std::time::Instant::now();
            match deadline {
                None => deadline = Some(now.checked_add(RING_STALL_LIMIT).unwrap_or(now)),
                Some(deadline) if now >= deadline => return false,
                Some(_) => {}
            }
        }
    }
}

#[inline(always)]
fn commit_pending<F: Frame>(ring: &mut TxRing<F>, pending_uncommitted: &mut usize) {
    if *pending_uncommitted == 0 {
        return;
    }
    ring.commit();
    *pending_uncommitted = 0;
}

// With some drivers, or always when we work in SKB mode, we need to explicitly kick the driver once
// we want the NIC to do something.
#[inline(always)]
fn kick<F: Frame>(ring: &TxRing<F>) {
    if !ring.needs_wakeup() {
        return;
    }

    if let Err(e) = ring.wake() {
        kick_error(e);
    }
}

#[inline(never)]
fn kick_error(e: std::io::Error) {
    use crate::rings::WakeOutcome;
    match crate::rings::classify_wake_error(&e) {
        // these are non-fatal errors
        WakeOutcome::Retry => {}
        // this can temporarily happen with some drivers when changing
        // settings (eg with ethtool)
        WakeOutcome::LinkDown | WakeOutcome::Gone => {
            static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
            if crate::metrics::rate_limited(&LAST, *EPOCH.get_or_init(std::time::Instant::now)) {
                tracing::warn!(errno = crate::rings::errno_name(&e), "network interface is down")
            }
        }
        // we should never get here, hopefully the driver recovers?
        WakeOutcome::Fatal => {
            tracing::error!("network interface driver error: {e:?}");
        }
    }
}
