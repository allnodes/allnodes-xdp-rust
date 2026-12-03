// Derived from Agave's `xdp` crate (https://github.com/anza-xyz/agave, Apache-2.0);
// changed by Allnodes. See NOTICE.
#[cfg(target_os = "linux")]
pub use crate::neighbors::NeighborIntervals;
#[cfg(target_os = "linux")]
pub use crossbeam_channel::TrySendError;
use {
    crate::ecn_codepoint::EcnCodepoint,
    bytes::Bytes,
    std::{
        net::{SocketAddr, SocketAddrV4},
        sync::{Arc, atomic::AtomicBool},
        thread,
    },
};

#[cfg(target_os = "linux")]
use {
    crate::{
        InterfaceIpError, LoadXdpProgramError,
        device::{DefaultRouteDeviceError, NetworkDevice, QueueId},
        load_xdp_program,
        neighbors::NeighborsObserver,
        route::{RouteTable, Router},
        route_monitor::RouteMonitor,
        tx_loop::{TxLoop, TxLoopBuilder, TxLoopConfigBuilder, TxLoopError, TxPacket},
        umem::OwnedUmem,
    },
    crate::cpu_affinity::{CpuId, cpu_affinity, set_cpu_affinity},
    arc_swap::ArcSwap,
    arrayvec::ArrayVec,
    aya::Ebpf,
    tracing::info,
    std::{
        io,
        net::{IpAddr, Ipv4Addr},
        thread::Builder,
        time::Duration,
    },
};

#[cfg(target_os = "linux")]
const ROUTE_MONITOR_UPDATE_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueCpuBinding {
    pub queue: u32,
    /// Logical CPU core the worker thread is pinned to.
    pub cpu: usize,
}

#[derive(Clone, Debug)]
pub struct XdpConfig {
    pub interface: Option<String>,
    pub queues: Vec<QueueCpuBinding>,
    pub zero_copy: bool,
    // The capacity of the channel that sits between senders and each XDP thread that enqueues
    // packets to the NIC.
    pub tx_channel_cap: usize,
    pub tx_layout: Option<crate::tx_layout::TxLayout>,
    pub manage_program: bool,
}

impl XdpConfig {
    // A nice round number
    const DEFAULT_TX_CHANNEL_CAP: usize = 1_000_000;
}

impl Default for XdpConfig {
    fn default() -> Self {
        Self {
            interface: None,
            queues: vec![],
            zero_copy: false,
            tx_channel_cap: Self::DEFAULT_TX_CHANNEL_CAP,
            tx_layout: None,
            manage_program: true,
        }
    }
}

impl XdpConfig {
    pub fn new(
        interface: Option<impl Into<String>>,
        queues: Vec<QueueCpuBinding>,
        zero_copy: bool,
    ) -> Self {
        Self {
            interface: interface.map(|s| s.into()),
            queues,
            zero_copy,
            ..Self::default()
        }
    }
}

/// [`BytesTxPacket`] encapsulates the information needed to transmit a packet via XDP. Besides
/// the payload and destination addresses, it includes the source address of the packet.
#[cfg(target_os = "linux")]
pub struct BytesTxPacket {
    src_addr: SocketAddrV4,
    dst_addrs: XdpAddrs,
    ecn: Option<EcnCodepoint>,
    allow_mtu_overflow: bool,
    payload: TxPayload,
}

#[cfg(target_os = "linux")]
pub enum TxPayload {
    Bytes(Bytes),
    Frame(LentFrame),
}

#[cfg(target_os = "linux")]
pub struct LentFrame {
    ptr: *const u8,
    frame: usize,
    len: usize,
}

#[cfg(target_os = "linux")]
impl LentFrame {
    const TAKEN: usize = usize::MAX;

    fn take(&mut self) -> Option<crate::umem::OwnedUmemFrame> {
        match std::mem::replace(&mut self.frame, Self::TAKEN) {
            Self::TAKEN => None,
            at => Some(crate::umem::OwnedUmemFrame::from_offset(at, 0)),
        }
    }
}

// SAFETY: the frame belongs to the loop the packet is sent to; nothing else writes it until
// that loop sends or releases it, and only that loop, which owns the memory, reads it.
#[cfg(target_os = "linux")]
unsafe impl Send for LentFrame {}

#[cfg(target_os = "linux")]
impl AsRef<[u8]> for TxPayload {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Bytes(bytes) => bytes,
            // SAFETY: see `LentFrame`; the bytes were written before the packet was sent.
            Self::Frame(f) => unsafe { std::slice::from_raw_parts(f.ptr, f.len) },
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub struct BytesTxPacket;

#[cfg(target_os = "linux")]
impl BytesTxPacket {
    pub fn new(
        src_addr: SocketAddrV4,
        dst_addrs: impl Into<XdpAddrs>,
        ecn: Option<EcnCodepoint>,
        payload: Bytes,
    ) -> Self {
        Self {
            src_addr,
            dst_addrs: dst_addrs.into(),
            ecn,
            allow_mtu_overflow: false,
            payload: TxPayload::Bytes(payload),
        }
    }

    /// Sets whether MTU overflow is possible for this packet.
    pub fn set_allow_mtu_overflow(&mut self, allow: bool) {
        self.allow_mtu_overflow = allow;
    }

    pub(crate) fn in_frame(
        umem: &crate::umem::OwnedUmem,
        src_addr: SocketAddrV4,
        dst: SocketAddr,
        ecn: Option<EcnCodepoint>,
        payload: &[u8],
    ) -> Option<Self> {
        use crate::umem::{Frame, Umem};
        let at = crate::tx_loop::TX_HEADROOM;
        let end = at.checked_add(payload.len())?;
        let mut frame = umem.reserve()?;
        if end > umem.frame_size() {
            umem.release(frame);
            return None;
        }
        frame.set_len(end);
        let mut mapped = umem.map_frame_mut(frame);
        mapped[at..end].copy_from_slice(payload);
        let frame = mapped.into_frame().offset().0;
        Some(Self {
            src_addr,
            dst_addrs: XdpAddrs::Single(dst),
            ecn,
            allow_mtu_overflow: true,
            payload: TxPayload::Frame(LentFrame {
                // SAFETY: inside the frame just written, which lies inside `umem`.
                ptr: unsafe { umem.as_ptr().add(frame + at) },
                frame,
                len: payload.len(),
            }),
        })
    }

    pub(crate) fn release_frame(mut self, umem: &crate::umem::OwnedUmem) {
        use crate::umem::Umem;
        if let Some(frame) = self.take_frame() {
            umem.release(frame);
        }
    }
}

#[cfg(not(target_os = "linux"))]
impl BytesTxPacket {
    pub fn new(
        _src_addr: SocketAddrV4,
        _dst_addrs: impl Into<XdpAddrs>,
        _ecn: Option<EcnCodepoint>,
        _payload: Bytes,
    ) -> Self {
        Self
    }

    pub fn set_allow_mtu_overflow(&mut self, _allow: bool) {}
}

#[cfg(not(target_os = "linux"))]
pub enum TrySendError<T> {
    Full(T),
    Disconnected(T),
}

#[cfg(not(target_os = "linux"))]
impl std::fmt::Debug for TrySendError<BytesTxPacket> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TrySendError::Full(_) => write!(f, "TrySendError::Full"),
            TrySendError::Disconnected(_) => write!(f, "TrySendError::Disconnected"),
        }
    }
}

#[cfg(target_os = "linux")]
impl TxPacket for BytesTxPacket {
    type Addrs = XdpAddrs;
    type Payload = TxPayload;

    fn dst_addrs(&self) -> &Self::Addrs {
        &self.dst_addrs
    }

    fn payload(&self) -> &Self::Payload {
        &self.payload
    }

    fn src_addr(&self) -> SocketAddrV4 {
        self.src_addr
    }

    fn ecn(&self) -> Option<EcnCodepoint> {
        self.ecn
    }

    fn allow_mtu_overflow(&self) -> bool {
        self.allow_mtu_overflow
    }

    fn take_frame(&mut self) -> Option<crate::umem::OwnedUmemFrame> {
        match &mut self.payload {
            TxPayload::Frame(f) => f.take(),
            TxPayload::Bytes(_) => None,
        }
    }
}

#[path = "bond_sender.rs"]
mod bond_sender;
pub use bond_sender::XdpSender;

pub enum XdpAddrs {
    Single(SocketAddr),
    Multi(Arc<[SocketAddr]>),
}

impl From<SocketAddr> for XdpAddrs {
    #[inline]
    fn from(addr: SocketAddr) -> Self {
        XdpAddrs::Single(addr)
    }
}

impl From<Vec<SocketAddr>> for XdpAddrs {
    #[inline]
    fn from(addrs: Vec<SocketAddr>) -> Self {
        XdpAddrs::Multi(addrs.into())
    }
}

impl From<Arc<[SocketAddr]>> for XdpAddrs {
    #[inline]
    fn from(addrs: Arc<[SocketAddr]>) -> Self {
        XdpAddrs::Multi(addrs)
    }
}

impl AsRef<[SocketAddr]> for XdpAddrs {
    #[inline]
    fn as_ref(&self) -> &[SocketAddr] {
        match self {
            XdpAddrs::Single(addr) => std::slice::from_ref(addr),
            XdpAddrs::Multi(addrs) => addrs,
        }
    }
}

pub struct Transmitter {
    threads: Vec<thread::JoinHandle<()>>,
    #[cfg(target_os = "linux")]
    loops: Vec<LoopProgress>,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
pub struct LoopProgress {
    pub device: String,
    pub queue: u64,
    pub progress: Arc<crate::tx_loop::TxProgress>,
}

#[cfg(target_os = "linux")]
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TransmitterError {
    #[error("failed to open interface {interface}: {source}")]
    OpenInterface {
        interface: String,
        source: io::Error,
    },
    #[error(transparent)]
    DefaultRouteDevice(#[from] DefaultRouteDeviceError),
    #[error("invalid CPU {cpu_id}: {source}")]
    InvalidCpu { cpu_id: usize, source: io::Error },
    #[error("failed to read CPU affinity: {0}")]
    ReadCpuAffinity(#[source] io::Error),
    #[error("failed to pin setup thread to CPU {cpu_id}: {source}")]
    PinToCpu { cpu_id: usize, source: io::Error },
    #[error("failed to unpin setup thread from CPU {cpu_id}: {source}")]
    UnpinFromCpu { cpu_id: usize, source: io::Error },
    #[error("all CPUs are reserved; no CPU available for the main thread")]
    NoUnreservedCpu,
    #[error(transparent)]
    TxLoop(#[from] TxLoopError),
    #[error("failed to raise {capability} capability: {source}")]
    RaiseCapability {
        capability: caps::Capability,
        source: caps::errors::CapsError,
    },
    #[error(transparent)]
    LoadXdpProgram(#[from] LoadXdpProgramError),
    #[error("failed to load routing tables: {0}")]
    LoadRoutingTables(#[source] io::Error),
    #[error("failed to start neighbors refresher: {0}")]
    StartNeighborsRefresher(#[source] io::Error),
    #[error("failed to read the bond configuration of {interface}: {source}")]
    InspectBond {
        interface: String,
        source: io::Error,
    },
    #[error("bond interface {interface} uses mode {mode}; AF_XDP bond TX requires 802.3ad")]
    UnsupportedBondMode { interface: String, mode: String },
    #[error("bond interface {interface} has no slave devices")]
    NoBondSlaves { interface: String },
    #[error("failed to keep the setup thread off the reserved CPUs: {0}")]
    ExcludeReservedCpus(#[source] io::Error),
    #[error("failed to assign transmit queues: {0}")]
    AssignQueues(String),
    #[error("failed to spawn the UMEM allocation thread: {0}")]
    SpawnUmemAllocation(#[source] io::Error),
}

#[cfg(not(target_os = "linux"))]
pub struct TransmitterBuilder {}

#[cfg(target_os = "linux")]
pub struct TransmitterBuilder {
    tx_loops: Vec<(usize, TxLoop<Arc<OwnedUmem>>)>,
    tx_channel_cap: usize,
    ebpfs: Vec<Ebpf>,
    routes: LoopRoutes,
    slave_cnt: usize,
    slave_live: Arc<[std::sync::atomic::AtomicBool]>,
    link_monitor_handle: Option<thread::JoinHandle<()>>,
    slave_names: Vec<String>,
}

impl TransmitterBuilder {
    #[cfg(not(target_os = "linux"))]
    pub fn new(
        _config: XdpConfig,
        _exit: Arc<AtomicBool>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Err("XDP is only supported on Linux".into())
    }

    #[cfg(target_os = "linux")]
    pub fn new(config: XdpConfig, exit: Arc<AtomicBool>) -> Result<Self, TransmitterError> {
        Self::new_with_intervals(
            config,
            exit,
            NeighborIntervals {
                use_interval: Duration::from_secs(30),
                miss_interval: Duration::from_secs(1),
            },
        )
    }

    #[cfg(target_os = "linux")]
    pub fn new_with_intervals(
        config: XdpConfig,
        exit: Arc<AtomicBool>,
        neighbor_intervals: NeighborIntervals,
    ) -> Result<Self, TransmitterError> {
        Self::new_with_routes(config, exit, RouteSource::Own(neighbor_intervals), true)
    }

    /// Transmit loops that route by `routing` and leave the neighbors they use to it,
    /// instead of running a route monitor and a neighbor refresher of their own.
    #[cfg(target_os = "linux")]
    pub fn with_routing(
        config: XdpConfig,
        exit: Arc<AtomicBool>,
        routing: &crate::Routing,
    ) -> Result<Self, TransmitterError> {
        Self::with_routes(config, exit, Arc::clone(routing.routes()), true)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn with_routes(
        config: XdpConfig,
        exit: Arc<AtomicBool>,
        routes: Arc<crate::monitor::Routes>,
        link_monitor: bool,
    ) -> Result<Self, TransmitterError> {
        Self::new_with_routes(config, exit, RouteSource::Shared(routes), link_monitor)
    }

    #[cfg(target_os = "linux")]
    fn new_with_routes(
        config: XdpConfig,
        exit: Arc<AtomicBool>,
        route_source: RouteSource,
        link_monitor: bool,
    ) -> Result<Self, TransmitterError> {
        use {
            crate::{
                bond::{PortsError, Unusable},
                neighbors::NeighborsRefresher,
                tx_layout::{TxLayout, TxLayoutError},
            },
            caps::Capability::{CAP_BPF, CAP_NET_ADMIN, CAP_NET_RAW, CAP_PERFMON},
            tracing::debug,
            std::collections::HashSet,
        };
        let XdpConfig {
            interface: maybe_interface,
            queues,
            zero_copy,
            tx_channel_cap,
            tx_layout,
            manage_program,
        } = config;

        let primary = if let Some(interface) = maybe_interface {
            NetworkDevice::new(interface.as_str())
                .map_err(|source| TransmitterError::OpenInterface { interface, source })?
        } else {
            NetworkDevice::new_from_default_route()?
        };
        let master_name = primary.name().to_string();
        let read_mac = |dev: &NetworkDevice| {
            dev.mac_addr().map_err(|source| {
                TransmitterError::TxLoop(TxLoopError::ReadMacAddress {
                    interface: dev.name().to_string(),
                    source,
                })
            })
        };

        let src_mac = read_mac(&primary)?;
        let tx_layout = match tx_layout {
            Some(layout) => layout,
            None => {
                let ports = crate::bond::ports(primary.name()).map_err(|e| match e {
                    PortsError::Read(source) => TransmitterError::InspectBond {
                        interface: master_name.clone(),
                        source,
                    },
                    PortsError::Unusable(Unusable::Mode(mode)) => {
                        TransmitterError::UnsupportedBondMode {
                            interface: master_name.clone(),
                            mode,
                        }
                    }
                    PortsError::Unusable(Unusable::NoSlaves) => TransmitterError::NoBondSlaves {
                        interface: master_name.clone(),
                    },
                })?;
                TxLayout::on_devices(ports, queues.len(), 0)
                    .map_err(|e| TransmitterError::AssignQueues(e.to_string()))?
            }
        };
        if tx_layout.slots().len() != queues.len() {
            return Err(TransmitterError::AssignQueues(format!(
                "the layout ({tx_layout}) places {} transmit loop(s), but {} CPU(s) are \
                 configured for them",
                tx_layout.slots().len(),
                queues.len()
            )));
        }
        let devices = tx_layout
            .devices()
            .iter()
            .map(|name| {
                NetworkDevice::new(name.as_str())
                    .map(Arc::new)
                    .map_err(|source| TransmitterError::OpenInterface {
                        interface: name.clone(),
                        source,
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let Some(first_device) = devices.first() else {
            return Err(TransmitterError::AssignQueues(
                TxLayoutError::NoDevices.to_string(),
            ));
        };
        debug!("xdp transmit loops of {}: {tx_layout}", primary.name());
        let slave_cnt = devices.len();
        let slave_live: Arc<[std::sync::atomic::AtomicBool]> = (0..slave_cnt)
            .map(|_| std::sync::atomic::AtomicBool::new(true))
            .collect::<Vec<_>>()
            .into();

        for dev in &devices {
            let driver = dev.driver().unwrap_or_else(|_| "unknown".to_string());
            debug!(
                "xdp slave {}: driver {driver}, {} mode",
                dev.name(),
                if zero_copy { "zero-copy" } else { "copy" }
            );
        }

        let mut tx_loop_config_builder = TxLoopConfigBuilder::new();
        tx_loop_config_builder.zero_copy(zero_copy);
        tx_loop_config_builder.override_src_mac(src_mac);
        let tx_loop_config = tx_loop_config_builder.build_with_src_device(first_device)?;

        let new_cpu_id = |cpu_id| {
            CpuId::new(cpu_id).map_err(|source| TransmitterError::InvalidCpu { cpu_id, source })
        };
        let reserved_cores = queues
            .iter()
            .map(|binding| new_cpu_id(binding.cpu))
            .collect::<Result<HashSet<_>, _>>()?;
        let unreserved_cores = cpu_affinity(None)
            .map_err(TransmitterError::ReadCpuAffinity)?
            .into_iter()
            .filter(|core| !reserved_cores.contains(core))
            .collect::<Vec<_>>();

        if unreserved_cores.is_empty() {
            return Err(TransmitterError::NoUnreservedCpu);
        }
        set_cpu_affinity(None, unreserved_cores.iter().copied())
            .map_err(TransmitterError::ExcludeReservedCpus)?;

        let worker_cpus = queues.iter().map(|b| b.cpu).collect::<Vec<_>>();
        if slave_cnt > 1 && worker_cpus.len() < slave_cnt {
            tracing::warn!(
                "xdp: {} transmit core(s) for {slave_cnt} bond members — the members without \
                 one carry no transmit queue and cannot take over on failover",
                worker_cpus.len()
            );
        }
        let mut tx_loop_builders = Vec::with_capacity(worker_cpus.len());
        for (cpu_id, slot) in worker_cpus.into_iter().zip(tx_layout.slots()) {
            let slave_idx = slot.device;
            let queue = u64::from(slot.queue);
            // since we aren't necessarily allocating from the thread that we intend to run on,
            // temporarily switch to the target cpu for each TxLoop to ensure that the Umem region
            // is allocated to the correct numa node
            let cpu = new_cpu_id(cpu_id)?;
            let dev = Arc::clone(&devices[slave_idx]);
            let config = tx_loop_config.clone();
            let umem_allocation = Builder::new()
                .name("solXdpUmem".to_string())
                .spawn(move || {
                    set_cpu_affinity(None, [cpu])?;
                    Ok::<_, io::Error>(TxLoopBuilder::new(cpu_id, QueueId(queue), config, &dev))
                })
                .map_err(TransmitterError::SpawnUmemAllocation)?;
            let tx_loop_builder = match umem_allocation.join() {
                Ok(tx_loop_builder) => tx_loop_builder
                    .map_err(|source| TransmitterError::PinToCpu { cpu_id, source })??,
                Err(payload) => std::panic::resume_unwind(payload),
            };
            tx_loop_builders.push((slave_idx, tx_loop_builder));
        }

        // The guards drop temporary effective capabilities on success and failure.
        let _setup_caps = CapGuard::raise([CAP_NET_ADMIN, CAP_NET_RAW])?;

        let ebpfs = if zero_copy && manage_program {
            let _ebpf_caps = CapGuard::raise([CAP_BPF, CAP_PERFMON])?;

            devices
                .iter()
                .map(|dev| load_xdp_program(dev))
                .collect::<Result<Vec<_>, _>>()?
        } else {
            Vec::new()
        };

        let tx_loops = tx_loop_builders
            .into_iter()
            .map(|(slave_idx, tx_loop_builder)| tx_loop_builder.build().map(|l| (slave_idx, l)))
            .collect::<Result<Vec<_>, _>>()?;

        let routes = match route_source {
            RouteSource::Shared(routes) => LoopRoutes::Shared(routes),
            RouteSource::Own(neighbor_intervals) => {
        let router = Router::new().map_err(TransmitterError::LoadRoutingTables)?;
        debug!(
            "published router table {}:\n{}",
            RouteTable::Main,
            router.routing_table()
        );

        // Use ArcSwap for lock-free updates of the routing table
        let atomic_router = Arc::new(ArcSwap::from_pointee(router));
        let route_monitor_handle = RouteMonitor::start(
            Arc::clone(&atomic_router),
            RouteTable::Main,
            exit.clone(),
            ROUTE_MONITOR_UPDATE_INTERVAL,
            || {
                drop_thread_capabilities("solRouteMon");
                info!("route monitor thread started");
            },
        );
        let (neighbors_monitor_handle, neighbors) =
            NeighborsRefresher::start(exit.clone(), neighbor_intervals, || {
                retain_cap_net_admin();
                info!("neighbors thread started");
            })
            .map_err(TransmitterError::StartNeighborsRefresher)?;
                LoopRoutes::Own {
                    atomic_router,
                    neighbors,
                    neighbors_monitor_handle,
                    route_monitor_handle,
                }
            }
        };

        let slave_names: Vec<String> = devices.iter().map(|dev| dev.name().to_string()).collect();

        let link_monitor_handle = if slave_cnt > 1 && link_monitor {
            let slave_names = slave_names.clone();
            let liveness = bond_sender::SlaveLiveness(Arc::clone(&slave_live));
            let exit = exit.clone();
            Some(
                Builder::new()
                    .name("solXdpLink".to_owned())
                    .spawn(move || {
                        drop_thread_capabilities("solXdpLink");
                        use std::sync::atomic::Ordering;
                        const POLL_INTERVAL: Duration = Duration::from_millis(100);
                        let root = crate::slaves::SysfsRoot::system();
                        let names: Vec<&str> = slave_names.iter().map(String::as_str).collect();
                        let mut was = vec![true; names.len()];
                        while !exit.load(Ordering::Relaxed) {
                            let (mask, verdicts) =
                                crate::slaves::eligibility(&root, &master_name, &names);
                            liveness.publish(mask);
                            for ((name, verdict), was) in names.iter().zip(&verdicts).zip(&mut was) {
                                if verdict.is_ok() != *was {
                                    *was = verdict.is_ok();
                                    match verdict {
                                        Ok(()) => debug!("xdp bond: slave {name} is up"),
                                        Err(why) => debug!(
                                            "xdp bond: slave {name} went down ({}), failing over",
                                            why.reason()
                                        ),
                                    }
                                }
                            }
                            thread::sleep(POLL_INTERVAL);
                        }
                    })
                    .expect("spawn xdp link monitor"),
            )
        } else {
            None
        };

        Ok(Self {
            tx_loops,
            tx_channel_cap,
            ebpfs,
            routes,
            slave_cnt,
            slave_live,
            link_monitor_handle,
            slave_names,
        })
    }

    pub fn sender_count(&self) -> usize {
        #[cfg(target_os = "linux")]
        return self.tx_loops.len();

        #[cfg(not(target_os = "linux"))]
        0
    }

    #[cfg(not(target_os = "linux"))]
    pub fn build(self) -> (Transmitter, XdpSender) {
        (Transmitter { threads: vec![] }, XdpSender {})
    }

    #[cfg(target_os = "linux")]
    pub fn build(self) -> (Transmitter, XdpSender) {
        const DROP_CHANNEL_CAP: usize = 1_000_000;

        let Self {
            tx_loops,
            tx_channel_cap,
            ebpfs,
            routes,
            slave_cnt,
            slave_live,
            link_monitor_handle,
            slave_names,
        } = self;

        let loops = tx_loops
            .iter()
            .map(|(slave_idx, tx_loop)| LoopProgress {
                device: slave_names[*slave_idx].clone(),
                queue: tx_loop.queue().1,
                progress: tx_loop.progress(),
            })
            .collect();
        let (drop_rings, drop_queues): (Vec<_>, Vec<_>) = (0..tx_loops.len())
            .map(|_| crate::drop_ring::ring(DROP_CHANNEL_CAP / tx_loops.len().max(1)))
            .unzip();
        let mut threads = Vec::new();
        let router = match routes {
            LoopRoutes::Own {
                atomic_router,
                neighbors,
                neighbors_monitor_handle,
                route_monitor_handle,
            } => {
                threads.push(route_monitor_handle);
                threads.push(neighbors_monitor_handle);
                LoopRouter::Own(atomic_router, neighbors)
            }
            LoopRoutes::Shared(routes) => LoopRouter::Shared(routes),
        };
        if let Some(handle) = link_monitor_handle {
            threads.push(handle);
        }

        threads.push(
            Builder::new()
                .name("solTransmDrop".to_owned())
                .spawn({
                    let mut drop_queues = drop_queues;
                    move || {
                        loop {
                            // drop shreds in a dedicated thread so that we never lock/madvise() from
                            // the xdp thread
                            let (mut idle, mut done) = (true, true);
                            for queue in &mut drop_queues {
                                let gone = queue.is_abandoned();
                                while let Some(i) = queue.pop() {
                                    drop(i);
                                    idle = false;
                                }
                                done &= gone;
                            }
                            if done {
                                break;
                            }
                            if idle {
                                thread::sleep(Duration::from_millis(1));
                            }
                        }
                        drop(ebpfs);
                    }
                })
                .unwrap(),
        );

        let mut slaves: Vec<Vec<bond_sender::Loop>> = vec![Vec::new(); slave_cnt];
        for ((i, (slave_idx, tx_loop)), mut drops) in
            tx_loops.into_iter().enumerate().zip(drop_rings)
        {
            let (sender, receiver) = crossbeam_channel::bounded(tx_channel_cap);
            let umem = tx_loop.umem();
            let mut router = router.clone();
            threads.push(
                Builder::new()
                    .name(format!("solTransmIO{i:02}"))
                    .spawn(move || {
                        tx_loop.run(
                            receiver,
                            move |item| {
                                if let Err(item) = drops.push(item) {
                                    drop(item);
                                }
                            },
                            move |ip, hop| router.route(ip, hop),
                        )
                    })
                    .unwrap(),
            );
            slaves[slave_idx].push(bond_sender::Loop { tx: sender, umem });
        }

        (
            Transmitter { threads, loops },
            XdpSender {
                slaves,
                live: slave_live,
            },
        )
    }
}

#[cfg(target_os = "linux")]
enum RouteSource {
    Own(NeighborIntervals),
    Shared(Arc<crate::monitor::Routes>),
}

#[cfg(target_os = "linux")]
enum LoopRoutes {
    Own {
        atomic_router: Arc<ArcSwap<Router>>,
        neighbors: NeighborsObserver,
        neighbors_monitor_handle: thread::JoinHandle<()>,
        route_monitor_handle: thread::JoinHandle<()>,
    },
    Shared(Arc<crate::monitor::Routes>),
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
enum LoopRouter {
    Own(Arc<ArcSwap<Router>>, NeighborsObserver),
    Shared(Arc<crate::monitor::Routes>),
}

#[cfg(target_os = "linux")]
impl LoopRouter {
    fn route(&mut self, ip: &IpAddr, hop: &mut crate::route::NextHop) -> bool {
        match self {
            Self::Own(router, neighbors) => route(ip, &router.load(), hop, |i, a, resolved| {
                neighbors.observe(i, a, resolved)
            }),
            Self::Shared(routes) => {
                let IpAddr::V4(ip) = ip else {
                    return false;
                };
                if !routes.load().xdp_hop_into(*ip, hop) {
                    return false;
                }
                observe_neighbor(hop, |i, a, _| {
                    routes.mark_used(i, a);
                });
                true
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn route(
    ip: &IpAddr,
    router: &Router,
    hop: &mut crate::route::NextHop,
    observe: impl FnMut(u32, Ipv4Addr, bool),
) -> bool {
    let IpAddr::V4(ip) = ip else {
        return false;
    };

    if router.route_v4_into(*ip, hop).is_err() {
        return false;
    }
    observe_neighbor(hop, observe);
    true
}

#[cfg(target_os = "linux")]
fn observe_neighbor(
    next_hop: &crate::route::NextHop,
    mut observe: impl FnMut(u32, Ipv4Addr, bool),
) {
    if next_hop.neigh_requires_refresh
        && let Some((if_index, ip)) = next_hop.neighbor()
    {
        observe(if_index, ip, next_hop.mac_addr.is_some());
    }
}

impl Transmitter {
    #[cfg(target_os = "linux")]
    pub fn progress(&self) -> &[LoopProgress] {
        &self.loops
    }

    pub fn join_within(self, wait: std::time::Duration) -> usize {
        let deadline = std::time::Instant::now() + wait;
        let mut left = 0;
        for handle in self.threads {
            if crate::join::join_by(handle, deadline).is_err() {
                left += 1;
            }
        }
        left
    }

    pub fn join(self) -> thread::Result<()> {
        for handle in self.threads {
            handle.join()?;
        }
        Ok(())
    }
}

/// Returns the IPv4 address of the master interface if the given interface is part of a bond.
#[cfg(target_os = "linux")]
pub(crate) fn read_bond_master_ip(interface: &str) -> Result<Option<Ipv4Addr>, InterfaceIpError> {
    let master_ifindex_path = format!("/sys/class/net/{interface}/master/ifindex");
    let Ok(contents) = std::fs::read_to_string(&master_ifindex_path) else {
        return Ok(None);
    };
    resolve_bond_master_ip(interface, &contents).map(Some)
}

#[cfg(target_os = "linux")]
fn resolve_bond_master_ip(interface: &str, contents: &str) -> Result<Ipv4Addr, InterfaceIpError> {
    let invalid_index = |source| InterfaceIpError::InvalidBondMasterIndex {
        interface: interface.to_string(),
        source,
    };
    let index = contents.trim().parse().map_err(invalid_index)?;
    NetworkDevice::new_from_index(index)
        .and_then(|device| device.ipv4_addr())
        .map_err(|source| InterfaceIpError::ResolveBondMasterIp {
            interface: interface.to_string(),
            index,
            source,
        })
}

#[cfg(target_os = "linux")]
const CAP_GUARD_CAPACITY: usize = 2;

#[cfg(target_os = "linux")]
#[must_use = "capabilities are dropped when the guard goes out of scope"]
struct CapGuard {
    capabilities: ArrayVec<caps::Capability, CAP_GUARD_CAPACITY>,
}

#[cfg(target_os = "linux")]
pub(crate) fn retain_cap_net_admin() {
    // we need to retain CAP_NET_ADMIN in case the netlink socket needs reinitialized
    let retained_caps = caps::CapsHashSet::from_iter([caps::Capability::CAP_NET_ADMIN]);
    caps::set(None, caps::CapSet::Effective, &retained_caps)
        .expect("linux allows effective capset to be set");
    caps::set(None, caps::CapSet::Permitted, &retained_caps)
        .expect("linux allows permitted capset to be set");
}

#[cfg(target_os = "linux")]
pub(crate) fn drop_thread_capabilities(thread_name: &str) {
    let none = caps::CapsHashSet::new();
    for set in [caps::CapSet::Effective, caps::CapSet::Permitted] {
        caps::set(None, set, &none).unwrap_or_else(|e| {
            panic!("{thread_name}: failed to clear {set:?} capability set: {e}")
        });
    }
}

#[cfg(target_os = "linux")]
impl CapGuard {
    fn raise(
        raised_capabilities: impl IntoIterator<Item = caps::Capability>,
    ) -> Result<Self, TransmitterError> {
        let mut guard = Self {
            capabilities: ArrayVec::new(),
        };
        for capability in raised_capabilities {
            if caps::has_cap(None, caps::CapSet::Effective, capability).unwrap_or(false) {
                continue;
            }
            guard.capabilities.try_push(capability).unwrap_or_else(|_| {
                panic!("CapGuard supports at most {CAP_GUARD_CAPACITY} capabilities")
            });
            caps::raise(None, caps::CapSet::Effective, capability)
                .map_err(|source| TransmitterError::RaiseCapability { capability, source })?;
        }
        Ok(guard)
    }
}

#[cfg(target_os = "linux")]
impl Drop for CapGuard {
    fn drop(&mut self) {
        for capability in self.capabilities.iter().rev() {
            caps::drop(None, caps::CapSet::Effective, *capability)
                .unwrap_or_else(|err| panic!("drop {capability:?} capability: {err}"));
        }
    }
}
