
use {
    crate::{
        add_rx_port, bond,
        device::NetworkDevice,
        classifier::{self, Miss, SHARED_SLOT},
        context::{take_bpffs_lock, take_bpffs_lock_if_usable},
        dispatcher::{self, AdoptedMember, AttachMode, BPFFS_XDP_DIR, BpffsLock, Dispatcher, Incumbent},
        load_rx_program,
        pace::{self, Pace},
        privileges::{CapsHashSet, Operation},
        register_xsk,
    },
    crate::{
        Routing, XdpQuicSocket,
        setup::{BoundQueue, QUIC_RX_DEPTH, UDP_RX_DEPTH, bind_queue},
        quic::{
            kernel_sock::KernelSock,
            peers::PeerTable,
            socket::{Hub, QueueCore, QueueParts, RxSource, SocketParts},
        },
        transmitter::XdpSender,
    },
    aya::Ebpf,
    std::{
        error::Error,
        net::Ipv4Addr,
        os::fd::{AsFd, AsRawFd, RawFd},
        sync::{Arc, Mutex, OnceLock},
    },
};

/// One queue of a QUIC port on one device, bound by [`XdpRuntime::bind_quic`]; becomes
/// the endpoint's socket with [`into_socket`](Self::into_socket).
pub struct QuicReceive {
    hub: Arc<Hub>,
    rx: crate::quic::socket::RxImpl,
    core: QueueCore,
    xdp_ifindexes: Vec<u32>,
    mtu: usize,
    spare_ports: bool,
}

impl std::fmt::Debug for QuicReceive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicReceive")
            .field("device", &self.core.device)
            .field("queue", &self.core.queue)
            .finish_non_exhaustive()
    }
}

impl QuicReceive {
    pub fn device(&self) -> &str {
        &self.core.device
    }

    pub const fn queue(&self) -> u32 {
        self.core.queue
    }

    /// The endpoint's socket: receive on this queue and on `kernel` (the endpoint's own UDP
    /// socket, which gets what the redirect hands the kernel and peers on this host), send
    /// through `tx`, decide by `routing`. `src_ip` sources what quinn does not, when
    /// `kernel` is bound to a wildcard address.
    pub fn into_socket(
        self,
        kernel: std::net::UdpSocket,
        src_ip: Ipv4Addr,
        tx: XdpSender,
        routing: &Routing,
    ) -> std::io::Result<Arc<XdpQuicSocket>> {
        let std::net::SocketAddr::V4(local) = kernel.local_addr()? else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the AF_XDP path carries IPv4 only",
            ));
        };
        Ok(XdpQuicSocket::new(
            self.hub,
            SocketParts {
                endpoint: "quic",
                local,
                xdp_ifindexes: self.xdp_ifindexes,
                queues: vec![self.core].into(),
                rx: RxSource::Own(vec![(0, self.rx)]),
                kernel: KernelSock::new(kernel)?,
                routes: Arc::clone(routing.routes()),
                peers: PeerTable::new(crate::quic::socket::PEER_SLOTS),
                tx,
                primary_ip: src_ip,
                mtu: self.mtu,
                miss: Miss::Pass,
                spare_ports: self.spare_ports,
            },
        ))
    }
}

/// Plain-UDP receive on one queue of one device, bound by [`XdpRuntime::bind_udp`]: the
/// datagrams the redirect hands this queue, for a reader of its own (turbine, repair,
/// votes) rather than a QUIC endpoint.
pub struct UdpReceive {
    rx: crate::rings::XskRx,
    device: String,
    queue: u32,
    batch: usize,
}

impl std::fmt::Debug for UdpReceive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpReceive")
            .field("device", &self.device)
            .field("queue", &self.queue)
            .finish_non_exhaustive()
    }
}

/// One whole IPv4/UDP datagram, for the length of a [`UdpReceive::poll`] callback.
pub struct UdpDatagram<'a> {
    pub src: std::net::SocketAddrV4,
    pub dst: std::net::SocketAddrV4,
    arrived: crate::rings::Arrived<'a, crate::rings::XskRx>,
    at: usize,
    len: usize,
}

impl UdpDatagram<'_> {
    pub fn payload(&self) -> &[u8] {
        self.arrived
            .frame()
            .and_then(|f| f.get(self.at..self.at.saturating_add(self.len)))
            .unwrap_or(&[])
    }

    /// The payload as owned bytes, without a copy while the queue has frames to lend: the
    /// bytes then hold the frame they lie in until the last clone of them is dropped. With
    /// every lendable frame out they are a copy, so a reader that keeps payloads for long
    /// costs copies, never the queue's ability to receive.
    pub fn into_bytes(self) -> bytes::Bytes {
        self.arrived.take(self.at, self.len)
    }
}

impl UdpReceive {
    pub(crate) fn new(device: String, bound: BoundQueue) -> std::io::Result<Self> {
        let (queue, batch) = (bound.queue, bound.sizing.ring);
        let (rx, _probe) = crate::rings::split(bound)?;
        Ok(Self {
            rx,
            device,
            queue,
            batch,
        })
    }

    pub fn device(&self) -> &str {
        &self.device
    }

    pub const fn queue(&self) -> u32 {
        self.queue
    }

    /// The socket's descriptor, to wait on (`POLLIN`) when [`poll`](Self::poll) finds nothing.
    pub const fn fd(&self) -> RawFd {
        self.rx.fd()
    }

    /// Hands each whole IPv4/UDP datagram that has arrived to `each` (anything else is
    /// dropped), then refills the fill ring and wakes the kernel if it asked. Reads one
    /// ring's worth at most; returns how many frames it read.
    pub fn poll(&mut self, mut each: impl FnMut(UdpDatagram<'_>)) -> usize {
        let n = crate::rings::drain(&mut self.rx, self.batch, |arrived| {
            let parsed = arrived.frame().and_then(|f| {
                crate::packet::parse_udp_frame(f)
                    .ok()
                    .map(|d| (d.src, d.dst, d.payload_offset(f), d.payload.len()))
            });
            if let Some((src, dst, at, len)) = parsed {
                each(UdpDatagram {
                    src,
                    dst,
                    arrived,
                    at,
                    len,
                });
            }
        });
        self.settle();
        n
    }

    fn settle(&mut self) {
        use crate::rings::RxRing;
        self.rx.refill();
        if self.rx.fill_needs_wakeup() {
            let _ = self.rx.wake();
        }
    }
}

static INSTALLED: OnceLock<Mutex<XdpRuntime>> = OnceLock::new();

pub fn add_installed_rx_port(port: u16) -> Result<(), Box<dyn Error>> {
    let Some(runtime) = INSTALLED.get() else {
        return Err("no XDP runtime is installed".into());
    };
    runtime
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .add_rx_port(port)
}

enum Attachment {
    Exclusive {
        ebpf: Ebpf,
        _claim: ExclusiveClaim,
    },
    Chained(Dispatcher),
    Adopted(AdoptedMember),
}

impl Attachment {
    fn add_rx_port(&mut self, port: u16) -> Result<(), Box<dyn Error>> {
        match self {
            Attachment::Exclusive { ebpf, .. } => add_rx_port(ebpf, port),
            Attachment::Chained(dispatcher) => add_rx_port(dispatcher.our_member_mut()?, port),
            Attachment::Adopted(member) => Ok(classifier::pinned::own_port(
                member.owned.as_fd(),
                port,
                SHARED_SLOT,
                Miss::Pass,
            )?),
        }
    }

    fn register_xsk(&mut self, queue: u32, fd: RawFd) -> Result<(), Box<dyn Error>> {
        match self {
            Attachment::Exclusive { ebpf, .. } => register_xsk(ebpf, queue, fd),
            Attachment::Chained(dispatcher) => {
                register_xsk(dispatcher.our_member_mut()?, queue, fd)
            }
            Attachment::Adopted(member) => Ok(classifier::pinned::register_queue_xsk(
                member.xsks.as_fd(),
                SHARED_SLOT,
                queue,
                fd,
            )?),
        }
    }
}

struct Device {
    device: NetworkDevice,
    attach: Attachment,
}

impl Drop for Device {
    fn drop(&mut self) {
        let Attachment::Chained(dispatcher) = &mut self.attach else {
            return;
        };
        let left = BpffsLock::acquire().and_then(|lock| dispatcher.leave_in_place(&self.device, &lock));
        if let Err(e) = left {
            tracing::debug!(
                device = %self.device.name(),
                error = %e,
                "xdp: leaving the dispatcher chain on drop failed; the next start removes the member"
            );
        }
    }
}

pub struct XdpRuntime {
    devices: Vec<Device>,
    interface: String,
    hub: Option<Arc<Hub>>,
}

impl XdpRuntime {
    pub fn new(
        interface: &str,
        require_native: bool,
        chain_loading: bool,
    ) -> Result<Self, Box<dyn Error>> {
        let names = resolve_devices(interface)?;
        let lock = attach_lock(interface, chain_loading)?;
        let mut pace = Pace::for_bond(
            interface,
            names.clone(),
            pace::needed(names.len() > 1, true, names.len()),
        );
        let mut attached: Vec<Option<Device>> = names.iter().map(|_| None).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        pace.each(&refs, "attach", |d| -> Result<(), Box<dyn Error>> {
            let device = NetworkDevice::new(&names[d])?;
            let attach = if chain_loading {
                Attachment::Chained(chain(&device, require_native, need_lock(lock.as_ref())?)?)
            } else {
                attach_exclusive(&device, require_native, lock.as_ref())?
            };
            attached[d] = Some(Device { device, attach });
            Ok(())
        })?;
        Ok(Self {
            devices: attached.into_iter().flatten().collect(),
            interface: interface.to_string(),
            hub: None,
        })
    }

    pub fn adopt(interface: &str, members: Vec<AdoptedMember>) -> Result<Self, Box<dyn Error>> {
        let names = resolve_devices(interface)?;
        if names.len() != members.len() {
            return Err(format!(
                "{interface} resolved to {} device(s) but {} member(s) were claimed",
                names.len(),
                members.len()
            )
            .into());
        }
        let devices = names
            .into_iter()
            .zip(members)
            .map(|(name, member)| {
                let device = NetworkDevice::new(&name)?;
                tracing::warn!(
                    "xdp: taking over the XDP program an earlier run left on {name} (member id \
                     {}), because this process was not granted the capabilities to load one of \
                     its own. Grant them and restart to have it install its own program",
                    member.prog_id
                );
                Ok(Device {
                    device,
                    attach: Attachment::Adopted(member),
                })
            })
            .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
        Ok(Self {
            devices,
            interface: interface.to_string(),
            hub: None,
        })
    }

    pub const fn device_count(&self) -> usize {
        self.devices.len()
    }

    pub fn device(&self, idx: usize) -> &NetworkDevice {
        &self.devices[idx].device
    }

    pub fn add_rx_port(&mut self, port: u16) -> Result<(), Box<dyn Error>> {
        for dev in &mut self.devices {
            dev.attach.add_rx_port(port)?;
        }
        Ok(())
    }

    pub fn register_xsk(&mut self, idx: usize, queue: u32, fd: RawFd) -> Result<(), Box<dyn Error>> {
        self.devices[idx].attach.register_xsk(queue, fd)
    }

    /// The QUIC receive side of a port, built before its endpoint exists: one AF_XDP
    /// socket per (device, queue), devices first, each registered as the redirect target
    /// of its queue. Arming the port is the caller's ([`add_installed_rx_port`]), once the
    /// endpoint reads. Runs in the setup window: binding needs `CAP_NET_RAW`.
    pub fn bind_quic(
        &mut self,
        queues: &[u32],
        zero_copy: bool,
    ) -> Result<Vec<QuicReceive>, Box<dyn Error>> {
        let hub = match &self.hub {
            Some(hub) => Arc::clone(hub),
            None => {
                let hub = Hub::new(&self.interface);
                hub.start_service_with(|| {
                    crate::transmitter::drop_thread_capabilities("axdp-svc");
                })?;
                self.hub = Some(Arc::clone(&hub));
                hub
            }
        };
        let facts = crate::context::iface_facts(&self.interface, None)?;
        let xdp_ifindexes = bond::with_ports(
            facts.ifindex,
            self.devices.iter().map(|d| d.device.if_index()),
        );
        let spare_ports = bond::spare_ports(self.devices.len());
        self.bind_each(queues, zero_copy, QUIC_RX_DEPTH, |device, bound| {
            let queue = bound.queue;
            let (rx, probe) = crate::rings::split(bound)?;
            let (rx, probe) = crate::quic::socket::own_queue(rx, probe);
            let (rx, core) = QueueParts {
                rx,
                probe,
                device,
                queue,
            }
            .into_core();
            Ok(QuicReceive {
                hub: Arc::clone(&hub),
                rx,
                core,
                xdp_ifindexes: xdp_ifindexes.clone(),
                mtu: facts.mtu,
                spare_ports,
            })
        })
    }

    /// The plain-UDP receive side of the ports steered to `queues`: one AF_XDP socket per
    /// (device, queue), devices first, each registered as the redirect target of its queue.
    /// Arming a port is the caller's ([`add_installed_rx_port`]), once something reads.
    /// Runs in the setup window: binding needs `CAP_NET_RAW`.
    pub fn bind_udp(
        &mut self,
        queues: &[u32],
        zero_copy: bool,
    ) -> Result<Vec<UdpReceive>, Box<dyn Error>> {
        self.bind_each(queues, zero_copy, UDP_RX_DEPTH, |device, bound| {
            Ok(UdpReceive::new(device, bound)?)
        })
    }

    fn bind_each<T>(
        &mut self,
        queues: &[u32],
        zero_copy: bool,
        depth: usize,
        mut make: impl FnMut(String, BoundQueue) -> Result<T, Box<dyn Error>>,
    ) -> Result<Vec<T>, Box<dyn Error>> {
        let mut out = Vec::with_capacity(self.devices.len().saturating_mul(queues.len()));
        for idx in 0..self.devices.len() {
            for &queue in queues {
                let dev = &self.devices[idx].device;
                let bound = bind_queue(&self.interface, zero_copy, dev, SHARED_SLOT, queue, depth)?;
                let fd = bound.socket.as_fd().as_raw_fd();
                let made = make(dev.name().to_string(), bound)?;
                self.register_xsk(idx, queue, fd)?;
                out.push(made);
            }
        }
        Ok(out)
    }

    pub fn hold_for_process(self) -> Result<(), Box<dyn Error>> {
        if INSTALLED.set(Mutex::new(self)).is_err() {
            return Err("an XDP runtime is already installed in this process".into());
        }
        Ok(())
    }
}

pub fn claim_adoptable(interface: &str) -> Option<Vec<AdoptedMember>> {
    let names = resolve_devices(interface).ok()?;
    if names.is_empty() {
        return None;
    }
    let mut members = Vec::with_capacity(names.len());
    for name in &names {
        let device = NetworkDevice::new(name).ok()?;
        let member = dispatcher::adoptable(&device)?;
        classifier::pinned::disarm(member.owned.as_fd()).ok()?;
        members.push(member);
    }
    Some(members)
}

fn chain(
    device: &NetworkDevice,
    require_native: bool,
    lock: &BpffsLock,
) -> Result<Dispatcher, Box<dyn Error>> {
    dispatcher::attach_or_join(device, attach_mode(require_native), lock)
}

fn attach_lock(interface: &str, chain_loading: bool) -> Result<Option<BpffsLock>, Box<dyn Error>> {
    if chain_loading {
        BpffsLock::prepare_dir()?;
        return Ok(Some(take_bpffs_lock(interface, "restart")?));
    }
    Ok(take_bpffs_lock_if_usable(interface, "restart")?)
}

fn need_lock(lock: Option<&BpffsLock>) -> Result<&BpffsLock, Box<dyn Error>> {
    lock.ok_or_else(|| {
        format!("this step changes {BPFFS_XDP_DIR}, which this process cannot write").into()
    })
}

const fn attach_mode(require_native: bool) -> AttachMode {
    if require_native {
        AttachMode::Native
    } else {
        AttachMode::NativeOrGeneric
    }
}

/// How the shared program would be installed: answered before anything is touched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outlook {
    /// Every device can take the program on its own hook.
    Exclusive,
    /// Every device can take it, but at least one has to share its hook with a program
    /// already there.
    Chained,
    /// At least one device cannot, with the reason to tell the operator.
    Blocked(String),
}

/// What [`XdpRuntime::new`] would run into, and what it needs to get through it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachPlan {
    pub outlook: Outlook,
    /// The capabilities installing it needs in the effective set:
    /// [`Operation::Receive`], opening the hook's program when one has to be shared or
    /// removed.
    pub needs: CapsHashSet,
    /// What on the hook makes the install open its program, for the operator: the reason
    /// `needs` holds `CAP_SYS_ADMIN`. `None` when nothing does.
    pub inspect: Option<String>,
}

pub fn plan_attach(interface: &str, chain_loading: bool) -> Result<AttachPlan, Box<dyn Error>> {
    let mut sharing = chain_loading;
    let mut inspect = chain_loading.then(|| "chain loading was asked for".to_string());
    for name in resolve_devices(interface)? {
        let device = NetworkDevice::new(&name)?;
        match dispatcher::classify(&device)? {
            Incumbent::Free => {}
            Incumbent::OurLeftover(attachment) => {
                inspect.get_or_insert_with(|| {
                    format!(
                        "{name} still carries an XDP dispatcher of ours (id {}) that an earlier \
                         run left, and it is removed first",
                        attachment.prog_id
                    )
                });
            }
            Incumbent::LiveSibling(attachment) => {
                sharing = true;
                inspect.get_or_insert_with(|| {
                    format!(
                        "{name} is already in use by another process sharing it through the XDP \
                         dispatcher (id {})",
                        attachment.prog_id
                    )
                });
            }
            Incumbent::ForeignDispatcher(_) if chain_loading => {}
            Incumbent::ForeignDispatcher(attachment) => {
                return Ok(blocked(foreign_dispatcher(&name, attachment.prog_id)));
            }
            Incumbent::LiveExclusive(prog_id) => {
                return Ok(blocked(live_exclusive(&name, prog_id)));
            }
            Incumbent::Opaque(prog_id) => {
                return Ok(blocked(format!(
                    "{name} already has an XDP program attached (id {prog_id}) that is not a \
                     libxdp dispatcher, so nothing can be chained onto it and it is not ours to \
                     remove"
                )));
            }
            Incumbent::Unreadable(prog_id) => {
                return Ok(blocked(unreadable_hook(&name, prog_id)));
            }
        }
    }
    Ok(AttachPlan {
        outlook: if sharing { Outlook::Chained } else { Outlook::Exclusive },
        needs: Operation::Receive {
            inspect_hook: inspect.is_some(),
        }
        .needs(),
        inspect,
    })
}

fn blocked(reason: String) -> AttachPlan {
    AttachPlan {
        outlook: Outlook::Blocked(reason),
        needs: Operation::Receive {
            inspect_hook: false,
        }
        .needs(),
        inspect: None,
    }
}

fn attach_exclusive(
    device: &NetworkDevice,
    require_native: bool,
    lock: Option<&BpffsLock>,
) -> Result<Attachment, Box<dyn Error>> {
    for _ in 0..2 {
        match attach_exclusive_once(device, require_native, lock) {
            Err(err) if err.is::<dispatcher::ChangedUnderUs>() => {
                tracing::debug!("xdp: {} changed while being taken; deciding again", device.name());
            }
            result => return result,
        }
    }
    attach_exclusive_once(device, require_native, lock)
}

fn attach_exclusive_once(
    device: &NetworkDevice,
    require_native: bool,
    lock: Option<&BpffsLock>,
) -> Result<Attachment, Box<dyn Error>> {
    match dispatcher::classify(device)? {
        Incumbent::Free => exclusive(device, require_native, lock),
        Incumbent::OurLeftover(attachment) => {
            tracing::warn!(
                "xdp: {} still carries an XDP program of ours (id {}) left by a previous run — \
                 a chain-loaded attachment belongs to the interface, not to the process that \
                 made it, so it outlives both a crash and a clean stop. Removing it and taking \
                 the hook",
                device.name(),
                attachment.prog_id
            );
            dispatcher::remove_leftover(device, &attachment, need_lock(lock)?)?;
            exclusive(device, require_native, lock)
        }
        Incumbent::LiveSibling(attachment) => {
            tracing::warn!(
                "xdp: another process is already using {} through an XDP dispatcher (id {}), \
                 so this one is chain-loading beside it rather than taking the hook exclusively. \
                 Enable chain loading to ask for that deliberately; if nothing should be sharing \
                 the interface, stop the other process first",
                device.name(),
                attachment.prog_id
            );
            Ok(Attachment::Chained(chain(device, require_native, need_lock(lock)?)?))
        }
        Incumbent::ForeignDispatcher(attachment) => {
            Err(foreign_dispatcher(device.name(), attachment.prog_id).into())
        }
        Incumbent::LiveExclusive(prog_id) => Err(live_exclusive(device.name(), prog_id).into()),
        Incumbent::Opaque(_) => exclusive(device, require_native, lock),
        Incumbent::Unreadable(prog_id) => Err(unreadable_hook(device.name(), prog_id).into()),
    }
}

fn foreign_dispatcher(name: &str, id: u32) -> String {
    format!(
        "{name} already carries an XDP dispatcher (id {id}) whose programs are not ours. \
         Running beside it is what chain loading is for — enable it to join that chain \
         deliberately, and note that a program ahead of ours in it can stop packets before \
         they reach us. To have the interface to ourselves instead, detach that program with \
         `ip link set dev {name} xdp off`"
    )
}

fn live_exclusive(name: &str, prog_id: u32) -> String {
    format!(
        "another instance of ours holds the XDP hook of {name} alone (id {prog_id}). Two \
         instances on one interface share the hook only when both run with chain loading; \
         stop the other one, or restart both with it"
    )
}

fn unreadable_hook(name: &str, prog_id: u32) -> String {
    format!(
        "{name} has an XDP program attached (id {prog_id}), and {mount} cannot be read to \
         tell whether it is one of ours: it is mode 700 and owned by root as systemd mounts \
         it. Give the pin directory to the user the service runs as ({give}) so a leftover \
         of ours can be recognized, or detach the program with `ip link set dev {name} xdp \
         off` if nothing should be on that interface",
        mount = crate::BPFFS_MOUNT,
        give = crate::GIVE_PIN_DIR,
    )
}

fn exclusive(
    device: &NetworkDevice,
    require_native: bool,
    lock: Option<&BpffsLock>,
) -> Result<Attachment, Box<dyn Error>> {
    let ebpf = load_rx_program(device, require_native)?;
    let marker = lock.and_then(|lock| {
        let if_index = device.if_index();
        let marked = crate::netlink::xdp_attachment(if_index)
            .map_err(|e| e.to_string())
            .and_then(|a| a.ok_or_else(|| "the program is not on the hook".to_string()))
            .and_then(|a| {
                dispatcher::MemberMarker::claim(if_index, a.prog_id).map_err(|e| e.to_string())
            });
        if let Err(e) = dispatcher::sweep_dead_markers(if_index, lock) {
            tracing::debug!("xdp: {}: removing the records of runs that are gone: {e}", device.name());
        }
        marked
            .map_err(|e| {
                tracing::debug!("xdp: {}: not recording that this process holds the hook: {e}", device.name())
            })
            .ok()
    });
    Ok(Attachment::Exclusive {
        ebpf,
        _claim: ExclusiveClaim(marker),
    })
}

struct ExclusiveClaim(Option<dispatcher::MemberMarker>);

impl Drop for ExclusiveClaim {
    fn drop(&mut self) {
        let Some(marker) = self.0.take() else {
            return;
        };
        let released = BpffsLock::acquire().and_then(|lock| Ok(marker.release(&lock)?));
        if let Err(e) = released {
            tracing::debug!("xdp: removing the record of a program attached alone: {e}");
        }
    }
}

fn resolve_devices(interface: &str) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(bond::physical_devices(interface)?)
}
