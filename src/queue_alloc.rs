
use {
    crate::{
        device::{NetworkDevice, QueueId},
        ethtool,
        nic::EthtoolNic,
        plan::{QueuePlan, RxGroup},
        queue_users::QueueUsers,
        tx_layout::{TxLayout, loops_per_device},
        umem::{OwnedUmem, PageAlignedMemory},
    },
    std::{collections::BTreeMap, io, ops::Range},
};

const PROBE_FRAME_SIZE: usize = 4096;
const PROBE_RING: usize = 64;
const PROBE_FRAMES: usize = 128;

pub(crate) fn queue_is_free(device: &str, queue: u32) -> io::Result<bool> {
    let device = NetworkDevice::new(device)?;
    let bound = device.open_queue(QueueId(u64::from(queue)));
    let mem = PageAlignedMemory::alloc(PROBE_FRAME_SIZE, PROBE_FRAMES).map_err(|e| {
        io::Error::new(e.0.kind(), format!("probe umem allocation failed: {}", e.0))
    })?;
    let umem = OwnedUmem::new(mem, PROBE_FRAME_SIZE as u32);
    match crate::socket::Socket::rx(bound, umem, false, PROBE_RING, PROBE_RING) {
        Ok(_) => Ok(true),
        Err(err) if is_busy(&err) => Ok(false),
        Err(err) => Err(io::Error::other(format!(
            "{} queue {queue}: probe bind failed: {err}",
            device.name()
        ))),
    }
}

pub(crate) fn is_busy(err: &io::Error) -> bool {
    if err.raw_os_error() == Some(libc::EBUSY) {
        return true;
    }
    let mut source = std::error::Error::source(err);
    while let Some(cause) = source {
        if let Some(io_err) = cause.downcast_ref::<io::Error>()
            && io_err.raw_os_error() == Some(libc::EBUSY)
        {
            return true;
        }
        source = cause.source();
    }
    false
}

pub fn choose_base(devices: &[String], span: u32, owned_ports: &[u16]) -> io::Result<u32> {
    if span == 0 || devices.is_empty() {
        return Ok(0);
    }
    let mut cards = Cards::read(devices, owned_ports)?;
    let room = cards.room;
    room.free_range(span, room.ceiling, &mut |q| cards.taken(q))?
        .ok_or_else(|| room.no_range(span))
}

/// Lays out the queues of a port-group front end on `devices` (a bond's ports, or the one
/// card): those of the receive groups in a row, right after them those of `tx_loops`
/// transmit loops, and where among these each loop sends. The whole row is set aside on
/// every device, so it is what other users of the cards have to stay clear of.
///
/// `queue_base` pins the first queue. Without it the row is the lowest one that is free on
/// every device, see [`choose_base`] for that and for `owned_ports`.
///
/// Each loop gets a queue number of its own (see [`TxLayout`]) when the devices have the
/// queues for it already; they never get more channels for that alone. Otherwise the row
/// is only as long as the busiest device needs.
pub fn plan_queues(
    devices: &[String],
    groups: &[RxGroup],
    tx_loops: usize,
    queue_base: Option<u32>,
    owned_ports: &[u16],
) -> io::Result<(QueuePlan, TxLayout)> {
    let wanted = Wanted {
        receive: groups
            .iter()
            .fold(0, |queues: u32, group| queues.saturating_add(group.queues)),
        loops: u32::try_from(tx_loops).unwrap_or(u32::MAX),
        per_device: loops_per_device(tx_loops, devices.len()),
    };
    let mut cards = Cards::read(devices, owned_ports)?;
    let room = cards.room;
    let (base, transmit) = room
        .row(wanted, queue_base, &mut |q| cards.taken(q))?
        .ok_or_else(|| room.no_range(wanted.receive.saturating_add(wanted.per_device)))?;
    let plan = QueuePlan::new(groups.to_vec(), transmit, base).map_err(io::Error::other)?;
    let layout = plan
        .tx_layout(devices, tx_loops)
        .map_err(io::Error::other)?;
    Ok((plan, layout))
}

#[derive(Clone, Copy)]
struct Wanted {
    receive: u32,
    loops: u32,
    per_device: u32,
}

#[derive(Clone, Copy)]
struct Room {
    now: u32,
    present: u32,
    ceiling: u32,
}

impl Room {
    fn row(
        self,
        wanted: Wanted,
        pinned: Option<u32>,
        taken: &mut dyn FnMut(u32) -> io::Result<bool>,
    ) -> io::Result<Option<(u32, u32)>> {
        let short = wanted.receive.saturating_add(wanted.per_device);
        let long = wanted.receive.saturating_add(wanted.loops);
        if wanted.loops > wanted.per_device {
            let base = match pinned {
                Some(base) => {
                    let (from, to) = (base.saturating_add(short), base.saturating_add(long));
                    (to <= self.now && first_taken(from..to, taken)?.is_none()).then_some(base)
                }
                None => self.free_range(long, self.now, taken)?,
            };
            if let Some(base) = base {
                return Ok(Some((base, wanted.loops)));
            }
        }
        let base = match pinned {
            Some(base) => Some(base),
            None => self.free_range(short, self.ceiling, taken)?,
        };
        Ok(base.map(|base| (base, wanted.per_device)))
    }

    fn free_range(
        self,
        span: u32,
        end: u32,
        taken: &mut dyn FnMut(u32) -> io::Result<bool>,
    ) -> io::Result<Option<u32>> {
        let mut base: u32 = 0;
        while base.saturating_add(span) <= end {
            match first_taken(base..base.saturating_add(span), taken)? {
                Some(busy) => base = busy.saturating_add(1),
                None => {
                    tracing::debug!("xdp: queues {base}..{} are free", base.saturating_add(span));
                    return Ok(Some(base));
                }
            }
        }
        Ok(None)
    }

    fn no_range(self, span: u32) -> io::Error {
        let Self {
            present, ceiling, ..
        } = self;
        io::Error::other(format!(
            "no free range of {span} receive queues below the device ceiling of {ceiling} (it \
             currently has {present}). Stop another XDP consumer on this interface, or give \
             this one an explicit queue base inside a range you free up"
        ))
    }
}

fn first_taken(
    queues: Range<u32>,
    taken: &mut dyn FnMut(u32) -> io::Result<bool>,
) -> io::Result<Option<u32>> {
    for queue in queues {
        if taken(queue)? {
            return Ok(Some(queue));
        }
    }
    Ok(None)
}

struct Cards {
    users: Vec<QueueUsers>,
    room: Room,
    known: BTreeMap<u32, bool>,
}

impl Cards {
    fn read(devices: &[String], owned_ports: &[u16]) -> io::Result<Self> {
        let mut room = Room {
            now: u32::MAX,
            present: u32::MAX,
            ceiling: u32::MAX,
        };
        for name in devices {
            let (present, ceiling) = ethtool::receive_queue_budget(name)?;
            room.now = room.now.min(ethtool::get_channels(name)?.combined_count);
            room.present = room.present.min(present);
            room.ceiling = room.ceiling.min(ceiling);
        }
        Ok(Self {
            users: devices
                .iter()
                .map(|name| {
                    QueueUsers::read(&EthtoolNic, name, owned_ports)
                        .map_err(|e| io::Error::new(e.kind(), format!("{name}: {e}")))
                })
                .collect::<io::Result<_>>()?,
            room,
            known: BTreeMap::new(),
        })
    }

    fn taken(&mut self, queue: u32) -> io::Result<bool> {
        if queue >= self.room.present {
            return Ok(false);
        }
        if let Some(taken) = self.known.get(&queue) {
            return Ok(*taken);
        }
        let mut taken = false;
        for users in &self.users {
            if users.taken(&EthtoolNic, queue, &mut std::thread::sleep)? {
                taken = true;
                break;
            }
        }
        self.known.insert(queue, taken);
        Ok(taken)
    }
}
