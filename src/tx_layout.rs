
use std::{collections::BTreeSet, fmt, ops::Range};

/// The queue a transmit loop sends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxSlot {
    /// Which of [`TxLayout::devices`].
    pub device: usize,
    pub queue: u32,
}

/// Which queue of which device each transmit loop sends on.
///
/// The loops take the devices in turn (a bond's ports, or the one card), so a bond with at
/// least as many loops as ports sends on all of them. They take queue numbers none of the
/// other devices' loops has, as long as there are any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxLayout {
    devices: Vec<String>,
    slots: Vec<TxSlot>,
}

/// Why the transmit loops have nowhere to go.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TxLayoutError {
    #[error("no devices to assign transmit loops to")]
    NoDevices,
    #[error(
        "{device} has {room} free transmit queue(s) for the {wanted} transmit loop(s) it would \
         run; give the transmitter fewer CPUs, or the device more channels"
    )]
    NoRoom {
        device: String,
        wanted: usize,
        room: usize,
    },
}

pub(crate) const fn turn(i: usize, devices: usize) -> (usize, usize) {
    (i % devices, i / devices)
}

pub(crate) const fn loops_on(loops: usize, devices: usize, device: usize) -> usize {
    if devices == 0 {
        return 0;
    }
    loops.saturating_sub(device).div_ceil(devices)
}

/// How many of `loops` transmit loops the busiest of `devices` devices runs.
pub fn loops_per_device(loops: usize, devices: usize) -> u32 {
    u32::try_from(loops_on(loops, devices.max(1), 0)).unwrap_or(u32::MAX)
}

impl TxLayout {
    /// `loops` loops on the lowest queues of `devices` from queue `first` up, as far as each
    /// driver says its queues go. Whether anything else uses those queues is not asked.
    #[cfg(target_os = "linux")]
    pub fn on_devices(
        devices: Vec<String>,
        loops: usize,
        first: u32,
    ) -> Result<Self, TxLayoutError> {
        use crate::nic::{Channels, EthtoolNic, NicOps};
        let totals: Vec<_> = devices
            .iter()
            .map(|d| EthtoolNic.channels(d).ok().map(Channels::tx_total))
            .collect();
        Self::from_queue(devices, loops, first, &totals)
    }

    pub(crate) fn from_queue(
        devices: Vec<String>,
        loops: usize,
        first: u32,
        totals: &[Option<u32>],
    ) -> Result<Self, TxLayoutError> {
        let rooms: Vec<_> = (0..devices.len())
            .map(|d| match totals.get(d).copied().flatten() {
                Some(total) if total > 0 => first..total,
                _ => {
                    let needed = loops_on(loops, devices.len(), d);
                    first..first.saturating_add(u32::try_from(needed).unwrap_or(u32::MAX))
                }
            })
            .collect();
        Self::place(devices, loops, &rooms, |_, _| Ok(true))
    }

    pub(crate) fn place<E: From<TxLayoutError>>(
        devices: Vec<String>,
        loops: usize,
        rooms: &[Range<u32>],
        mut free: impl FnMut(usize, u32) -> Result<bool, E>,
    ) -> Result<Self, E> {
        if devices.is_empty() && loops > 0 {
            return Err(TxLayoutError::NoDevices.into());
        }
        let mut numbers: BTreeSet<u32> = BTreeSet::new();
        let mut taken: Vec<Vec<u32>> = Vec::with_capacity(devices.len());
        for (device, name) in devices.iter().enumerate() {
            let wanted = loops_on(loops, devices.len(), device);
            let mut queues = Vec::with_capacity(wanted);
            for shared in [false, true] {
                for queue in rooms.get(device).cloned().unwrap_or_default() {
                    if queues.len() == wanted {
                        break;
                    }
                    if numbers.contains(&queue) == shared && free(device, queue)? {
                        queues.push(queue);
                    }
                }
            }
            if queues.len() < wanted {
                return Err(TxLayoutError::NoRoom {
                    device: name.clone(),
                    wanted,
                    room: queues.len(),
                }
                .into());
            }
            queues.sort_unstable();
            numbers.extend(&queues);
            taken.push(queues);
        }
        let slots = (0..loops)
            .filter_map(|i| {
                let (device, nth) = turn(i, devices.len());
                let queue = *taken.get(device)?.get(nth)?;
                Some(TxSlot { device, queue })
            })
            .collect();
        Ok(Self { devices, slots })
    }

    /// The devices the loops are on, in the order they take turns.
    pub fn devices(&self) -> &[String] {
        &self.devices
    }

    /// Where each loop sends, by loop.
    pub fn slots(&self) -> &[TxSlot] {
        &self.slots
    }
}

/// `eth2 queues 4 5, eth3 queues 6 7`
impl fmt::Display for TxLayout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (device, name) in self.devices.iter().enumerate() {
            if device > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{name} queues")?;
            for slot in self.slots.iter().filter(|slot| slot.device == device) {
                write!(f, " {}", slot.queue)?;
            }
        }
        Ok(())
    }
}
