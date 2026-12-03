//! Undoing what XDP configured on an interface, once the processes that configured it
//! are gone.
//!
//! What a run leaves behind, and what becomes of it here:
//! - flow-steering rules and a grown combined channel count outlive the process. Rules
//!   that match on the destination port alone are removed for the ports asked for; the
//!   channel count is put back to what the run recorded before it first grew it.
//! - a dispatcher shared through chain loading stays on the hook on purpose: the members
//!   of ours whose owner is gone are taken out of it, and it is detached once none stay.
//!   A program attached alone goes with its process, except on a kernel without XDP
//!   links (before 5.9), where it is detached here like a chain. A program that is not
//!   ours is never touched.
//! - a context records every steering rule it installs; the rules recorded by one that
//!   is gone are removed with its record, for whichever ports they steer.
//! - the records under `/sys/fs/bpf/xdp` that describe what is gone.
//!
//! An interface a running process of ours still uses is refused before anything is
//! changed, and so is one whose hook carries a program this process cannot tell the
//! owner of. A process that only transmits leaves no record, and the kernel refuses to
//! take away a queue one of its sockets is bound to. Idempotent: run twice, the second
//! run finds nothing to do.

use {
    crate::{
        bond, bpf_sys,
        cleanup::{self, CleanupFailure, Detached, ReapedRecord},
        context::take_bpffs_lock_if_usable,
        device::NetworkDevice,
        dispatcher::{self, BPFFS_XDP_DIR, BpffsLock, Incumbent, MarkerState},
        ethtool::{self, SteeringRule},
        netlink,
        pace::{self, Pace},
        privileges::{self, Capability, CapsHashSet, Operation},
        record,
    },
    std::{error::Error, io, os::fd::AsFd, path::Path},
};

/// Which destination-port steering rules a reset removes. Rules of any other shape are
/// never touched, and `rx-ntuple-filter` stays enabled: turning it off is a device-wide
/// change that may predate XDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ports<'a> {
    /// Rules for these ports: the application's own.
    Only(&'a [u16]),
    /// Every rule of that shape on the interface, a co-tenant's included: the shape is the
    /// obvious way to steer a port, so it cannot tell whose a rule is. Right only when
    /// nothing else on the machine steers traffic.
    Every,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResetOptions<'a> {
    pub ports: Ports<'a>,
    /// The combined channel count to set. `None` puts back the count recorded before XDP
    /// first grew it, and leaves the count alone when nothing recorded one: a guess would
    /// be a change, not a revert.
    pub combined: Option<u32>,
}

/// What a reset did to one physical device of the interface.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceReset {
    pub device: String,
    pub ifindex: u32,
    /// Members of ours whose owner was gone, taken out of the chain on the hook.
    pub members: Vec<u32>,
    /// The program of ours taken off the hook: a dispatcher none of whose members stayed,
    /// or a program attached alone whose owner was gone.
    pub detached: Option<Detached>,
    /// The program still on the hook afterwards: one that is not ours, or a chain that
    /// keeps somebody else's members.
    pub kept: Option<u32>,
    /// Records of members of ours whose owner was gone and that were in no chain.
    pub markers: Vec<u32>,
    /// What else was removed from the bpf filesystem: pins of dispatchers no longer on the
    /// hook and the channel record, by path.
    pub state: Vec<String>,
    /// The steering rules removed.
    pub rules: Vec<SteeringRule>,
    /// What became of the channel count; `None` when it could not be read.
    pub channels: Option<ChannelReset>,
}

/// What a reset did with a device's combined channel count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelReset {
    /// Set from `from` to `to`: the count asked for or, with `recorded`, the one a run
    /// recorded before it grew it.
    Set { from: u32, to: u32, recorded: bool },
    /// Already at the count asked for or recorded.
    Already { count: u32, recorded: bool },
    /// Nothing asked for and nothing recorded: left at `count`.
    Unrecorded { count: u32 },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResetReport {
    pub devices: Vec<DeviceReset>,
    /// The records of contexts that are gone and steered traffic on the interface,
    /// removed with the rules they name.
    pub records: Vec<ReapedRecord>,
    /// Steps that failed. Every other step was still carried out, and running the reset
    /// again retries what is left.
    pub failures: Vec<CleanupFailure>,
}

impl ResetReport {
    pub const fn complete(&self) -> bool {
        self.failures.is_empty()
    }
}

/// Who holds a device the reset refuses to touch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holder {
    /// A running process of ours.
    Ours,
    /// A program of ours that records no owner (a build from before programs attached
    /// alone recorded one), so whether its process still runs cannot be told.
    Unrecorded,
    /// A program is on the hook, and this process cannot tell whose: neither a record of
    /// ours nor the program's name is readable to it.
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InUse {
    pub device: String,
    /// The program on the hook, or the member a live process of ours claims.
    pub prog_id: u32,
    pub holder: Holder,
}

#[derive(Debug, thiserror::Error)]
pub enum ResetError {
    /// The interface is in use, or may be. Nothing was changed.
    #[error("{}", in_use_text(.0))]
    InUse(Vec<InUse>),
    /// The process lacks capabilities this reset needs. Nothing was changed.
    #[error(
        "the reset needs {} and the process lacks {}. It has to {}",
        privileges::names(needs),
        privileges::names(missing),
        tasks.join(", and ")
    )]
    MissingCapabilities {
        needs: Vec<Capability>,
        missing: Vec<Capability>,
        /// What the reset has to do, in the order it would do it.
        tasks: Vec<String>,
    },
    /// The interface could not be looked at, or its state could not be locked. Nothing was
    /// changed.
    #[error("{0}")]
    Unavailable(String),
}

fn in_use_text(found: &[InUse]) -> String {
    found
        .iter()
        .map(|u| {
            let (dev, id) = (&u.device, u.prog_id);
            match u.holder {
                Holder::Ours => format!(
                    "{dev}: a running process of ours uses it (XDP program id {id}). Stop it and \
                     run the reset again"
                ),
                Holder::Unrecorded => format!(
                    "{dev}: XDP program id {id} is ours, from a build that does not record whether \
                     its process still runs. Stop that process and run the reset again; if none \
                     runs, `ip link set dev {dev} xdp off` removes the program"
                ),
                Holder::Unknown => format!(
                    "{dev}: XDP program id {id} is on the hook and this process cannot tell whose \
                     it is (that needs CAP_SYS_ADMIN, or a readable {BPFFS_XDP_DIR}). Run the \
                     reset as root, or stop the process that installed it and run the reset again"
                ),
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Undoes what XDP configured on `interface` (every slave of a bond), refusing before it
/// changes anything when the interface is in use or the process lacks what the reset
/// needs ([`Operation::Reset`] at most).
///
/// Takes the bpffs lock and blocks: do not call while holding it or while setting up a
/// context.
pub fn reset_interface(
    interface: &str,
    options: &ResetOptions<'_>,
) -> Result<ResetReport, ResetError> {
    let names = bond::physical_devices(interface).map_err(|e| {
        ResetError::Unavailable(format!("the devices behind {interface} cannot be read: {e}"))
    })?;
    let devices = names
        .iter()
        .map(|name| {
            NetworkDevice::new(name).map_err(|e| ResetError::Unavailable(format!("{name}: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let lock = take_bpffs_lock_if_usable(interface, "run the reset again")
        .map_err(|e| ResetError::Unavailable(e.to_string()))?;

    let mut in_use = Vec::new();
    let mut needs = CapsHashSet::from([Capability::CAP_NET_ADMIN]);
    let mut tasks = vec![format!(
        "change the steering rules and channel count of {}",
        names.join(", ")
    )];
    let mut gone = Vec::with_capacity(devices.len());
    for dev in &devices {
        match survey(dev).map_err(|e| ResetError::Unavailable(format!("{}: {e}", dev.name())))? {
            Survey::InUse(found) => in_use.push(found),
            Survey::Clear(found) => {
                if let Some(task) = found.task(dev.name()) {
                    needs.extend(Operation::Reset.needs());
                    tasks.push(task);
                }
                gone.push(found);
            }
        }
    }
    if !in_use.is_empty() {
        return Err(ResetError::InUse(in_use));
    }
    let dead_owners = match &lock {
        Some(lock) => record::any_dead_owner(Path::new(BPFFS_XDP_DIR), lock)
            .map_err(|e| ResetError::Unavailable(e.to_string()))?,
        None => false,
    };
    if dead_owners {
        needs.extend(Operation::Reset.needs());
        tasks.push(format!(
            "remove the steering rules that XDP contexts which are gone recorded for {}",
            names.join(", ")
        ));
    }
    let missing = privileges::missing(&needs)
        .map_err(|e| ResetError::Unavailable(privileges::unreadable(&e)))?;
    if !missing.is_empty() {
        return Err(ResetError::MissingCapabilities {
            needs: privileges::ordered(needs),
            missing,
            tasks,
        });
    }

    let ports = match options.ports {
        Ports::Only(ports) => Some(ports),
        Ports::Every => None,
    };
    let mut pace = Pace::for_bond(
        interface,
        names.clone(),
        pace::needed(names.len() > 1, true, names.len()),
    );
    let mut report = ResetReport::default();
    if let Some(lock) = &lock {
        let ifindexes: Vec<u32> = devices.iter().map(NetworkDevice::if_index).collect();
        cleanup::reap_dead_records(
            lock,
            Some(&ifindexes),
            &mut report.records,
            &mut report.failures,
        );
    }
    let mut recorded = Vec::with_capacity(devices.len());
    for (dev, gone) in devices.iter().zip(&gone) {
        let (out, record) = reset_device(
            dev,
            gone,
            lock.as_ref(),
            ports,
            &mut pace,
            &mut report.failures,
        );
        report.devices.push(out);
        recorded.push(record);
    }
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let resized: Result<(), std::convert::Infallible> = pace.each(&refs, "resize", |d| {
        match channels(&names[d], options.combined, recorded[d]) {
            Ok(done) => report.devices[d].channels = Some(done),
            Err(e) => report.failures.push(failure(
                "reset_channels",
                &devices[d],
                e.to_string(),
                format!(
                    "`ethtool -l {name}` shows the counts and `ethtool -L {name} combined <n>` \
                     sets one; or run the reset again",
                    name = devices[d].name()
                ),
            )),
        }
        Ok(())
    });
    let Ok(()) = resized;
    Ok(report)
}

enum Survey {
    InUse(InUse),
    Clear(Gone),
}

#[derive(Debug, Default)]
struct Gone {
    members: Vec<u32>,
    exclusive: Option<u32>,
}

impl Gone {
    fn task(&self, device: &str) -> Option<String> {
        match (self.members.as_slice(), self.exclusive) {
            ([], None) => None,
            ([], Some(id)) => Some(format!(
                "detach XDP program id {id}, which a process of ours that is gone left on {device}"
            )),
            (members, _) => Some(format!(
                "take the members of ours whose owner is gone ({}) out of the XDP dispatcher on \
                 {device}",
                members
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }
}

fn survey(dev: &NetworkDevice) -> Result<Survey, Box<dyn Error>> {
    let if_index = dev.if_index();
    let in_use = |prog_id, holder| {
        Survey::InUse(InUse {
            device: dev.name().to_string(),
            prog_id,
            holder,
        })
    };
    if let Some(id) = dispatcher::live_member(if_index) {
        return Ok(in_use(id, Holder::Ours));
    }
    let members = || -> Result<Survey, Box<dyn Error>> {
        Ok(Survey::Clear(Gone {
            members: dispatcher::dead_members_on_hook(if_index)?,
            exclusive: None,
        }))
    };
    match dispatcher::classify(dev)? {
        Incumbent::Free | Incumbent::OurLeftover(_) | Incumbent::ForeignDispatcher(_) => members(),
        Incumbent::LiveSibling(attachment) => Ok(in_use(attachment.prog_id, Holder::Ours)),
        Incumbent::LiveExclusive(prog_id) => Ok(in_use(prog_id, Holder::Ours)),
        Incumbent::Opaque(prog_id) => Ok(match program_name(prog_id) {
            Some(name) if dispatcher::is_our_member(&name) => {
                match dispatcher::member_marker(if_index, prog_id) {
                    MarkerState::Dead => Survey::Clear(Gone {
                        exclusive: Some(prog_id),
                        ..Gone::default()
                    }),
                    MarkerState::Missing => in_use(prog_id, Holder::Unrecorded),
                    MarkerState::Live => in_use(prog_id, Holder::Ours),
                }
            }
            Some(_) => members()?,
            None => in_use(prog_id, Holder::Unknown),
        }),
        Incumbent::Unreadable(prog_id) => Ok(in_use(prog_id, Holder::Unknown)),
    }
}

fn program_name(prog_id: u32) -> Option<String> {
    let fd = bpf_sys::prog_fd_by_id(prog_id).ok()?;
    bpf_sys::prog_info(fd.as_fd()).ok().map(|info| info.name)
}

fn reset_device(
    dev: &NetworkDevice,
    gone: &Gone,
    lock: Option<&BpffsLock>,
    ports: Option<&[u16]>,
    pace: &mut Pace,
    failures: &mut Vec<CleanupFailure>,
) -> (DeviceReset, Option<u32>) {
    let if_index = dev.if_index();
    let mut out = DeviceReset {
        device: dev.name().to_string(),
        ifindex: if_index,
        ..DeviceReset::default()
    };
    let recorded = ethtool::pre_change_combined(if_index);
    let detach_remedy = || {
        format!(
            "if nothing else uses XDP on {name}, detach it (`ip link set dev {name} xdp off`); \
             otherwise run the reset again",
            name = dev.name()
        )
    };
    if let Some(lock) = lock {
        if let Some(prog_id) = gone.exclusive {
            match dispatcher::remove_dead_exclusive(dev, prog_id, lock, pace) {
                Ok(Some(drv)) => out.detached = Some(Detached { prog_id, drv }),
                Ok(None) => {}
                Err(e) => failures.push(failure("detach", dev, e.to_string(), detach_remedy())),
            }
        }
        match dispatcher::reap_dead_members_on(if_index, lock, pace) {
            Ok(Some(reaped)) => {
                out.members = reaped.members;
                if let Some((prog_id, drv)) = reaped.detached {
                    out.detached = Some(Detached { prog_id, drv });
                }
                out.markers = reaped.markers;
            }
            Ok(None) => {}
            Err(e) => failures.push(failure(
                "remove_dead_members",
                dev,
                e.to_string(),
                detach_remedy(),
            )),
        }
        match dispatcher::remove_unused_state(if_index, lock) {
            Ok(removed) => out.state.extend(removed),
            Err(e) => failures.push(failure(
                "remove_records",
                dev,
                e.to_string(),
                "run the reset again".into(),
            )),
        }
    }
    match ethtool::clear_udp_steering(dev.name(), ports) {
        Ok(rules) => out.rules = rules,
        Err(e) => failures.push(failure(
            "remove_steering_rules",
            dev,
            e.to_string(),
            format!(
                "`ethtool -n {name}` lists the rules and `ethtool -N {name} delete <id>` removes \
                 one; or run the reset again",
                name = dev.name()
            ),
        )),
    }
    out.kept = netlink::xdp_attachment(if_index)
        .ok()
        .flatten()
        .map(|a| a.prog_id);
    (out, recorded)
}

fn channels(name: &str, asked: Option<u32>, recorded: Option<u32>) -> io::Result<ChannelReset> {
    let plan = channel_plan(ethtool::get_channels(name)?.combined_count, asked, recorded);
    if let ChannelReset::Set { to, .. } = plan {
        ethtool::set_combined(name, to)?;
    }
    Ok(plan)
}

const fn channel_plan(count: u32, asked: Option<u32>, recorded: Option<u32>) -> ChannelReset {
    let (want, recorded) = match (asked, recorded) {
        (Some(want), _) => (want, false),
        (None, Some(want)) => (want, true),
        (None, None) => return ChannelReset::Unrecorded { count },
    };
    if want == count {
        ChannelReset::Already { count, recorded }
    } else {
        ChannelReset::Set {
            from: count,
            to: want,
            recorded,
        }
    }
}

fn failure(
    operation: &'static str,
    dev: &NetworkDevice,
    error: String,
    remedy: String,
) -> CleanupFailure {
    CleanupFailure {
        operation,
        path: None,
        ifindex: Some(dev.if_index()),
        device: Some(dev.name().to_string()),
        error,
        remedy,
    }
}
