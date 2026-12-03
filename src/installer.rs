
use {
    crate::{
        error::{NO_INTERFACE, XdpError},
        nic::{Channels, InstalledRule, NicOps, RuleSpec},
        queue_users::{QueueUsers, held},
        setup::{internal, setup_err},
        tx_layout::{TxLayout, TxLayoutError},
    },
    std::{cmp::Reverse, collections::BTreeSet, io, net::Ipv4Addr, time::Duration},
};

pub(crate) trait RecordStore {
    fn put(&mut self, r: &InstalledRule) -> io::Result<()>;
    fn remove(&mut self, r: &InstalledRule) -> io::Result<()>;
    fn all(&self) -> io::Result<Vec<InstalledRule>>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EndpointPlan {
    pub name: &'static str,
    pub slot: u32,
    pub addrs: Vec<Ipv4Addr>,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Layout {
    Dedicated { queues: Vec<u32> },
    Shared { queues: u32 },
}

impl Layout {
    pub(crate) fn queues(&self) -> Vec<u32> {
        match self {
            Self::Dedicated { queues } => queues.clone(),
            Self::Shared { queues } => (0..*queues).collect(),
        }
    }
}

fn io_err(dev: &str, what: &str, e: &io::Error) -> XdpError {
    nic_err(dev, &format!("{what}: {e}"))
}

fn nic_err(dev: &str, reason: &dyn std::fmt::Display) -> XdpError {
    setup_err(
        dev,
        None,
        None,
        reason.to_string(),
        "check that the interface exists and the process has CAP_NET_ADMIN; nothing was changed",
    )
}

fn queue_users(nic: &dyn NicOps, dev: &str) -> Result<QueueUsers, XdpError> {
    QueueUsers::read(nic, dev, &[]).map_err(|e| nic_err(dev, &e))
}

pub(crate) fn plan(nic: &dyn NicOps, dev: &str, endpoints: usize) -> Result<Layout, XdpError> {
    plan_with(nic, dev, endpoints, &mut std::thread::sleep)
}

pub(crate) fn plan_with(
    nic: &dyn NicOps,
    dev: &str,
    endpoints: usize,
    sleep: &mut dyn FnMut(Duration),
) -> Result<Layout, XdpError> {
    let channels = nic
        .channels(dev)
        .map_err(|e| io_err(dev, "cannot read the channel count", &e))?;
    let queues = channels.rx_total();
    let ntuple = nic
        .supports_ntuple(dev)
        .map_err(|e| io_err(dev, "cannot read the ntuple feature", &e))?;
    if !ntuple {
        if queues == 0 {
            return Err(setup_err(
                dev,
                None,
                None,
                "the device has no receive queues",
                "use a device that exposes at least one receive queue",
            ));
        }
        return Ok(Layout::Shared { queues });
    }
    let users = queue_users(nic, dev)?;
    let rss = nic
        .rss_queues(dev)
        .map_err(|e| io_err(dev, "cannot read the RSS indirection table", &e))?;
    let mut candidates: Vec<u32> = (0..queues).collect();
    candidates.sort_by_key(|q| (rss.contains(q), Reverse(*q)));

    let mut chosen = Vec::with_capacity(endpoints);
    for q in candidates {
        if chosen.len() == endpoints {
            break;
        }
        if !users.taken(nic, q, sleep).map_err(|e| nic_err(dev, &e))? {
            chosen.push(q);
        }
    }
    if chosen.len() < endpoints {
        let missing = u32::try_from(endpoints - chosen.len()).unwrap_or(u32::MAX);
        let Channels {
            combined, rx_only, ..
        } = channels;
        let command = if rx_only == 0 {
            format!(
                "ethtool -L {dev} combined {}",
                combined.saturating_add(missing)
            )
        } else {
            format!("ethtool -L {dev} rx {}", rx_only.saturating_add(missing))
        };
        return Err(setup_err(
            dev,
            None,
            None,
            format!(
                "needs {endpoints} free receive queue(s) but only {} of {queues} are free \
                 ({combined} combined and {rx_only} rx-only channels; the others are used by \
                 steering rules, RSS contexts or AF_XDP sockets)",
                chosen.len()
            ),
            format!(
                "run `{command}` yourself (this endpoint setup never changes channel counts), or free \
                 queues by stopping their other users"
            ),
        ));
    }
    Ok(Layout::Dedicated { queues: chosen })
}

pub(crate) fn plan_tx(
    nic: &dyn NicOps,
    layouts: &[(String, Layout)],
    loops: usize,
) -> Result<TxLayout, XdpError> {
    plan_tx_with(nic, layouts, loops, &mut std::thread::sleep)
}

pub(crate) fn plan_tx_with(
    nic: &dyn NicOps,
    layouts: &[(String, Layout)],
    loops: usize,
    sleep: &mut dyn FnMut(Duration),
) -> Result<TxLayout, XdpError> {
    let mut names = Vec::with_capacity(layouts.len());
    let mut channels = Vec::with_capacity(layouts.len());
    let mut users = Vec::with_capacity(layouts.len());
    let mut receiving = Vec::with_capacity(layouts.len());
    for (dev, layout) in layouts {
        names.push(dev.clone());
        channels.push(
            nic.channels(dev)
                .map_err(|e| io_err(dev, "cannot read the channel count", &e))?,
        );
        users.push(queue_users(nic, dev)?);
        receiving.push(layout.queues().into_iter().collect::<BTreeSet<u32>>());
    }
    let rooms: Vec<_> = channels.iter().map(|c| 0..c.tx_total()).collect();
    let free = |d: usize, q: u32| -> Result<bool, PlanTxError> {
        let dev = &layouts[d].0;
        Ok(!receiving[d].contains(&q)
            && !users[d]
                .taken(nic, q, sleep)
                .map_err(|e| nic_err(dev, &e))?)
    };
    TxLayout::place(names, loops, &rooms, free).map_err(|e| match e {
        PlanTxError::Setup(e) => e,
        PlanTxError::Layout(TxLayoutError::NoRoom {
            device,
            wanted,
            room,
        }) => {
            let of = layouts.iter().position(|(dev, _)| *dev == device);
            no_tx_room(
                &device,
                of.and_then(|d| channels.get(d).copied()),
                wanted,
                room,
            )
        }
        PlanTxError::Layout(e) => internal(NO_INTERFACE, &e.to_string()),
    })
}

enum PlanTxError {
    Layout(TxLayoutError),
    Setup(XdpError),
}

impl From<TxLayoutError> for PlanTxError {
    fn from(e: TxLayoutError) -> Self {
        Self::Layout(e)
    }
}

impl From<XdpError> for PlanTxError {
    fn from(e: XdpError) -> Self {
        Self::Setup(e)
    }
}

fn no_tx_room(dev: &str, channels: Option<Channels>, wanted: usize, room: usize) -> XdpError {
    let Channels {
        combined, tx_only, ..
    } = channels.unwrap_or(Channels {
        combined: 0,
        rx_only: 0,
        tx_only: 0,
    });
    let missing = u32::try_from(wanted.saturating_sub(room)).unwrap_or(u32::MAX);
    let command = if tx_only == 0 {
        format!(
            "ethtool -L {dev} combined {}",
            combined.saturating_add(missing)
        )
    } else {
        format!("ethtool -L {dev} tx {}", tx_only.saturating_add(missing))
    };
    setup_err(
        dev,
        None,
        None,
        format!(
            "the transmit loops need {wanted} transmit queue(s) on {dev} that no endpoint \
             receives on, no steering rule points at and no AF_XDP socket holds; it has {room} \
             ({combined} combined and {tx_only} tx-only channels)"
        ),
        format!(
            "run `{command}` yourself (this endpoint setup never changes channel counts), \
             configure fewer transmit CPUs, or free queues by stopping their other users"
        ),
    )
}

fn label(r: &InstalledRule) -> String {
    format!("{}:{} (slot {})", r.spec.dst_ip, r.spec.dst_port, r.slot)
}

fn rule_err(r: &InstalledRule, what: &str, e: &io::Error) -> XdpError {
    setup_err(
        &r.device,
        None,
        Some(label(r).as_str()),
        format!("{what} at location {}: {e}", r.location),
        "the steering rule record is kept; restart the service to retry cleanup, or inspect with `ethtool -n`",
    )
}

fn remove_one(
    nic: &dyn NicOps,
    rec: &mut dyn RecordStore,
    r: &InstalledRule,
) -> Result<bool, XdpError> {
    let current = nic
        .rules(&r.device)
        .map_err(|e| rule_err(r, "cannot read the rules", &e))?;
    let mut deleted = false;
    let ours = current
        .iter()
        .any(|c| c.location == r.location && c.as_ours().as_ref() == Some(&r.spec));
    if ours {
        match nic.delete_rule(&r.device, r.location) {
            Ok(()) => deleted = true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(rule_err(r, "cannot delete the rule", &e)),
        }
    }
    rec.remove(r)
        .map_err(|e| rule_err(r, "cannot update the record", &e))?;
    Ok(deleted)
}

pub(crate) fn install(
    nic: &dyn NicOps,
    rec: &mut dyn RecordStore,
    devices: &[(String, u32)],
    layouts: &[Layout],
    eps: &[EndpointPlan],
) -> Result<Vec<InstalledRule>, XdpError> {
    if devices.len() != layouts.len() {
        return Err(internal(
            first_device(devices),
            &format!("{} devices but {} layouts", devices.len(), layouts.len()),
        ));
    }
    let mut done: Vec<InstalledRule> = Vec::new();
    let result = install_all(nic, rec, devices, layouts, eps, &mut done);
    if let Err(e) = result {
        let mut failures = Vec::new();
        for r in done.iter().rev() {
            if let Err(re) = remove_one(nic, rec, r) {
                failures.push(re.to_string());
            }
        }
        return Err(crate::setup::with_rollback_errors(
            e,
            first_device(devices),
            &failures,
        ));
    }
    Ok(done)
}

fn first_device(devices: &[(String, u32)]) -> &str {
    devices.first().map_or(NO_INTERFACE, |d| d.0.as_str())
}

fn install_all(
    nic: &dyn NicOps,
    rec: &mut dyn RecordStore,
    devices: &[(String, u32)],
    layouts: &[Layout],
    eps: &[EndpointPlan],
    done: &mut Vec<InstalledRule>,
) -> Result<(), XdpError> {
    for ((dev, ifindex), layout) in devices.iter().zip(layouts) {
        let Layout::Dedicated { queues } = layout else {
            continue;
        };
        for ep in eps {
            let queue = usize::try_from(ep.slot)
                .ok()
                .and_then(|s| queues.get(s))
                .copied();
            let Some(queue) = queue else {
                return Err(internal(
                    dev,
                    &format!("no queue planned for slot {} of {}", ep.slot, ep.name),
                ));
            };
            for addr in &ep.addrs {
                let spec = RuleSpec {
                    dst_ip: *addr,
                    dst_port: ep.port,
                    queue,
                };
                let tag = format!("{addr}:{} (slot {})", ep.port, ep.slot);
                let location = nic.free_location(dev).map_err(|e| {
                    setup_err(
                        dev,
                        None,
                        Some(tag.as_str()),
                        format!("cannot find a free rule location: {e}"),
                        "free a steering rule slot or check the NIC",
                    )
                })?;
                let rule = InstalledRule {
                    device: dev.clone(),
                    ifindex: *ifindex,
                    location,
                    slot: ep.slot,
                    spec,
                };
                rec.put(&rule)
                    .map_err(|e| rule_err(&rule, "cannot record the rule", &e))?;
                if let Err(e) = nic.insert_rule_at(dev, location, &rule.spec) {
                    let mut reason =
                        format!("cannot insert steering rule at location {location}: {e}");
                    if let Err(re) = rec.remove(&rule) {
                        reason.push_str(&format!("; dropping its record entry also failed: {re}"));
                    }
                    return Err(setup_err(
                        dev,
                        None,
                        Some(tag.as_str()),
                        reason,
                        "free the location or check that the rule table has room; if the error names a driver failure, check `ethtool -k <dev>` for ntuple support",
                    ));
                }
                done.push(rule);
            }
        }
    }
    Ok(())
}

pub(crate) fn uninstall(
    nic: &dyn NicOps,
    rec: &mut dyn RecordStore,
    rules: &[InstalledRule],
) -> Result<(), XdpError> {
    let mut first = None;
    for r in rules {
        if let Err(e) = remove_one(nic, rec, r) {
            first.get_or_insert(e);
        }
    }
    first.map_or(Ok(()), Err)
}

pub(crate) fn reap(nic: &dyn NicOps, rec: &mut dyn RecordStore) -> Result<usize, XdpError> {
    let entries = rec.all().map_err(|e| {
        setup_err(
            NO_INTERFACE,
            None,
            None,
            format!("cannot read the steering record: {e}"),
            "check the record directory",
        )
    })?;
    let mut deleted = 0usize;
    for r in &entries {
        if remove_one(nic, rec, r)? {
            deleted += 1;
        }
    }
    Ok(deleted)
}

pub(crate) fn verify(nic: &dyn NicOps, rules: &[InstalledRule]) -> Result<(), XdpError> {
    verify_classified(nic, rules).map_err(|e| match e {
        RuleCheck::Unreadable { device, error } => {
            io_err(&device, "cannot re-read the steering rules", &error)
        }
        RuleCheck::Breach(e) => e,
    })
}

#[derive(Debug)]
pub(crate) enum RuleCheck {
    Unreadable { device: String, error: io::Error },
    Breach(XdpError),
}

pub(crate) fn verify_classified(
    nic: &dyn NicOps,
    rules: &[InstalledRule],
) -> Result<(), RuleCheck> {
    let devices: BTreeSet<&str> = rules.iter().map(|r| r.device.as_str()).collect();
    for dev in devices {
        let current = nic.rules(dev).map_err(|error| RuleCheck::Unreadable {
            device: dev.to_string(),
            error,
        })?;
        let mine: Vec<&InstalledRule> = rules.iter().filter(|r| r.device == dev).collect();
        for r in &mine {
            let found = current
                .iter()
                .any(|c| c.location == r.location && c.as_ours().as_ref() == Some(&r.spec));
            if !found {
                return Err(RuleCheck::Breach(setup_err(
                    dev,
                    None,
                    Some(label(r).as_str()),
                    format!(
                        "steering rule at location {} is missing or changed",
                        r.location
                    ),
                    "another tool changed the NIC rules; stop it and restart the service",
                )));
            }
        }
        let our_locations: BTreeSet<u32> = mine.iter().map(|r| r.location).collect();
        let our_queues: BTreeSet<u32> = mine.iter().map(|r| r.spec.queue).collect();
        for c in current
            .iter()
            .filter(|c| !our_locations.contains(&c.location))
        {
            if let Some(q) = c.queues().into_iter().find(|q| our_queues.contains(q)) {
                let r = mine
                    .iter()
                    .find(|r| r.spec.queue == q)
                    .copied()
                    .unwrap_or(mine[0]);
                return Err(RuleCheck::Breach(setup_err(
                    dev,
                    None,
                    Some(label(r).as_str()),
                    format!(
                        "queue {q} is also used by the foreign rule at location {}",
                        c.location
                    ),
                    "stop the other user of the queue and restart the service",
                )));
            }
        }
    }
    Ok(())
}

pub(crate) fn queues_unbound(nic: &dyn NicOps, rules: &[InstalledRule]) -> Result<(), XdpError> {
    queues_unbound_with(nic, rules, &mut std::thread::sleep)
}

pub(crate) fn queues_unbound_with(
    nic: &dyn NicOps,
    rules: &[InstalledRule],
    sleep: &mut dyn FnMut(Duration),
) -> Result<(), XdpError> {
    let pairs: BTreeSet<(&str, u32)> = rules
        .iter()
        .map(|r| (r.device.as_str(), r.spec.queue))
        .collect();
    for (dev, q) in pairs {
        if held(nic, dev, q, sleep).map_err(|e| nic_err(dev, &e))? {
            let r = rules.iter().find(|r| r.device == dev && r.spec.queue == q);
            return Err(setup_err(
                dev,
                None,
                r.map(label).as_deref(),
                format!("an AF_XDP socket is already bound to queue {q}"),
                "stop the other XDP user and restart the service",
            ));
        }
    }
    Ok(())
}
