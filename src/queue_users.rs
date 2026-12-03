
use {
    crate::nic::{NicOps, NicRule},
    std::{collections::BTreeSet, io, time::Duration},
};

pub(crate) const BUSY_RETRY: Duration = Duration::from_millis(200);
pub(crate) const BUSY_STEP: Duration = Duration::from_millis(10);

pub(crate) struct QueueUsers {
    dev: String,
    claimed: BTreeSet<u32>,
}

impl QueueUsers {
    pub(crate) fn read(nic: &dyn NicOps, dev: &str, own_ports: &[u16]) -> io::Result<Self> {
        let ntuple = nic.supports_ntuple(dev).map_err(|e| {
            io::Error::new(e.kind(), format!("cannot read the ntuple feature: {e}"))
        })?;
        let rules = if ntuple {
            nic.rules(dev).map_err(|e| {
                io::Error::new(e.kind(), format!("cannot read the steering rules: {e}"))
            })?
        } else {
            Vec::new()
        };
        Ok(Self {
            dev: dev.to_string(),
            claimed: claimed(&rules, own_ports),
        })
    }

    pub(crate) fn taken(
        &self,
        nic: &dyn NicOps,
        queue: u32,
        sleep: &mut dyn FnMut(Duration),
    ) -> io::Result<bool> {
        Ok(self.claimed.contains(&queue) || held(nic, &self.dev, queue, sleep)?)
    }
}

fn claimed(rules: &[NicRule], own_ports: &[u16]) -> BTreeSet<u32> {
    rules
        .iter()
        .filter(|rule| {
            !rule
                .steering_port()
                .is_some_and(|port| own_ports.contains(&port))
        })
        .flat_map(NicRule::queues)
        .collect()
}

pub(crate) fn held(
    nic: &dyn NicOps,
    dev: &str,
    queue: u32,
    sleep: &mut dyn FnMut(Duration),
) -> io::Result<bool> {
    let retries = BUSY_RETRY.as_millis() / BUSY_STEP.as_millis();
    let probe = || {
        nic.queue_has_xsk(dev, queue)
            .map_err(|e| io::Error::new(e.kind(), format!("cannot probe queue {queue}: {e}")))
    };
    let mut bound = probe()?;
    let mut tries = 0;
    while bound && tries < retries {
        sleep(BUSY_STEP);
        tries += 1;
        bound = probe()?;
    }
    Ok(bound)
}
