
use std::{fs, io};

pub fn slaves(interface: &str) -> io::Result<Option<Vec<String>>> {
    crate::slaves::SysfsRoot::system().slaves(interface)
}

pub fn physical_devices(interface: &str) -> io::Result<Vec<String>> {
    ports(interface).map_err(|e| match e {
        PortsError::Read(e) => e,
        PortsError::Unusable(Unusable::Mode(_)) => io::Error::other(format!(
            "bond {interface} is not in 802.3ad mode; refusing to bind"
        )),
        PortsError::Unusable(Unusable::NoSlaves) => {
            io::Error::other(format!("bond {interface} has no slaves"))
        }
    })
}

pub(crate) fn ports(interface: &str) -> Result<Vec<String>, PortsError> {
    let Some(slaves) = slaves(interface).map_err(PortsError::Read)? else {
        return Ok(vec![interface.to_string()]);
    };
    let mode = mode(interface).map_err(PortsError::Read)?;
    usable(&mode, &slaves).map_err(PortsError::Unusable)?;
    Ok(slaves)
}

#[derive(Debug)]
pub(crate) enum PortsError {
    Read(io::Error),
    Unusable(Unusable),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Unusable {
    Mode(String),
    NoSlaves,
}

pub(crate) fn usable(mode: &str, slaves: &[String]) -> Result<(), Unusable> {
    if mode != "802.3ad" {
        return Err(Unusable::Mode(mode.to_string()));
    }
    if slaves.is_empty() {
        return Err(Unusable::NoSlaves);
    }
    Ok(())
}

pub(crate) const fn spare_ports(devices: usize) -> bool {
    devices > 1
}

pub(crate) fn with_ports(master: u32, ports: impl IntoIterator<Item = u32>) -> Vec<u32> {
    let mut all = vec![master];
    all.extend(ports.into_iter().filter(|i| *i != master));
    all
}

pub fn mode(master: &str) -> io::Result<String> {
    let raw = fs::read_to_string(format!("/sys/class/net/{master}/bonding/mode"))?;
    Ok(raw.split_whitespace().next().unwrap_or_default().to_string())
}

pub fn physical_device(interface: &str) -> String {
    slaves(interface)
        .ok()
        .flatten()
        .and_then(|slaves| slaves.into_iter().next())
        .unwrap_or_else(|| interface.to_string())
}
