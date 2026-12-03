#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::error::{NO_INTERFACE, XdpError};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReapedRecord {
    pub path: String,
    /// Rules deleted; entries already gone or changed are only dropped.
    pub rule_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReapedMembers {
    pub ifindex: u32,
    /// `None` when the interface is gone.
    pub device: Option<String>,
    pub member_ids: Vec<u32>,
    /// Presence markers only: members in no attached chain, or on an interface that is gone.
    pub marker_ids: Vec<u32>,
    pub detached: Option<Detached>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Detached {
    pub prog_id: u32,
    /// Driver mode; else generic (skb).
    pub drv: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CleanupFailure {
    pub operation: &'static str,
    pub path: Option<String>,
    pub ifindex: Option<u32>,
    pub device: Option<String>,
    pub error: String,
    pub remedy: String,
}

impl CleanupFailure {
    pub(crate) fn from_error(operation: &'static str, path: Option<String>, e: XdpError) -> Self {
        match e {
            XdpError::Setup {
                interface,
                device,
                endpoint,
                reason,
                remedy,
            } => Self {
                operation,
                path,
                ifindex: None,
                device: device.or_else(|| (interface != NO_INTERFACE).then_some(interface)),
                error: match endpoint {
                    Some(ep) => format!("{ep}: {reason}"),
                    None => reason,
                },
                remedy,
            },
            other => Self {
                operation,
                path,
                ifindex: None,
                device: None,
                error: other.to_string(),
                remedy: RETRY.into(),
            },
        }
    }
}

/// Members with no presence marker: the owner is unknown, so they are left alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnmarkedMembers {
    pub ifindex: u32,
    pub device: Option<String>,
    pub member_ids: Vec<u32>,
}

/// Attached program with no pin directory in this bpffs; never touched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnattributedProgram {
    pub ifindex: u32,
    pub device: Option<String>,
    pub prog_id: u32,
    pub drv: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CleanupReport {
    pub records: Vec<ReapedRecord>,
    pub members: Vec<ReapedMembers>,
    pub failures: Vec<CleanupFailure>,
    pub unmarked: Vec<UnmarkedMembers>,
    pub unattributed: Vec<UnattributedProgram>,
    /// Read-only checks that could not be made.
    pub unchecked: Vec<CleanupFailure>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanupOutcome {
    Clean,
    /// Wins over `Unverified`.
    Failed,
    /// Something could not be attributed: needs a human.
    Unverified,
}

impl CleanupReport {
    /// Pin directories of a detached dispatcher are not examined.
    pub fn nothing_removable(&self) -> bool {
        self.records.is_empty()
            && self.members.is_empty()
            && self.failures.is_empty()
            && self.unverified_count() == 0
    }

    pub const fn complete(&self) -> bool {
        self.failures.is_empty()
    }

    pub fn unverified_count(&self) -> usize {
        self.unmarked
            .iter()
            .map(|m| m.member_ids.len())
            .sum::<usize>()
            + self.unattributed.len()
            + self.unchecked.len()
    }

    pub fn outcome(&self) -> CleanupOutcome {
        if !self.failures.is_empty() {
            CleanupOutcome::Failed
        } else if self.unverified_count() > 0 {
            CleanupOutcome::Unverified
        } else {
            CleanupOutcome::Clean
        }
    }

    pub fn rule_count(&self) -> usize {
        self.records.iter().map(|r| r.rule_count).sum()
    }

    pub fn member_count(&self) -> usize {
        self.members.iter().map(|m| m.member_ids.len()).sum()
    }

    pub fn marker_count(&self) -> usize {
        self.members.iter().map(|m| m.marker_ids.len()).sum()
    }
}

#[cfg(target_os = "linux")]
pub(crate) use linux::reap_dead_records;

const RETRY: &str =
    "run the cleanup again; what is left is retried there and at the next XDP start";
/// Removes leftovers of every dead process using this library; `Err` only when nothing could be looked at.
/// Takes the bpffs lock and blocks: do not call while holding it or while setting up a context.
pub fn reap_dead_leftovers() -> Result<CleanupReport, XdpError> {
    #[cfg(target_os = "linux")]
    {
        linux::run()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(XdpError::Unsupported)
    }
}

type ScanResult<T> = Result<Vec<T>, Box<dyn std::error::Error>>;

fn unchecked(
    operation: &'static str,
    path: Option<&str>,
    e: &dyn std::error::Error,
) -> CleanupFailure {
    CleanupFailure {
        operation,
        path: path.map(str::to_string),
        ifindex: None,
        device: None,
        error: e.to_string(),
        remedy: RETRY.into(),
    }
}

fn add_unmarked(
    report: &mut CleanupReport,
    scan: ScanResult<(u32, Vec<u32>)>,
    name: impl Fn(u32) -> Option<String>,
) {
    match scan {
        Ok(found) => {
            report.unmarked.extend(
                found
                    .into_iter()
                    .map(|(ifindex, member_ids)| UnmarkedMembers {
                        ifindex,
                        device: name(ifindex),
                        member_ids,
                    }),
            )
        }
        Err(e) => report.unchecked.push(unchecked(
            "list_chain_members",
            Some(crate::BPFFS_XDP_DIR),
            e.as_ref(),
        )),
    }
}

fn add_unattributed(
    report: &mut CleanupReport,
    scan: ScanResult<(u32, u32, bool)>,
    name: impl Fn(u32) -> Option<String>,
) {
    match scan {
        Ok(found) => {
            report
                .unattributed
                .extend(
                    found
                        .into_iter()
                        .map(|(ifindex, prog_id, drv)| UnattributedProgram {
                            ifindex,
                            device: name(ifindex),
                            prog_id,
                            drv,
                        }),
                )
        }
        Err(e) => report
            .unchecked
            .push(unchecked("list_attached_programs", None, e.as_ref())),
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use {
        super::*,
        crate::{
            context::take_bpffs_lock,
            installer::RecordStore,
            nic::EthtoolNic,
            privileges::{self, Operation},
            record,
            setup::{self, setup_err},
            device::NetworkDevice,
            dispatcher::{self, BPFFS_XDP_DIR, BpffsLock},
        },
        std::{io, path::Path},
    };

    const BPFFS: &std::ffi::CStr =
        match std::ffi::CStr::from_bytes_with_nul(concat!(crate::bpffs_mount!(), "\0").as_bytes()) {
            Ok(path) => path,
            Err(_) => panic!("the bpffs mount path is one C string"),
        };
    fn access() -> String {
        format!(
            "run the cleanup as root (or with {}) in the mount namespace the dead process ran in, \
             where its bpf filesystem is mounted at {}",
            privileges::names(&privileges::ordered(Operation::Cleanup.needs())),
            crate::BPFFS_MOUNT
        )
    }
    const MEMBER_REMEDY: &str = "if nothing else uses XDP on that interface, detach XDP from it (`ip link set dev NAME \
                                 xdp off` with that name); otherwise run the cleanup again";

    fn device_name(ifindex: u32) -> Option<String> {
        NetworkDevice::new_from_index(ifindex)
            .ok()
            .map(|d| d.name().to_string())
    }

    fn bpffs_present() -> Result<bool, XdpError> {
        let err = |reason: String| setup_err(NO_INTERFACE, None, None, reason, access());
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: statfs writes one `statfs` into the struct passed; the path is NUL-terminated.
        if unsafe { libc::statfs(BPFFS.as_ptr(), &mut st) } != 0 {
            return Err(err(format!(
                "cannot open {}: {}",
                BPFFS.to_string_lossy(),
                io::Error::last_os_error()
            )));
        }
        if (st.f_type as u64) & 0xffff_ffff != libc::BPF_FS_MAGIC as u64 {
            return Err(err(format!(
                "{} is not a bpf filesystem here, so the ownership records and chain markers cannot be read",
                BPFFS.to_string_lossy()
            )));
        }
        match std::fs::symlink_metadata(BPFFS_XDP_DIR) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(err(format!("cannot open {BPFFS_XDP_DIR}: {e}"))),
        }
    }

    pub(super) fn run() -> Result<CleanupReport, XdpError> {
        let mut report = CleanupReport::default();
        if !bpffs_present()? {
            find_unattributed(&mut report);
            return Ok(report);
        }
        setup::require_caps(NO_INTERFACE, Operation::Cleanup)?;
        let lock = take_bpffs_lock(NO_INTERFACE, "run the cleanup again")?;
        reap_dead_records(&lock, None, &mut report.records, &mut report.failures);
        reap_members(&lock, &mut report);
        add_unmarked(
            &mut report,
            dispatcher::unmarked_members(&lock),
            device_name,
        );
        find_unattributed(&mut report);
        drop(lock);
        Ok(report)
    }

    fn find_unattributed(report: &mut CleanupReport) {
        add_unattributed(report, dispatcher::unattributed_programs(), device_name);
    }

    pub(crate) fn reap_dead_records(
        lock: &BpffsLock,
        on: Option<&[u32]>,
        records: &mut Vec<ReapedRecord>,
        failures: &mut Vec<CleanupFailure>,
    ) {
        let owners = match record::dead_owners(Path::new(BPFFS_XDP_DIR), lock) {
            Ok(owners) => owners,
            Err(e) => {
                failures.push(CleanupFailure::from_error(
                    "list_records",
                    Some(BPFFS_XDP_DIR.into()),
                    e,
                ));
                return;
            }
        };
        for owner in owners {
            let path = owner.dir().display().to_string();
            let wanted = match on {
                None => Ok(true),
                Some(ifindexes) => owner.all().map(|rules| {
                    rules.is_empty() || rules.iter().any(|r| ifindexes.contains(&r.ifindex))
                }),
            };
            let reaped = match wanted {
                Ok(true) => setup::reap_owner(NO_INTERFACE, &EthtoolNic, owner),
                Ok(false) => continue,
                Err(e) => Err(setup_err(
                    NO_INTERFACE,
                    None,
                    None,
                    format!("cannot read the ownership record {path} of a dead process: {e}"),
                    RETRY,
                )),
            };
            match reaped {
                Ok((path, rule_count)) => records.push(ReapedRecord { path, rule_count }),
                Err(e) => failures.push(CleanupFailure::from_error(
                    "remove_dead_record",
                    Some(path),
                    e,
                )),
            }
        }
    }

    fn reap_members(lock: &BpffsLock, report: &mut CleanupReport) {
        match dispatcher::reap_dead_members_everywhere(lock, &[]) {
            Ok((removed, warnings)) => {
                for r in removed
                    .into_iter()
                    .filter(|r| !r.members.is_empty() || !r.markers.is_empty())
                {
                    report.members.push(ReapedMembers {
                        ifindex: r.ifindex,
                        device: device_name(r.ifindex),
                        member_ids: r.members,
                        marker_ids: r.markers,
                        detached: r.detached.map(|(prog_id, drv)| Detached { prog_id, drv }),
                    });
                }
                for w in warnings {
                    report.failures.push(CleanupFailure {
                        operation: "remove_dead_members",
                        path: None,
                        ifindex: Some(w.ifindex),
                        device: w.device,
                        error: w.error,
                        remedy: MEMBER_REMEDY.into(),
                    });
                }
            }
            Err(e) => report.failures.push(CleanupFailure {
                operation: "remove_dead_members",
                path: Some(BPFFS_XDP_DIR.into()),
                ifindex: None,
                device: None,
                error: e.to_string(),
                remedy: RETRY.into(),
            }),
        }
    }
}
