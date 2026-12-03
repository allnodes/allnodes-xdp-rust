//! Which capabilities each operation of this library needs, and why.
//!
//! The library states the facts; the application decides what to do with them: what
//! to grant, what to give up when it is not granted, when to lower its sets for good,
//! and how to tell the operator.
//!
//! Each operation checks the calling thread's effective set before it changes
//! anything and fails with the capabilities that are missing.

pub use caps::{Capability, CapsHashSet};

/// What this library needs `cap` for, in words an operator can act on. `None` for a
/// capability it never asks for.
pub const fn reason(cap: Capability) -> Option<&'static str> {
    Some(match cap {
        Capability::CAP_NET_ADMIN => {
            "attach the XDP program, resize the NIC queues and steer ports to them"
        }
        Capability::CAP_NET_RAW => "create and bind the AF_XDP sockets",
        Capability::CAP_BPF => "load the XDP programs and create their maps",
        Capability::CAP_PERFMON => "read kernel BTF while loading those programs",
        Capability::CAP_SYS_ADMIN => {
            "open a program already on the XDP hook by its id (BPF_PROG_GET_FD_BY_ID), to share \
             the hook with it or to remove one an earlier run left"
        }
        Capability::CAP_IPC_LOCK => {
            "lock the frame pools in memory beyond RLIMIT_MEMLOCK (optional: a high enough limit \
             does the same)"
        }
        _ => return None,
    })
}

/// An operation of this library that needs capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    /// The receive path: the program installed on the hook ([`XdpRuntime::new`]), the NIC
    /// queues and steering, and the sockets bound on them. `inspect_hook` when a program
    /// already on the hook has to be opened: to share the hook with it, or to remove one
    /// an earlier run left ([`plan_attach`] says which a start needs).
    ///
    /// [`XdpRuntime::new`]: crate::runtime::XdpRuntime::new
    /// [`plan_attach`]: crate::runtime::plan_attach
    Receive { inspect_hook: bool },
    /// [`XdpContext::new`](crate::XdpContext::new).
    Context,
    /// [`reap_dead_leftovers`](crate::reap_dead_leftovers).
    Cleanup,
    /// [`reset_interface`](crate::reset::reset_interface), at most: it checks what the
    /// interface's state calls for before it changes anything.
    Reset,
}

impl Operation {
    /// The capabilities the operation needs in the effective set while it runs.
    pub fn needs(self) -> CapsHashSet {
        use Capability::{CAP_BPF, CAP_NET_ADMIN, CAP_NET_RAW, CAP_PERFMON, CAP_SYS_ADMIN};
        match self {
            Operation::Receive { inspect_hook } => {
                let mut needs = CapsHashSet::from([CAP_NET_ADMIN, CAP_NET_RAW, CAP_BPF, CAP_PERFMON]);
                if inspect_hook {
                    needs.insert(CAP_SYS_ADMIN);
                }
                needs
            }
            Operation::Context => Operation::Receive { inspect_hook: true }.needs(),
            Operation::Cleanup | Operation::Reset => {
                let mut needs = Operation::Receive { inspect_hook: true }.needs();
                needs.remove(&CAP_NET_RAW);
                needs
            }
        }
    }
}

/// `caps` in a fixed order, so the same set always reads the same.
pub fn ordered(caps: impl IntoIterator<Item = Capability>) -> Vec<Capability> {
    let mut caps: Vec<Capability> = caps.into_iter().collect();
    caps.sort_by_key(|cap| cap.index());
    caps.dedup();
    caps
}

/// The capabilities of `needs` the calling thread does not hold in its effective set,
/// in a fixed order.
pub fn missing(needs: &CapsHashSet) -> Result<Vec<Capability>, caps::errors::CapsError> {
    let held = caps::read(None, caps::CapSet::Effective)?;
    Ok(ordered(needs.difference(&held).copied()))
}

pub(crate) fn unreadable(e: &caps::errors::CapsError) -> String {
    format!("cannot read the process capabilities: {e}")
}

pub(crate) fn names(caps: &[Capability]) -> String {
    caps.iter()
        .map(|cap| cap.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}
