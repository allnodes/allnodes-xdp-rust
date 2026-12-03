# allnodes-xdp

AF_XDP for Linux services. Several programs can share one interface through it, and
each gets the fast path it needs:

- **A shared XDP hook.** A libxdp-compatible dispatcher holds every program on the
  interface. Each member of ours keeps a marker while its owner runs, steering rules are
  recorded per owner, and whatever a killed process leaves behind is removed by the next
  one. Programs that follow this protocol, including earlier builds that called their
  member `agave_xdp_rx`, coexist on one NIC.
- **Send engines.** Transmit loops on dedicated cores, an 802.3ad bond sender, VLAN and
  GRE encapsulation (`transmitter`, `tx_loop`).
- **Receive engines.** UDP receive by port with a queue plan and RSS contexts (`runtime`,
  `queue_alloc`, `plan`), and an `XdpQuicSocket` for quinn endpoints (`XdpContext`). The socket
  reads every queue its endpoint owns, on every bond port, and sends through the transmit
  loops; datagrams to this host go through a kernel socket beside it.

`XdpQuicSocket` implements `AsyncUdpSocket` of crates.io `quinn` (feature `quinn`, on by
default) and of Anza's `anza-quinn` (feature `anza-quinn`, the validators' quinn).

Many of the modules at the crate root derive from Agave's `xdp` crate (see NOTICE). The
Agave validator forks keep a thin `agave_xdp` facade over this crate.

## Endpoint front end (QUIC)

```rust
use allnodes_xdp::{EndpointSpec, XdpContext, XdpSettings};

// Reads MYAPP_NET_XDP, MYAPP_NET_XDP_TX_CPUS, ... `None` when the switch is off.
let Some(settings) = XdpSettings::from_env("MYAPP_")? else { return Ok(()) };

// Blocking; call it at startup from a thread that is not pinned to a latency core. It moves
// the calling thread off the transmit CPUs.
let ctx = XdpContext::new(&settings, &[EndpointSpec { name: "quic", listen: "0.0.0.0:7000".parse()? }])?;

let socket = ctx.socket("quic")?; // Arc<XdpQuicSocket>
let endpoint = quinn::Endpoint::new_with_abstract_socket(
    quinn::EndpointConfig::default(),
    Some(server_config),
    socket,
    std::sync::Arc::new(quinn::TokioRuntime),
)?;

// Before dialing a peer: resolve its route and neighbor.
ctx.prepare(peer_addr).await?;

// At exit: close the endpoints first, then:
ctx.shutdown(); // blocking
```

Dropping the last handle runs the same `shutdown()`. Calling it explicitly picks the moment
and the thread: it blocks for seconds, so async code runs it in `spawn_blocking`.

`ctx.failed()` and `ctx.wait_failed()` report a context that can no longer work
(program detached, device lost, ...). A failed context does not recover; build a new one.

### Settings

`XdpSettings::from_env(prefix)` reads these variables; the library reads nothing by itself.

| Variable | Default | Meaning |
|---|---|---|
| `<prefix>NET_XDP` | `false` | Switch. The other variables are errors while it is off. |
| `<prefix>NET_XDP_INTERFACE` | auto | Interface or LACP bond. Auto = the interface of the default route. |
| `<prefix>NET_XDP_MODE` | `drv` | `drv` (native) or `skb` (generic, works with every driver). |
| `<prefix>NET_XDP_ZERO_COPY` | `false` | Zero-copy sockets. Needs `drv` and driver support. |
| `<prefix>NET_XDP_NATIVE_BOND` | `false` | Attach to the ports of a bond in native mode. |
| `<prefix>NET_XDP_TX_CPUS` | auto | CPUs for the transmit loops, e.g. `2,3` or `4-7`: one loop per CPU, pinned there, spread over the bond ports. Keep other threads off them. A named CPU that does not exist or is not allowed to the process stops the start. Auto = one per port (each port of a bond), from the end of the building thread's CPUs, never all of them; with fewer to spare than ports, some ports get no loop and cannot take over on failover, and a warning says so. `XdpContext::transmit_cpus` makes the same choice ahead of time. |

## Port-group front end (validators)

A process that owns its queue plan builds the same `XdpQuicSocket` from parts:

```rust
let routing = allnodes_xdp::Routing::start("bond0")?;          // one route view, its own thread
let tx = TransmitterBuilder::with_routing(config, exit, &routing)?; // loops route by it
let (_transmitter, sender) = tx.build();
let receives = runtime.bind_quic(&queues, zero_copy)?;           // one per (device, queue)
// Later, inside tokio, an endpoint per receive:
for receive in receives {
    let socket = receive.into_socket(kernel_udp_socket()?, src_ip, sender.clone(), &routing)?;
}
```

Datagrams the classifier cannot place go to the kernel and are read from the endpoint's
kernel socket too.

The sockets and the loops of `with_routing` decide alike where a datagram leaves. It goes
through XDP when the device its route leaves on is the XDP interface (or one of its bond
ports); for a VLAN sub-interface that is its parent, for a GRE tunnel its underlay. This
host's own addresses and same-host interfaces (bridges, veths) are the kernel's: a socket
sends there through its kernel socket, a loop, which has none, drops them. Other
interfaces, multipath (ECMP) routes and destinations without a route are dropped. Loops
built with `TransmitterBuilder::new` route as upstream's do, by the route alone.

Ports read without QUIC (turbine, repair, votes) take `UdpReceive` instead:

```rust
let mut receives = runtime.bind_udp(&queues, zero_copy)?;        // one per (device, queue)
// On the reader's own thread, once the port is armed (`add_installed_rx_port`):
receives[0].poll(|datagram| keep(datagram.src, datagram.into_bytes()));
```

`into_bytes` lends the frame the payload lies in instead of copying it, as long as the
queue has frames to spare; past that the payload is copied, so a reader that keeps
payloads for long costs copies, never the queue's ability to receive. Every receive path
reads its frame once: the QUIC socket copies it into quinn's buffer, the pump lends it to
the endpoint it belongs to, `UdpReceive` lends it to the caller.

Sending copies a payload once as well: `XdpSender::try_send_payload` writes it straight into
a free frame of the transmit loop that sends it, and the loop writes only the headers in
front of it. The QUIC socket sends that way; `try_send` with owned `Bytes` stays for payloads
that already live in one (shreds), which the loop copies into its frame.

## Requirements and limits

- Linux, IPv4 only. Destinations on the host itself go through the kernel.
- A free transmit queue for every transmit loop. The loops take the ports of a bond in
  turn, on the lowest queues that no endpoint receives on, no steering rule points at and
  nobody else holds. Where there are enough of them, no two loops share a queue number,
  even on different ports. Without ntuple filters every receive queue is an endpoint's, so
  the transmit loops need tx-only channels.
- Root, or `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_BPF`, `CAP_PERFMON` and `CAP_SYS_ADMIN`.
  `privileges::Operation::needs` says what each operation needs and `privileges::reason`
  why; `runtime::plan_attach` tells whether a start has to open the program already on
  the hook, the one thing `CAP_SYS_ADMIN` is for. The library checks the effective set
  and never raises it.
- A bpf filesystem at `/sys/fs/bpf` and `RLIMIT_MEMLOCK` for the frame pools: 16 MiB per
  QUIC socket in copy mode, 64 MiB per `UdpReceive`, 32 MiB per transmit loop with rings
  of 1024 slots. Zero-copy sizes the receive pools by the card's receive ring as well, and
  the transmit loops' by both of its rings (`ethtool -g`), so deep card rings take more.
- XDP traffic is not filtered by iptables or nftables.
- Some drivers restart the port when a native program is attached or detached. On a bond
  the ports are handled one at a time, so the bond stays up.

## After a crash

A killed process leaves its program, steering rules and ownership record behind. The
next context started on the host removes them. `reap_dead_leftovers()` does the same
without starting anything and returns a `CleanupReport`.

`reset::reset_interface` undoes everything XDP configured on one interface for an
operator's command: what dead processes of ours left there, the destination-port steering
rules of the ports it is given, and the combined channel count from before XDP first grew
it. It refuses, before changing anything, while a process of ours uses the interface or
when it cannot tell whose program is on the hook, and it never touches a program that is
not ours.

## eBPF objects

Both programs are prebuilt in `objects/` from `ebpf/` and rebuilt reproducibly with
`scripts/build-ebpf.sh` (nightly-2025-12-05, bpf-linker 0.9.15):

| File | Program | sha256 |
|---|---|---|
| `allnodes-xdp-classifier` | `allnodes_xdp_rx` | `8199dd7f3a041ff5e34d08a1f8eb79750ba18679e2b24ae609f06140f4d9eb23` |
| `allnodes-xdp-dispatcher` | `xdp_dispatcher` (GPL-2.0) | `91bec198c959f52e65999cb400c29ec35d38962c71e5677b795395fda4ba0d35` |

## MSRV

Rust 1.93.

## License

Apache-2.0, except the dispatcher program (`ebpf/src/bin/allnodes-xdp-dispatcher.rs`
and `objects/allnodes-xdp-dispatcher`), which is GPL-2.0. Parts derive from Agave and
libxdp; see `NOTICE`.
