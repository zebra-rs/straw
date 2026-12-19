# Tunnel address allocation for a mesh service — design

The question: if straw grows into a service that does what Tailscale does —
every device in a network reachable from every other at a private address — how
should those addresses be allocated, and what does the code do today?

**Today an address belongs to a session; it has to belong to a device.** Both
ends of a tunnel already get an address on their TUN device, but the client's is
the next free one in a small in-memory pool, so it changes on reconnect and is
handed to someone else as soon as it is released. A mesh needs the opposite: one
stable address per device, assigned once, stored, and returned every time that
device's key authenticates.

Assessed 2026-12-18 against `main` at `2a32e46`, by reading the code. Nothing
here was run.

## What exists

| | Behaviour | Where |
|---|---|---|
| Proxy device | With `--tun`, `straw0` takes the first host of the pool: `10.100.0.1/24` by default, plus `::1` of `--ipv6-pool` if set | `src/main.rs`, `AddressPool::ipv4_gateway` |
| Client device | `strawc0` is created bare, then given the `/32` (and `/128`) from the proxy's ADDRESS_ASSIGN capsule | `src/bin/strawc.rs`, `iface/` |
| Choosing the address | Next free address in `--ipv4-pool`, lowest released address first; state is in memory | `src/address_pool.rs` |
| Asking for a specific address | ADDRESS_REQUEST is honoured for any address that is currently free, whoever asks; `strawc` never sends one | `AddressPool::allocate_for_request` |
| Source check | A packet from a session must carry a source inside that session's assigned addresses, or it is dropped | `forwarding::packet::validate_source` |
| Client to client | Works through the proxy (hairpin), since both are in the pool | `forwarding/` |
| `strawcat --vpn` | Separate and per pair: the listener assigns from its own `--vpn-subnet` (`10.9.0.0/24`) and each pair gets its own device | `src/p2p/vpn.rs` |

What that adds up to:

- A device gets a **different address on reconnect**, and another device can get
  its old one straight away.
- **Nothing survives a proxy restart.**
- The default `/24` holds **253 clients**.
- The `10.x` defaults sit in the range home and office LANs use, so they will
  collide with real networks.

## What a mesh needs

1. **Stable.** A device keeps its address across reconnects, restarts, and
   changes of network path. Firewall rules, SSH host keys and DNS all assume it.
2. **Bound to identity.** The address is a claim about *which device* this is,
   so it must follow the device's key and be enforced on receive.
3. **Unlikely to collide** with the networks devices already sit on.
4. **Not recycled casually.** A reused address inherits the previous owner's
   firewall rules, `known_hosts` entries and cached DNS answers.

## Design

### The address follows the device's key

Assign at enrolment, store the binding in a control-plane database, and return
the same address whenever that key authenticates. The identity is already
there: `strawcat` has an Ed25519 key, and a `strawc` using a client certificate
is identified by the certificate's key (`docs/mtls-client-certificates.md`). A
bearer token is not enough — it is a shared secret and yields no per-device
identity.

Delivery does not change. ADDRESS_ASSIGN still carries the address to the
client; what changes is that the proxy looks it up by identity instead of
taking the next free one.

### IPv4 from `100.64.0.0/10`

That is the carrier-grade NAT range (RFC 6598), and the range Tailscale uses,
for one reason: home and office networks almost never number hosts from it, so
it does not shadow a device's local network. It holds about 4.2 million
addresses.

Two caveats. It overlaps Tailscale itself on a machine running both, and a
device whose ISP uses carrier NAT cannot then reach its ISP's own `100.64`
hosts (rarely needed). So make the range a per-network setting with this as the
default, not a constant.

Keep a small block at the bottom of the range for infrastructure — hubs and
relays need addresses too, as the proxy's gateway address does today.

### IPv6 from a per-network ULA `/48`

Give each network a random unique-local prefix (RFC 4193) and every device an
address in it with its IPv4 address in the low 32 bits, so each form can be
derived from the other. IPv6 is the space that genuinely does not collide; IPv4
is there because much software still needs it.

### Allocate randomly, do not reuse

Pick a random free address rather than the next one: sequential addresses
reveal enrolment order and network size, and make a recycled address likely to
land on a device enrolled next. Let the database enforce uniqueness on
(network, address) and retry on conflict.

When a device is removed, retire its address rather than free it. With millions
of addresses per network there is no pressure to reuse, so the simple rule is
to never reuse, and to revisit only if a network approaches exhaustion (oldest
retired first).

### One device and one address per node

Each node has a single TUN device with its one address, a route for the whole
network range, and a table from peer address to peer connection. This is where
the per-pair model in `strawcat --vpn` stops working: it gives each pair its
own subnet and device, and the listener assigns. In a mesh neither end assigns;
both arrive with the address the control plane gave them.

### Enforce the binding wherever packets arrive

The proxy already drops packets whose source is not the session's assigned
address. That same check has to hold on every direct peer link: a packet from
peer P is accepted only if its source is P's address. Without it any member can
impersonate any other. This is the rule WireGuard calls cryptokey routing.

ADDRESS_REQUEST needs the matching change: today any session can claim any free
address, which under stable addressing would let a device take the address of
one that is merely offline. A request must be refused unless the address
belongs to the requesting identity.

## Order of work

1. **Identity-keyed assignment in the proxy.** Key the pool by the session's
   authenticated identity, persist the bindings, and restrict ADDRESS_REQUEST.
   With `--split-routes` limiting what is advertised, this alone gives a working
   hub-and-spoke network with stable addresses, because clients already reach
   each other through the proxy. It depends on per-device authentication, which
   means the client-certificate work has to land first.
2. **A control plane.** Enrolment, the device database, the allocation policy
   above, and distribution of the device list to nodes.
3. **Mesh data plane.** One device per node, the peer table, and the per-peer
   source check, carried over the existing direct path.

## Decisions to make

- **Can one device belong to several networks?** If each network has its own
  `100.64.0.0/10`, a device in two of them has two overlapping ranges in one
  routing table. Either addresses are unique across *all* networks (which caps
  the whole service at the size of one range for IPv4), or a device is active in
  one network at a time. Recommendation: one network per device to start. The
  per-network IPv6 prefixes are distinct regardless, so multi-network membership
  can be added later over IPv6 without renumbering anyone.
- **Where the bindings live in step 1.** A file the proxy reads is enough to
  prove the model; a database is needed once enrolment is self-service. Starting
  with a file is fine as long as the lookup sits behind an interface.
- **What the hub's own address is.** Today it is the first host of the pool.
  With a reserved infrastructure block that convention can stay.

## Not covered

- **Names.** Stable addresses are what make per-device DNS names possible, and
  users will expect them, but naming is its own design.
- **Access control.** Who may reach whom is policy on top of addressing; the
  addresses only make it expressible.
- **Reaching things outside the mesh** — a node that routes a whole subnet or
  acts as an internet exit. Those add routes, not addresses.
