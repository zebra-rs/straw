# Upstream gates

Four things in this repo are waiting on someone else (a fifth, entry 1, has
closed and is kept as a record). They are collected here
because each one is otherwise a comment in a different file, and "is this still
true?" is a question worth being able to answer in a couple of minutes rather
than by re-deriving it.

Each entry says what we carry, what would let us drop it, and the exact command
that answers whether that has happened.

Last checked: **2026-08-31** (entry 1 re-checked and closed 2026-12-18).

---

## 1. `quinn-proto` pinned to upstream's `0.11.x` branch — **closed 2026-12-18**

**No longer carried.** The `[patch.crates-io]` entry is gone and the repo builds
against the crates.io release. The entry stays as a record because other files
refer to it by number, and because the constraint it protected still holds.

**What it was.** Until 0.11.18 shipped, `quinn-proto` was patched to the
upstream `0.11.x` **branch** instead of the 0.11.17 release, for two commits:

- `f650e0f` (quinn-rs/quinn#2806) — the datagram-accounting fix. In 0.11.17,
  `Datagrams::send`'s drop loop subtracts a datagram's length from
  `payload_bytes` a *second* time, after `pop_front` has already done it. The
  first overfull send buffer underflows the counter, and every later
  `send_datagram` panics on `expect("datagrams.outgoing.payload_bytes
  desynchronized")`, killing the tunnel under sustained datagram load. Found by
  the Phase D iperf3 UDP sweep at ~4 Gbit/s.
- `dcb9eab` (backport of #2792) — the MTU black-hole detector. Without it, once
  a connection has fallen to `min_mtu`, full-size loss bursts keep re-triggering
  the detector and it stays pinned at the floor for the rest of a bulk
  transfer. straw's per-session tunnel MTU tracks quinn's live path MTU, so a
  connection stuck at the floor drags the tunnel MTU down with it. Measured in
  `bench/MTU-RECOVERY.md`.

**How it closed.** crates.io now has 0.11.19. Its published source is built from
upstream commit `8192ed3` (the crate's `.cargo_vcs_info.json`), and both
`f650e0f` and `dcb9eab` are ancestors of that commit. The eviction loop in the
release (`make_space_for`) relies on `pop_front` alone.

**What still holds.** 0.11.17 must never be selected again. Nothing depends on
`quinn-proto` directly, so the floor is held one level up: `Cargo.toml` requires
`quinn` 0.11.12, the first release that itself requires `quinn-proto` ≥ 0.11.18.
Lowering that requirement reopens both bugs with a green build.

**What the switch gave up.** The branch tip the lockfile last pinned
(`8890125`) was 57 commits past the 0.11.19 release, 39 of them in
`quinn-proto` — unreleased fixes that will arrive with the next 0.11.x release.
None of them was a reason for the pin.

**Not yet confirmed.** The switch was verified by build and `cargo test` on
macOS only. The check this entry always called for — the UDP sweep
(`sudo bench/iperf-baseline.sh`) confirming the panic stays gone — needs the
Linux box and has not been run against the release build.

---

## 2. Vendored `h3` — a backported protocol variant

**What we carry.** `vendor/h3` is 0.0.8 with upstream's `ConnectIp` protocol
variant backported.

**What lands it.** hyperium/h3 `master` already has it; we need the **next
release** after 0.0.8.

**Check:**

```bash
cargo search h3 --limit 1              # newer than 0.0.8?
```

---

## 3. Provisional codepoints — RFC publication

**What we carry.** Every provisional wire number lives in `src/codepoints.rs`:
the connect-udp-listen compression capsules `0x11`–`0x13`, `OBSERVED_ADDRESS`
`0x14`, the `strawcat/1` ALPN and the `sc2_` token marker.

**What lands it.** Publication of draft-ietf-masque-connect-udp-listen with
final codepoints. Both endpoints are ours, so the interop cost of being early
is only with our own older builds — and tokens carry a version, so a v1 and a
v2 peer fail cleanly.

`PEER_REFLEXIVE` (`0x15`) used to be listed here as a special case: ours rather
than a draft's, with its only consumer — the `relay-assisted` punch strategy —
unable to port to QUIC-native NAT traversal. It has since been **retired**
rather than migrated, so it is no longer a gate: the capsule, its codec, the
relay's `--udp-bind-observe` observer and the peer-side sink are all deleted.

**Check:** the draft's status at
<https://datatracker.ietf.org/doc/draft-ietf-masque-connect-udp-listen/>.

---

## 4. `OBSERVED_ADDRESS` as a capsule rather than a frame

**What we carry.** The relay reports a peer's reflexive address in a vendor
capsule (`0x14`) on the bind session, rather than in
draft-ietf-quic-address-discovery's OBSERVED_ADDRESS **frame**.

**What lands it.** The capsule rides the *outer* session, which is upstream
quinn + h3-quinn and has no extension-frame API. The inner connection already
runs on noq, which does expose `observed_external_addr` — but the inner
connection is not where this address is learned, so adopting noq for the inner
path did not close this. It needs either an extension-frame API in quinn, or
moving the outer session to noq as well.

**Check:**

```bash
# does upstream quinn expose extension frames / custom transport params yet?
cargo search quinn --limit 1
```

---

## 5. `draft-ietf-masque-quic-proxy` — WG last call

**What we carry.** Nothing: `PLAN.md` Step 33 is deliberately not started.

**What lands it.** Publication, or at least exit from WG last call. The draft
has been in last call since 2025-11-03, changed intended status mid-call, and
its IANA section says the capsule codepoints will be replaced before
publication. There is also nothing public to interoperate against.

**Check:** <https://datatracker.ietf.org/doc/draft-ietf-masque-quic-proxy/> —
and see `docs/quic-aware-proxying.md` for what implementing it would involve.

---

## Related but *not* upstream-gated

Two limits look like upstream problems and are not:

- **The 1200-byte inner MTU on the direct path** genuinely is a missing noq API
  (no per-path MTU), and is documented at `p2p::peer::INNER_MTU` with a
  per-session measurement of what it costs. It is listed there rather than here
  because nothing about it is expected to change on someone else's schedule.
- **`birthday` and `relay-assisted` punch strategies** do not work, but not
  because anything upstream is missing: their designs need several sockets, or
  need the relay to observe probes that now travel directly. See
  `book/src/ch-03-04-symmetric-nat.md`.
