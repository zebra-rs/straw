# Client certificates from a private CA (mTLS) — scoping

The question: can straw use certificates from a private CA to limit access to
the users who hold one?

**Yes, and most of it is already built — but it is not usable end to end
today.** The proxy can require a client certificate chaining to a private CA.
No shipped client can present one, and the proxy admits *any* certificate the CA
signed, so "the user who has it" currently means "anyone the CA ever issued
to". Two bounded pieces of work close that gap; they are listed under
[What to build](#what-to-build).

Assessed 2026-11-19 against `main` at `cbbc819`, by reading the code. Nothing
here was run.

## What exists

| Piece | Where | State |
|---|---|---|
| Proxy requires a client certificate | `straw --auth-mode mtls --client-ca ca.pem`, or `[auth] mode = "mtls"` + `client_ca` in the TOML | Built (`tls::build_server_tls_config_with_client_auth`, wired in `src/main.rs`) |
| Client library presents a certificate | `client::TlsMode::Mtls { ca, cert_chain, key }` | Built, but only `tests/integration.rs` (`mtls_requires_client_certificate`) uses it |
| Session records who authenticated | `AuthContext::principal` = SHA-256 fingerprint of the certificate | Recorded, never read |

Three properties of the existing proxy side are worth knowing:

- **The check happens in the QUIC handshake.** rustls' `WebPkiClientVerifier`
  is built with client authentication mandatory, so a peer without a valid
  certificate never completes the handshake and never reaches HTTP/3. Bearer
  and basic are checked per request, after the connection is up and the h3
  stack is already parsing the peer's input. mTLS is the only mode that keeps
  an unauthenticated peer away from that code.
- **Both request types are gated.** CONNECT-IP (`session::handler`) and
  CONNECT-UDP bind mode (`udp_bind::handler`) call the same `Authenticator`
  with the connection's verified peer certificate, so `--udp-bind` satisfies
  its "auth mandatory" rule under mTLS too.
- **The server's own certificate is independent of this.** `--cert`/`--key` may
  be a public-CA certificate or one from the same private CA; clients trust it
  through `--ca-cert`. `--client-ca` only decides whose *client* certificates
  are accepted.

## What is missing

1. **No binary can present a client certificate.** `strawc`, `strawcat` and
   `test_client` offer `--insecure`, `--ca-cert`, and bearer/basic credentials.
   There is no `--client-cert`/`--client-key`, so a proxy started with
   `--auth-mode mtls` refuses every real client.
2. **Admission is per CA, not per user.** Any certificate that chains to
   `--client-ca` is admitted. The fingerprint stored in `AuthContext::principal`
   is not compared against anything, not used for policy, and not logged.
3. **No revocation.** The verifier is built without CRLs. Cutting off one lost
   laptop today means replacing the CA and re-issuing every other user.
4. **No second factor.** In `mtls` mode the `Authorization` header is ignored,
   so "certificate *and* token" cannot be required. The modes are exclusive.
5. **No end-to-end test.** No BDD feature covers mTLS; the only coverage is the
   in-process integration test above.

## The P2P side

The peer↔peer inner connection is already mutually authenticated by pinned
public keys (`p2p/inner_tls`, RFC 7250 raw public keys pinned by SPKI). Client
certificates add nothing there.

They would help on the hop to the **relay**. Bind mode requires auth, and with
`strawcat` that is a bearer token — one secret every peer of that relay shares.
The listener also copies its bearer token into the `sc2_` token it hands the
other peer (`strawcat.rs`, marked there as a v1 placeholder; the connector
authenticates with its own `--bearer-token` and does not consume it). Per-peer
client certificates would give each peer its own relay credential and leave
nothing to copy into the token.

## What to build

**Step 1 — client flags.** Add `--client-cert`/`--client-key` to `strawc` and
`strawcat` (and `test_client`, so BDD can drive it), mapping to the existing
`TlsMode::Mtls`. Add a BDD scenario asserting that a client with a certificate
gets a tunnel and one without is refused. This is small: the library path
exists, and it makes the feature reachable.

**Step 2 — per-user admission and revocation.** Add an allowlist under
`[auth]`: when set, a certificate must chain to `client_ca` *and* match an
entry. That delivers both missing properties with one mechanism — admission is
per user, and revoking a user is deleting a line — without operating CRL
infrastructure. Log the principal on session start so there is an audit trail.

Step 1 alone gives "only holders of a certificate from our CA". Step 2 is what
gives "only *these* holders, and we can take it back".

### Decisions step 2 needs

- **What an allowlist entry matches.** The principal today is a hash of the
  whole certificate, so it changes every time a certificate is renewed. A hash
  of the public key (SPKI) survives renewal and is what the P2P side already
  pins. Recommendation: match on SPKI, so routine renewal does not require
  touching the proxy's config.
- **Allowlist or CRL.** rustls can take CRLs
  (`WebPkiClientVerifier::builder().with_crls`), which is the conventional
  answer and scales to many users. An allowlist is simpler and fits the
  deployments straw targets. Recommendation: allowlist first; CRLs only if a
  deployment grows past hand-maintained lists.
- **Reload.** Revocation that needs a proxy restart drops every tunnel. Whether
  the allowlist is re-read on `SIGHUP` (or on change) decides how usable
  revocation is in practice.

### Not covered

- **Combining factors** (certificate plus bearer token). Possible, but it turns
  `AuthMode` from a choice into a set and is not needed for the stated goal.
- **Key storage.** The client key is a PEM file on disk. Holding it in the
  macOS Keychain or Secure Enclave is the stronger form of "the user who has
  it" and belongs with the NetworkExtension work
  (`network-extension-design.md`), not here.
