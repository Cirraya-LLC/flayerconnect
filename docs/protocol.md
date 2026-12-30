# Tunnel record protocol

English · [简体中文](protocol.zh-CN.md) · [Usage](usage.md)

This guide describes the current [record codec](../src/security/wire.cpp) between a
FlayerConnect entry and exit. Start with a direct path or a fixed relay.
Rendezvous, multi-hop wrappers, signed pool updates and permits have separate
formats. Single-host `role forward` sends the original application protocol.

## Managed membership

[Managed enrollment](control.md) keeps the existing IP record format and
device handshake. A separate HTTPS service receives enrollment and sync
requests. Invitations pin the TLS leaf, network ID and membership signer.
Only the owner issues Ed25519-signed `FLAYER-MEMBERS-1` records. The
[native verifier](../src/control/managed.cpp) binds each to a local device name
and public key, revision, issue time and expiry. The authenticated payload
is a denial or a typed set of pools, transport, outbound policy and peer
slots with pinned keys or revoked markers. It cannot supply generic local
configuration directives. Renewals at one revision must retain the payload
and move neither timestamp backwards. The packet loop enforces the lease
independently of the sync helper.

In 0.6 the signed payload may end with directed `route PEER CIDR` and
`export PEER CIDR` records. An exit uses `0.0.0.0/0` or `::/0` here. Each
device intersects [these grants](control-routes.md) with its own
[local choices](gateways.md), active peer authorization and lease. Older
readers reject the additional records. Upgrade both participants first.
The local plan supplies DNS, forwarding choices and underlay overrides.
Those values are outside the signed membership format.

## Trust and compatibility

Both endpoints use the same 32-byte record key `K` at a given generation.
Fixed relays can forward records without that key. Anyone with `K` can
produce records in either direction and read captures from that generation.
Addresses, sizes and timing are visible. Applications must protect their
own connections to the entry and from the exit to the target.

- With `key-file`, `K` is a long-lived pre-shared secret. This mode has no
  forward secrecy. The permit ID is lowercase hex BLAKE2b-128 over `K`.
- With [device pairing](device.md), `K` comes from a fresh TLS 1.3 exporter.
  The permit ID is lowercase hex BLAKE2b-128 over `FLPAIR01` followed by the
  raw entry and exit public keys in that order. Rotation keeps this ID.

The entry applies source rules. The exit trusts the authenticated policy and
looks up a locally configured target by service number. This number is
independent of the permit ID. Records carry no application user identity or
arbitrary target address. Configure complementary roles and matching key
mode, cipher, application and transport protocols, service numbering and path
IDs. A peer must support each enabled mode and frame kind. The codec never
retries a different cipher or key mode.

## Device handshake since 0.3

The [session state machine](../src/security/session_keys.cpp) uses a separate control
record inside the same TCP length prefix or UDP datagram as a data record.
In device mode the first eight bytes `FLY3KEX1` are reserved for control.
The control header is 68 bytes. Integers spanning multiple bytes are big-endian.

| Offset | Size | Meaning |
| ---: | ---: | --- |
| 0 | 8 | ASCII `FLY3KEX1` |
| 8 | 1 | 1 entry hello, 2 exit response, 3 entry finish, 4 unpaired exit request |
| 9 | 4 | Application and transport (1 UDP, 2 TCP), cipher number (1–3), service format (0 unnumbered, 1 numbered, 2 virtual host) |
| 13 | 4 | Sender's configured rotation interval, 5–86400 seconds |
| 17 | 1 | Zero-based fragment index |
| 18 | 2 | Length of this complete TLS flight, at most 8192 bytes |
| 20 | 16 | Round ID, an eight-byte entry counter and eight random bytes. Zero for a request |
| 36 | 16 | Nonzero sender process epoch |
| 52 | 16 | Receiver epoch. Zero for hello and request |

Append up to 320 bytes at offset `320 * index` in the flight and a detached
64-byte Ed25519 signature. Sign the header, fragment and intended receiver's
raw 32-byte public key, followed by the local IP context for format 2.
Omit the public key and local context on the wire. All fragments
except the last carry 320 bytes. A request has index and length zero and
carries only its header and signature. Check length, settings, role, epochs
and signature before reassembly. Only one exchange is pending per pair.
A whole flight can be retransmitted over any eligible path. Duplicate
fragments do not advance TLS. One exchange times out after ten seconds.

[OpenSSL](../src/security/device_tls.cpp) runs a full TLS 1.3 handshake using X25519
and mutual authentication with pinned Ed25519 public keys. The self-signed
certificates carry the keys. Local pins determine trust, independently of
system CA roots and host names. Tickets, early data and resumption are
disabled. Use [RFC 8446 section 7.5](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5)
with label `EXPERIMENTAL-FlayerConnect-v3`, length 32 and the following concatenation.

```text
settings[4] || entry_public[32] || exit_public[32] ||
entry_epoch[16] || exit_epoch[16] || round_id[16] || u32be(minimum_interval)
```

Here `settings` is bytes 9–12 of the header. Formats 0 and 1 end at
`minimum_interval`. For [virtual hosts](overlay.md), append the same IP
context used in each signature to the exporter input. The context is ASCII
with one space between tokens, no newline and no NUL terminator.

```text
FLIP01 NETWORK_ID MTU ENTRY_ADDRESSES / EXIT_ADDRESSES
```

`NETWORK_ID` is 32 lowercase hex digits, `MTU` is decimal, and each endpoint
lists its normalized addresses (IPv4 first, IPv6 second, one space between
them, absent families omitted). A host link uses application byte 1 for
datagram framing even with a TCP underlay. It uses unnumbered data records
with service 0, stream 1 for entry-to-exit IP packets and stream 2 for
exit-to-entry packets. Each stream has independent scheduling and feedback.
Receipts refer to the original stream and policy. The receiving endpoint
enforces its own allowed path mask and rechecks the two inner addresses
before delivering a complete datagram. No IP packet is queued for initial pairing.
Gateway traffic uses the same format. Each direction checks the authenticated
peer against both the inner host and permitted subnet or exit. Authorization
changes invalidate queued work for that pair. Bytes accepted by the kernel
or released to another machine may already be in flight.

The exit installs the result
after validating the client's final message, then sends an encrypted probe.
The entry activates its candidate only on a valid record from the matching
exit epoch. Subsequent data records keep the framing below. On a rotation
with the same peer epoch, the previous key is receive-only for at most three
seconds, bounded by its original expiry. A change of peer epoch resets
application sessions. If rekeying fails, the active key expires 30 seconds
after its scheduled rotation. No new flow may use an expired key.

## Framing

```text
record      = N[24] || protected_header_and_body || tag[16]
UDP payload = record
TCP stream  = repeated (u16be(record length) || record)
```

Use a fresh random 24-byte nonce `N` for every transmission, including a
repair or a copy on another path. The TCP length excludes itself and lies
outside authentication. Read exactly that many bytes. Bound lengths before
allocating or reading. Each record costs 94 bytes plus the body.

| Application | Outer transport | Maximum body | Maximum record |
| --- | --- | ---: | ---: |
| UDP | UDP or TCP | 1,100 | 1,194 |
| TCP | UDP | 1,100 | 1,194 |
| TCP | TCP | 16,384 | 16,478 |

These are direct-path limits in bytes, excluding the TCP prefix. The
application protocol selects record semantics. The outer transport selects
framing and can further limit the TCP sender's read size. With a UDP
carrier, each local sender caps bodies at `min(1100, path-mtu - 168)`.
This [budget](transport.md) includes space for the largest supported relay
wrapper on a basic IPv6 path. A UDP application datagram can span records.

## Authentication context and protection

Build seven bytes `A` locally. The first three are ASCII `FLY`. Each
remaining item is one byte.

```text
A = 46 4c 59 || version || application_protocol || sender || path_id
```

| Item | Values |
| --- | --- |
| Version | 1 for an unnumbered service, 2 for numbered services, including a single numbered service |
| Application protocol | 1 UDP, 2 TCP |
| Sender | 1 entry, 2 exit. Use the opposite role on receive |
| Path ID | 1 through 32, determined by the receiving link |

The wire carries no explicit context or cipher selector. For example,
`464c5902010220` means v2, UDP, sent by the exit on path 32. Verify the
tag before interpreting any header fields. Re-seal each copy for its path.

Let `P` be the header followed by the body. Suite 1 uses `K` directly.
For suites 2–4 derive a 32-byte base key `B` using libsodium's KDF. Interpret
`suite || A` as one unsigned big-endian 64-bit integer.

```text
id = u64be(suite || A)
B  = crypto_kdf_derive_from_key(32, id, "FLCIPH01", K)
```

An equivalent BLAKE2b calculation uses an empty message, key `K`, digest
size 32, salt `u64le(id) || eight zero bytes` and personalization
`ASCII("FLCIPH01") || eight zero bytes`.

| ID | Configured cipher | Record construction after the nonce |
| --- | --- | --- |
| 1 | `xchacha20-poly1305` (default) | XChaCha20-Poly1305-IETF over `P` with key `K`, nonce `N` and associated data `A` |
| 2 | `xsalsa20-poly1305` | XSalsa20-Poly1305 with `B` and `N`. Append the detached secretbox MAC **after** the ciphertext. The KDF binds the context |
| 3 | `aes-256-gcm` | AES-256-GCM over `P` with associated data `A`. Derive a record key with HChaCha20 keyed by `B` on the first 16 bytes of `N` using the standard constant. The IV is four zero bytes followed by the last eight bytes of `N`. Requires libsodium AES support |
| 4 | `none` | **Plaintext** `P` followed by keyed BLAKE2b over the concatenation of `N` and `P` with key `B` and digest size 16. This setting provides no confidentiality |

## Plaintext header

All header integers are unsigned and big-endian. Offsets start at zero in
`P`. Epochs are opaque bytes.

| Offset | Bytes | Meaning |
| ---: | ---: | --- |
| 0 | 1 | Frame kind |
| 1 | 16 | Nonzero source process epoch |
| 17 | 16 | Destination epoch, all zero only for a ping |
| 33 | 8 | v1 flow ID, or v2 service number in the high 16 bits and flow ID in the low 48 bits |
| 41 | 8 | Serial number |
| 49 | 1 | Policy mode |
| 50 | 4 | Path mask, bit `id - 1` names path `id` |
| 54 | variable | Body, extending to the end of `P` |

Application frames require a nonzero flow ID, a nonzero service number in
v2 and a configured mask containing the arrival path. The entry allocates
flow IDs across services. Both directions retain the same service, mask and
mode for a flow. Local health, permissions and quotas can narrow the usable
paths. Demand changes in `auto` leave the authenticated policy intact.

[Mode IDs](../src/routing/routing.hpp) are 1 `best`, 2 `duplicate`, 3 `adaptive`,
4 `stripe`, 5 `economy`, 6 `auto`, 7 `game`, 8 `bandwidth`, 9 `stable`,
10 `cost`. Only modes **5, 6, 7 and 10** use the split UDP serial
and allow kinds 11–13. Those modes always support TCP `gap`. Other modes
can send `gap` when the peer advertises the 0.2 transport capability.

## Frame kinds and state

Serial numbers are nonzero unless specified. Reject unknown kinds, invalid
lengths and incompatible policies.

| ID | Kind | Scope | Serial and body |
| ---: | --- | --- | --- |
| 1 | `ping` | Control | Probe number, empty |
| 2 | `pong` | Control | Echo the complete ping serial, empty |
| 3 | `datagram` | UDP | Datagram serial, 0–1,100 application bytes |
| 4 | `open` | TCP | 1, empty |
| 5 | `data` | TCP | Segment number, 1–16,384 bytes subject to transport limit |
| 6 | `fin` | TCP | Segment number, empty |
| 7 | `ack` | TCP | Highest contiguous segment handled, empty |
| 8 | `reset` | TCP | 0, empty |
| 9 | `pause` | Control | Increasing notice number, empty |
| 10 | `gap` | TCP feedback | Missing segment number, empty |
| 11 | `receipt` | UDP feedback | Highest received serial, 8-byte receipt bitmap |
| 12 | `datagram_receipt` | UDP feedback | New datagram serial, 16-byte receipt prefix and 0–1,084 application bytes |
| 13 | `handoff` | TCP or UDP feedback | Resent `data` or `datagram` on a new path, original serial and application bytes |
| 14 | `fragment` | UDP | Original datagram serial, 4-byte fragment prefix and a nonempty slice |

### Pairing and path withdrawal

[Each endpoint](../src/transport/forward.cpp) generates a fresh nonzero epoch and
probes independently. Control frames use flow and service zero, mode 1 and
mask zero except for `pause`. Set a pong's destination to the ping's source.
A matching response to a local probe establishes the peer. Check the
destination against the local epoch on every frame except ping.

The ping serial's top bit advertises support for `pause`. Send notices only
to a supporting peer. The mask temporarily withdraws paths and must exclude
the carrying path. A newer zero mask clears the notice. The receiver expires
it after 30 seconds without renewal. Recovery still requires a healthy path.

Bit 62 (counting from 0) of a ping serial advertises the 0.2 transport
features together. Read it only from a peer's authenticated `ping` for the
paired source epoch. A `pong` echoes the local offer and proves no such
support. An old peer can ignore bit 62. Until support is confirmed, cap
the sending window at 16 and never send `fragment` or extended `gap` frames.
Re-evaluate support on a new peer epoch. The authentication context and
service-numbering version remain unchanged.

A different source epoch can replace a paired peer only after all paths go
down and a subsequent probe receives a matching pong. Re-pairing clears
flow state. A relay switch can preserve sockets while both endpoints live.
Restarting a socket owner requires a new application connection.

### TCP sequencing

The entry sends `open(1)`. The exit deduplicates opens and acknowledges
after connecting to its configured target. Each direction counts segments
independently. The entry's first data or FIN is 2 and the exit's is 1.
Write in order, acknowledge cumulatively after local writes and apply FIN
as a half-close. A gap requests selective repair. Retried segments keep
their numbers. The [sender](../src/transport/tcp.cpp) starts each direction
at 16 records. With a capable peer, the [adaptive window](../src/transport/tcp_window.hpp)
grows up to `tcp-window` (default 1024, range 16–4096) and shrinks on loss
or sustained delay. The receive sequence span allows 4096 records even if
the local sender has a smaller ceiling. Shared send and reorder limits
still apply. A flow aborts after 30 seconds without a path or with stalled
connection establishment or pending writes.

### UDP receipts

Use one increasing datagram index per sending endpoint across all flows
and services, starting at 1. The sender stops allocating after `2^48 - 1`.
A regular serial equals the index. Feedback modes use
`(index << 16) | sequence`, where each flow's sequence starts at 1 and
wraps modulo 65,536. The receive window deduplicates the most recent 8,192
indices and rejects older ones.

The [UDP receipt body](../src/transport/udp.cpp) uses **little-endian** 64-bit words.
A standalone receipt carries its high serial in the big-endian header and
only the bitmap in the body. A piggybacked receipt starts the body with
`u64le(high) || u64le(bitmap)`. Bit 0 acknowledges `high`, bit `k` the
datagram `k` per-flow sequence steps earlier. Strip these words before
delivery. A receipt records a successful local socket send. The destination
application may still lose the datagram. Repairs are bounded by time,
cache space and budget. UDP can arrive out of order.

### UDP fragmentation

Use kind 3 for datagrams that fit a single record. When both peers support
fragmentation, an application payload above that limit and at most 1500
bytes uses kind 14. With body limit `L`, set `count = ceil(total / (L - 4))`.
Every piece has its own authenticated record, the same flow, policy and
datagram serial, and the following body.

```text
u16be(total) || u8(count | handoff_flag) || u8(index) || slice
```

The total is 409–1500 bytes. Count is 2–4. The high bit `0x80` marks a
handoff in feedback modes only. Index is zero based and below count. Set
`width = ceil(total / count)`. A piece starts at `index * width` and ends at
the smaller of that offset plus width and total. Reject wrong lengths and
conflicting metadata. Copies and repairs retain the original slice geometry.

Reserve a datagram index on its first piece per source epoch. Accept each
piece once, bind the assembly to its original backend and deliver only when
complete. The receiver limits pending assemblies to 256 and each lifetime to
one second. A timed-out or withdrawn assembly cannot restart from late
copies. A newly accepted handoff piece can signal a path change. Return
receipts on the path that completed the datagram when eligible. Receipt
bits and repair attempts refer to whole datagrams. A fragmented datagram
does not carry a piggybacked receipt.

## Verify an implementation

[Public test vectors](../tests/wire_vectors.cpp) pin both directions, all
four ciphers and both framings. The first example uses key bytes `00..1f`,
nonce `a0..b7`, context `464c5901020101`, epochs `10..1f` and `20..2f`.
For TCP data `00ff41` in flow `123456789abcdef0` at serial 2 with duplicate
mode and mask `80000001`, the stream starts with `0061` (97 bytes) and
the record ends in tag `77806371f1e4278c87e98fa91e2a5d28`. Use these
predictable bytes only in tests.

After [configuring the build](../README.md#build), run the offline test.

```sh
cmake --build build --target flayer_wire_vectors
ctest --test-dir build -R '^wire_vectors$' --output-on-failure --no-tests=error
```

The test reports an AES skip if libsodium lacks hardware support. It checks
record bytes and rejection of modified tags or contexts. End-to-end behavior
also depends on the transport and forwarding state machines.
