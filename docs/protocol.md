# Tunnel record protocol

English · [简体中文](protocol.zh-CN.md) · [Usage](usage.md)

This guide describes the current [record codec](../src/wire.cpp) between a
FlayerConnect entry and exit. Start with a direct path or a fixed relay.
Rendezvous, multi-hop wrappers, signed pool updates and permits have separate
formats. Single-host `role forward` sends the original application protocol.

## Trust and compatibility

Both endpoints hold the same 32 raw key bytes `K`. A fixed relay can forward
records without this key. Anyone who knows `K` can create records for either
direction and recover recorded ciphertext. There is no forward secrecy. Peer
addresses, sizes and timing remain observable. Applications must protect
their own connections to the entry and from the exit to the target.

The entry applies source rules. The exit trusts the authenticated policy and
looks up a locally configured target by service number. The record contains
no client identity or arbitrary target address. The local key fingerprint
(`service_id()`, lowercase hex of BLAKE2b-128 over `K`) is separate from
this service number.

Configure matching keys, cipher, application protocol, service numbering and
path IDs in advance. Use complementary roles. The codec never negotiates or
retries another suite. Changing the key, cipher or numbering scheme requires
restarting the endpoints. A peer must understand each enabled mode and frame
kind, even when both use the same record version.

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
framing and can further limit the TCP sender's read size.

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

[Mode IDs](../src/routing.hpp) are 1 `best`, 2 `duplicate`, 3 `adaptive`,
4 `stripe`, 5 `economy`, 6 `auto`, 7 `game`, 8 `bandwidth`, 9 `stable`,
10 `cost`. Only modes **5, 6, 7 and 10** allow the extra feedback kinds
10–13 and use the split UDP serial.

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

### Pairing and path withdrawal

[Each endpoint](../src/forward.cpp) generates a fresh nonzero epoch and
probes independently. Control frames use flow and service zero, mode 1 and
mask zero except for `pause`. Set a pong's destination to the ping's source.
A matching response to a local probe establishes the peer. Check the
destination against the local epoch on every frame except ping.

The ping serial's top bit advertises support for `pause`. Send notices only
to a supporting peer. The mask temporarily withdraws paths and must exclude
the carrying path. A newer zero mask clears the notice. The receiver expires
it after 30 seconds without renewal. Recovery still requires a healthy path.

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
their numbers. The [current TCP implementation](../src/tcp.cpp) uses a
16-segment window and aborts after 30 seconds without a path or with
stalled connection establishment or pending writes.

### UDP receipts

Use one increasing datagram index per sending endpoint across all flows
and services, starting at 1. The sender stops allocating after `2^48 - 1`.
A regular serial equals the index. Feedback modes use
`(index << 16) | sequence`, where each flow's sequence starts at 1 and
wraps modulo 65,536. The receive window deduplicates the most recent 8,192
indices and rejects older ones.

The [UDP receipt body](../src/udp.cpp) uses **little-endian** 64-bit words.
A standalone receipt carries its high serial in the big-endian header and
only the bitmap in the body. A piggybacked receipt starts the body with
`u64le(high) || u64le(bitmap)`. Bit 0 acknowledges `high`, bit `k` the
datagram `k` per-flow sequence steps earlier. Strip these words before
delivery. A receipt records a successful local socket send. The destination
application may still lose the datagram. Repairs are bounded by time,
cache space and budget. UDP can arrive out of order.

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
