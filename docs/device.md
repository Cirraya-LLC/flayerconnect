# Device identity and session keys

English · [简体中文](device.zh-CN.md) · [Record protocol](protocol.md) · [Metrics](metrics.md)

Use this mode when the two endpoints should authenticate one another with
independent keys and refresh their traffic key automatically. Each endpoint
pins exactly one peer. A single pairing can carry many numbered services
and paths. Give unrelated tunnels separate pairs. The pairing identifies
the two endpoints, never individual users behind them.

[Managed host networks](control.md) use one local identity per device and
network. A signed roster delivers individual peer pins. Each device pair
still negotiates its own traffic keys. This guide covers standalone pairs.

**Both endpoints need 0.3 or later with `device_tls=true`** in
`flayer version --json`. The default CLI build links OpenSSL 3.0 or newer.
`-DFLAYER_DEVICE_TLS=OFF` retains pre-shared key (PSK) tunnels and offline
device key generation. It rejects device-mode configurations. The routing
SDK has no TLS dependency.

## Run a local pair

Start a TCP service on `127.0.0.1:8080`. With `flayer` on your PATH,
run these commands in a private working directory. They create a new
directory and leave an existing `nodes` directory untouched.

```sh
umask 077
cat > pair.conf <<'EOF'
protocol tcp
auth device
rekey-seconds 30
service 1 127.0.0.1:18080 127.0.0.1:8080
rule 1 127.0.0.1/32 best all
path 1 local 127.0.0.1:0 127.0.0.1:24001
EOF
flayer pair pair.conf nodes
flayer check nodes/entry
flayer check nodes/exit
flayer device-id nodes/entry
flayer device-id nodes/exit
```

The two IDs must match. Run `flayer run nodes/exit` and
`flayer run nodes/entry` in separate terminals. After both report
`path-up id=1`, connect to `127.0.0.1:18080`. Keep the connection open
through a rotation. Send `SIGUSR1` to either process and check that the
`session_keys` row advances from `generation=1 rotations=0` to
`generation=2 rotations=1`. Process restart requires a new application
connection.

For the graphical setup, select **Key management → Device identity · TLS 1.3**.
In the Chinese terminal menu, choose `8`, then device pairing option `3`
for one host or `4` for two. The default setup still generates a PSK.
Both interfaces use the same private directories.

## Deploy independently

`pair` generates both private keys on one trusted provisioning host. Give
each host **only its own subdirectory**, over a confidential authenticated
channel. Each contains `flayer.local.conf` and its own `device.key`. Keep
directories private (0700) and files readable only by their owner (0600).
Never copy a complete pair to a relay.

To keep private keys on the hosts that will run them, start with two
otherwise compatible endpoint configurations. Run the following on **each**
host, inside the corresponding private configuration directory.

```sh
umask 077
flayer device-keygen device.key
flayer device-public device.key
```

The first command refuses to overwrite an existing file. Both print the same
64 lowercase hex digits of that host's public key. Verify the full keys
over a trusted independent channel. Replace `key-file` on **both** endpoints
with these lines, substituting the public key printed on the **other** host.

```text
device-key device.key
peer-key PEER_PUBLIC_KEY
rekey-seconds 3600
```

Key paths are relative to the configuration file. Run `flayer check` on
each directory. Confirm matching `device-id` values before deploying.
For a signed path permit, use this ID as the service argument of
`flayer grant`. The ID is the lowercase hex BLAKE2b-128 digest of
`FLPAIR01` followed by the raw entry and exit public keys, in that order.
It stays stable across restarts and rotations. A different device pairing
requires its own signed permit. Device mode appends `.permit-state.PAIR_ID`
to the config filename. Preserve these records even after a pin change.
Returning to a former peer still enforces that pair's latest accepted revision.
PSK continues to use the original `.permit-state` path.

## Sign the first path permit

`flayer pair` leaves path permits optional. To try them on the local pair
above, stop both endpoints and run the following once in the original
private directory. Revision 1 allows path 1 for one hour.

```sh
(
  set -e
  umask 077
  issuer=$(flayer signer issuer.key)
  pair_id=$(flayer device-id nodes/entry)
  test "$pair_id" = "$(flayer device-id nodes/exit)"
  expires=$(($(date +%s) + 3600))
  flayer grant issuer.key "$pair_id" 1 "$expires" 1 > path.permit
  for node in nodes/entry nodes/exit; do
    cp path.permit "$node/path.permit"
    printf '\npermit %s path.permit\n' "$issuer" >> "$node/flayer.local.conf"
    flayer check "$node"
  done
)
```

Start both endpoints again. Adding a `permit` line requires a restart.
For separate hosts, keep `issuer.key` on the trusted signing machine. Give
each endpoint only the verified issuer public key and the signed permit
for its pair. Put `permit ISSUER_PUBLIC_KEY path.permit` in its configuration
and run `flayer check` before starting it.

- To change the allowed paths for the same pair, atomically replace each
  permit with a higher signed revision. Use `SIGHUP` for standalone processes
  or [`flayer service reload-permit NAME`](service.md) for managed nodes.
  Verify the acknowledged revision and mask.
- To change pins under the same issuer, calculate `device-id` from the candidate
  configuration, provide a permit for that pair and reload the configuration
  as described below. A configuration reload alone retains the current
  permit when the pair is unchanged.
- Manage custom configurations with permits or revoked pins as named nodes
  or services. The console's saved tunnel editor expects a matching pair
  with only the selected mode's key files.

## Protected gateways and signed pools

The same `auth device` and optional `rekey-seconds` settings work in two
other plans. They never change an existing PSK deployment automatically.

- `flayer protect` pairs the two permanent processes and separately pairs
  each group's gateways. Two paths create three pairs with six different
  private keys. Compare the ID inside each pair. Each layer rotates independently.
- `flayer pool init` keeps both device private keys in the owner's private
  directory and writes one per endpoint. Staging and renewal preserve those
  identities. Give a client only its entry bundle via a trusted channel.
  Use a different deployment for each independent client. Publish only
  `public/latest.pool`. The signature authenticates topology updates. It
  does not validate the origin of a bundle or distribute new device pins.

## Revoke or replace a peer

1. On the endpoint you still control, replace the `peer-key` line with
   `peer-key revoked` in a private copy beside the live file. Validate
   the copy with `flayer check`.
2. For a [managed node](service.md), run `flayer service reload NAME --from PATH`
   with that copy to keep the saved configuration in sync. Run
   `flayer service metrics NAME` and verify that `session_keys.state` is `revoked`.
   For a standalone `flayer run` process, atomically replace the live file,
   send `SIGUSR2` and check for `reloaded`. Send `SIGUSR1` and verify
   `state=revoked`. If you cannot confirm revocation, stop the endpoint.
3. The local endpoint drops active keys, pending handshakes and application
   flows. It can start in the revoked state even if its device file is
   unavailable. A permit refresh cannot restore a revoked peer.
4. To restore access, pin the verified public key and reload again. The new
   handshake starts with a fresh process epoch. Replace a lost device's
   private key on a trusted host and update every affected peer. Changes
   to the local key, mode, cipher or rotation interval require a restart.

Revocation acts on the endpoint whose file was changed. Stop other copies
and update provisioning backups separately. Pool publications update paths
and do not distribute device trust decisions. For a stolen PSK replace it
on both ends. Rotating a session key cannot repair a compromised endpoint.

## What rotates

- The entry initiates a fresh mutually authenticated TLS 1.3 handshake.
  Both sides use pinned Ed25519 keys and ephemeral X25519. Tickets, session
  resumption and early data are disabled. The [TLS exporter](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5)
  supplies the 32-byte traffic key for the existing encrypted record codec.
  TLS carries the handshake. Application records retain FlayerConnect
  framing and the configured cipher. Device mode rejects `cipher none`.
- The shorter interval wins, from 5 to 86400 seconds, default 3600. Opening
  a record under the new key proves to the entry that the exit received
  its final handshake message. Normal rotation keeps application sockets,
  replay windows, path health and quota counters. A receiver can accept the
  previous key for up to three seconds from the same peer epoch.
- One exchange times out after ten seconds. Missing flights are retried with
  backoff on eligible paths. An existing key can cover a temporary disruption
  for at most 30 seconds past its scheduled rotation. On expiry the endpoint
  stops delivery and clears the old flows. A successful new handshake permits
  new application traffic. Never rely on lossless delivery during an outage.
- Session keys and ephemeral secrets are held in process memory. A later
  disclosure of a long-term signing key alone should not recover an erased
  past session key. This property depends on ephemeral secret disposal and
  endpoint integrity. The integration is experimental and has not undergone
  independent security review. Protect crash dumps, swaps and backups.
  Packet sizes, timing, addresses and handshake metadata remain observable.
  Use application TLS to protect traffic beyond the endpoints.

## Upgrade and verify

Upgrade one binary at a time using the existing `key-file` configuration.
A PSK peer uses the original data format. To enable device mode, provision
both ends, validate new permits and schedule a coordinated restart.
A device endpoint never retries with a PSK. To roll back, stop both
endpoints and restore the matching PSK configuration and permit state
before starting older binaries.

```sh
ctest --test-dir build -R '^(device_.*|session_keys)$' --output-on-failure
python3 -B tests/device_sessions.py build/flayer expiry
python3 -B tests/device_bench.py build/flayer --protocol tcp --rotations 2
python3 -B tests/device_bench.py build/flayer --protocol udp --rotations 2
python3 -B tests/duplex.py build/flayer --mode duplicate --device
```

With a trusted 0.2 executable, run
`python3 -B tests/upgrade.py BASELINE build/flayer --signed-pool --device`
to check mixed versions, signed pools and fixed relays.
The idle check verifies that both transports rotate without application
traffic before the next 30-second idle probe.
The expiry check blocks key exchange on loopback for about 35 seconds.
It covers TCP on TCP, TCP on UDP and UDP on UDP, including a fresh TCP
transport after the original key expires.
The benchmark measures process startup through both endpoints reporting a usable path,
including probes, and samples application round trips during rotations.
It reports observed local timings and handshake traffic, without a performance
threshold. With the [optional HTTP/3 dependencies](transport.md), add
`--device` to `tests/quic_http3.py` to keep a QUIC connection through a
relay change and rotation.
