# Multiple services and reverse paths

[简体中文](ports.zh-CN.md) · [First tunnel](quickstart.md) · [TCP backends](backend.md)

A pair can carry many ports of the same application protocol. They share
path probes, keys and path quotas. Each port has a stable ID, its own
source rules and its own target. Run separate pairs for TCP and UDP.

## Publish two services from a private host

Save this loopback example as `ports.conf` in a private working directory.
The public-facing process is called the **entry**. The **exit** runs next
to the application. Here the exit initiates the outer TCP connection.

```text
protocol tcp
service 20 127.0.0.1:18100-18101 127.0.0.1:8100-8101
rule 20 127.0.0.1/32 game 1
rule 21 127.0.0.1/32 bandwidth 1
reverse-path 1 office 127.0.0.1:24100 127.0.0.1:0
```

```sh
./build/flayer pair ports.conf office
./build/flayer check office/entry
./build/flayer check office/exit
./build/flayer explain office/entry 127.0.0.1 21
```

Start `flayer run office/entry` and `flayer run office/exit` in separate
terminals. Clients connect to `127.0.0.1:18100` and `127.0.0.1:18101`.
The two targets listen on ports 8100 and 8101. Port 24100 is for the
authenticated tunnel. The example accepts only local clients. Stop the
processes with Ctrl+C. Keep the new directories and keys private.

## Move the exit behind NAT

Replace the addresses with ones you control. For instance, an entry bound
to a cloud VM's private interface may have its own external port mapping.

```text
reverse-path 1 office 10.1.0.4:24100 10.2.0.5:0 198.51.100.10 192.0.2.20:34100
```

| Field | Meaning |
| --- | --- |
| `10.1.0.4:24100` | Entry's local TCP listener for this tunnel |
| `10.2.0.5:0` | Exit's local source IP, with an ephemeral port |
| `198.51.100.10` | Source IP the entry must see, after any NAT. Defaults to the exit's local IP |
| `192.0.2.20:34100` | Address the exit dials. Defaults to the entry's local listener |

The last two fields are optional in order. The entry checks a specific peer
IP and authenticates the tunnel. A changed NAT address requires updating
the expected source. Allow only the necessary ports and addresses in your
firewall. For remote clients, also choose an explicit service listener on
the entry and restrict `rule` to their allowed CIDRs. The application is
responsible for protecting the client-to-entry and exit-to-target legs.
No firewall, router or external DNS changes are made by `pair`.

Distribute only the appropriate node directory to each machine. The
generated `reverse-path` lines use the same **local, peer** order as
ordinary `path` entries. The entry's peer port is zero and the exit's local
port is zero. The two optional NAT fields above belong to the manifest only.

## ID and failure rules

- `service FIRST_ID LISTEN TARGET` pairs equal-length, ascending port ranges
  of up to 256 ports. IDs may span 1 through 65535. For instance, ID 21
  above maps 18101 to 8101. `rule 20-21 127.0.0.1/32 auto all` applies to
  both IDs. The first matching rule wins. An unmatched client is denied.
- `pair`, `protect` and `pool init` expand ranges before writing node configurations.
  Use explicit IDs when editing the resulting files. Keep IDs consistent on
  both ends. A legacy unnumbered tunnel needs a coordinated restart on both
  ends to become numbered. Changing a live path's TCP direction also
  requires a restart.
- Combine `path` and `reverse-path` on the same pair for redundancy.
  Reverse paths require TCP transport. For a UDP service add `transport tcp`.
  A TCP connection can delay later UDP packets during loss recovery.
  Dynamic topology and `protect` gateway paths use their own connection
  directions. The reverse option applies to fixed endpoint paths.
- A surviving authorized path can carry an existing session across a
  relay outage. Loss of the application or a process holding its socket
  can still end that session. [TCP failover](backend.md) selects a target
  during connection setup. With a [UDP health pool](udp-backend.md), losing
  the target closes the mapping. A later datagram can start a new one.

Run `ctest --test-dir build -R 'service_ranges|reverse_path' --output-on-failure`
to reproduce the loopback checks. The second test uses a local TCP relay to
model a public port mapping. It does not exercise a physical NAT router.
