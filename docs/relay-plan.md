# Plan relays for an overlay pair

[简体中文](relay-plan.zh-CN.md) · [Offline networks](overlay.md) · [Managed devices](control.md)

Use `flayer network relay-plan PLAN DIRECTORY` on a trusted provisioning host.
One plan connects one pair of existing nodes. Choose fixed hops when the
neighbor addresses are stable. Choose UDP registration when one or both
nodes need to discover their translated addresses.

The command writes a new private directory and refuses to replace an existing
path. It checks each server configuration offline. It does not read your node
directories, start a server, grant access or reserve a path. Verify the node
names, transport and path IDs against the deployed network before installing
any files. Paths pinned by a resource permit cannot be redirected.

## Identify the pair

For a fresh test, save this as `hosts.plan` in an empty private directory.
Run `flayer network init hosts.plan hosts` once. Existing networks keep
their original keys and directories. Replace all documentation addresses
before deployment.

```text
ipv4 100.80.0.0/24
ipv6 fd42:1234::/64
transport udp
mode best
node a 192.0.2.11:21000 1
node b 192.0.2.12:22000 2
link a 2 192.0.2.11:23000
link b 2 192.0.2.12:24000
```

Use the exact underlay bind addresses for this peer and path. Offline nodes
list them in the peer's `.conf` file. A listener's port is its own base plus
the other node's slot minus one. Here, `a` listens on 21001 for `b`, and `b`
on 22000 for `a`. Path 2 uses 23001 and 24000. List the names in ascending
ASCII order. All addresses in one plan must use the same IP family. Write
IPv6 endpoints as `[2001:db8::1]:21001`.

## Fixed chain

Save this as `fixed.plan`. The two `relay` lines follow the order from `a` to
`b`. One to six hops are supported. Each listener needs a distinct endpoint.
Only path 1 changes here. Path 2 remains eligible for direct traffic. To use
path 2 only for backup, add `standby b 2` to node a's local fragment and
`standby a 2` to node b's. Leave these lines out of the relay plan.

```text
transport udp
pair a 192.0.2.11:21001 b 192.0.2.12:22000
path 1
relay 198.51.100.21:31000
relay 198.51.100.22:31000
```

```sh
flayer network relay-plan fixed.plan fixed
flayer check fixed/relay-1.conf
flayer check fixed/relay-2.conf
```

Give each relay host its own numbered file. Run `flayer run relay-2.conf`
on the second host, then `flayer run relay-1.conf` on the first. Each UDP hop
checks the exact source address and port of its two neighbors. Keep these
bindings stable in both directions. Restrict firewall access to those neighbors.

For a TCP network use `transport tcp` in both plans and
`pair a 192.0.2.11:0 b 192.0.2.12:22000`. The first node dials from an
ephemeral port. Each relay accepts the preceding IP, then dials the next
listener using its own listen IP as `target-source`. The final node matches
the last relay's IP with port zero. The relay hosts need no device keys.

## UDP registration with a standby relay

Alternatively, save this as `nat.plan`. Allocate two existing UDP paths
with the server's address family. `path 1` tries direct delivery. `fallback`
gives path 2 and the server's positive forwarding budget in bytes. Use the
server's actual listen port, with no slot offset.

```text
transport udp
pair a 192.0.2.11:21001 b 192.0.2.12:22000
path 1
rendezvous 203.0.113.20:25000
fallback 2 10485760
scope a 203.0.113.12/32
scope b 203.0.113.11/32
```

```sh
flayer network relay-plan nat.plan nat
flayer check nat/server/register.conf
```

`scope a` limits which observed **peer** addresses `a` accepts for direct
probes. Here `b` appears to `a` as `203.0.113.12`. Use the narrowest
appropriate network in canonical CIDR form. These scopes apply to direct
candidates. A rejected candidate can still leave the authenticated standby
path available.

Give only `nat/server/` to this pair's registration host and run
`flayer run server/register.conf` there. A fresh 32-byte key is shared by
this server and both nodes. It protects registration independently of the
device credentials. The server sees mapped addresses and traffic sizes.
Keep the key private and use a separate server instance and endpoint per pair.

The 10 MiB example limits total forwarded bytes in both directions for this
server process, including probes and framing. It excludes registration
messages and outer IP/UDP headers. Restarting the server resets the counter.
Registration can continue after the forwarding budget runs out. If UDP is
blocked, both paths can fail.

## Install and check the nodes

On fresh **offline** directories with no local overrides, run this snippet
using `sh`. Set `plan=nat` for the registration example. Select only one of
the two plans. The snippet stops on existing files. Check both directories
before distributing either of them.

```sh
(
set -eC
umask 077
plan=fixed
for node in a b
do
    src="$plan/nodes/$node"
    if [ "$plan" = nat ]
    then
        for key in "$src"/rv-*.key
        do
            cat "$key" > "hosts/$node/$(basename "$key")"
        done
    fi
    cat "$src/network.local.conf" > "hosts/$node/network.local.conf"
    flayer check "hosts/$node"
done
)
```

On an existing or managed node, deliver only its own `nodes/NAME/` files
over a trusted channel. Keep the directory at 0700 and files at 0600. Copy
each generated `rv-*.key` alongside `network.local.conf`, preserving its
basename. Back up the current files privately. Merge the fragment with
existing settings, keeping only one of `relay`, `punch` or `via` per peer
and path. Preserve unrelated routes, DNS and quotas. Run
`flayer check NODE`, then `flayer doctor NODE` on the destination host.

Start or restart the nodes using `flayer run NODE` for offline networks or
the normal [managed startup procedure](control.md). On both ends, exchange
traffic over the virtual IPs. Send `SIGUSR1` to each node and compare the
`network_path` lines before and after traffic. Check the path ID, `kind`,
`standby` and the change in `tx_payload_bytes`. A standby path can carry
probes while delivering no application traffic.

Test failure and recovery on a private network. Stop a middle hop, verify
the remaining path carries new traffic and restart the hop. An established
direct UDP path can outlive the registration server until mappings change.
Losing the server also removes its fallback. For rollback restore the saved
local files on both nodes, check and restart. For key rotation generate a
fresh registration plan and coordinate replacement on all three hosts.
Keep all generated material out of version control.

Run `ctest --test-dir build -R '^overlay_relays$' --output-on-failure` to
exercise dual-stack packets, interrupted TCP and UDP chains, registration,
fallback and managed access changes. This loopback test uses inherited packet
descriptors and requires no privileged interface changes.
