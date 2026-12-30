# Managed subnet and exit grants

[简体中文](control-routes.zh-CN.md) · [Device enrollment and policy](control.md) · [Gateway setup](gateways.md)

In 0.6 a routed connection needs **device access, an owner grant and local
consent on both devices**. The gateway must also have a working path to the
destination and a return path. The controller does not configure OS forwarding,
NAT or firewall rules.

This example continues after step 3 of the [control walkthrough](control.md).
`owner` is the controller directory, `west` is the gateway and `east` is the
client. Run each command on the indicated machine, from the parent of its
private directory. Substitute your own names, addresses and approved LAN.
With the loopback example you can complete the configuration checks and
withdrawal without starting a TUN interface.

## 1. Upgrade a 0.5 network

1. Schedule a maintenance window shorter than the remaining membership leases.
   Stop the old controller and pause owner edits. Back up the entire private
   directory, including the SQLite database, signing key, TLS key and certificate.
   Keep the backup outside the repository. Run this on the controller.

   ```sh
   umask 077
   backup=$(mktemp -d ./owner-0.5.XXXXXXXX) && cp -Rp owner "$backup/owner"
   ```

2. Install the 0.6 binary and matching `share/flayer` on the controller and
   devices. Check `flayer version --json` for `control` and `device_tls` set to
   `true`. Preserve the existing owner and device directories. Do not rerun
   `init` or `join`.
3. Restart the controller with its original bind address. For the loopback
   example run `flayer control serve owner` in a separate terminal. Wait for
   `ready`. The first successful write transaction, including a sync request,
   upgrades the registry in place. Reading the old registry leaves it unchanged.
   No route grants are added during migration.
4. Before the first grant, upgrade and restart both participants, including
   their sync helpers. A 0.5 client can still read membership without route
   entries. It rejects new `route` and `export` entries, leaving its old cache
   to expire. Keep one controller version in service. Restoring an earlier
   database can roll back revisions that devices have already accepted.

## 2. Authorize one subnet on the controller

```sh
flayer control list owner --json
flayer control access owner west east
flayer control routes owner --json
```

Confirm both devices are `active` and the pair is allowed. If denied, review
the [group policy](control.md) first. A route can be recorded while the pair
is denied and become effective later when the policy changes. A grant never
opens host access by itself.

The argument order is `control route OWNER GATEWAY CLIENT CIDR`. Grant the
smallest necessary prefix. The example uses a LAN reachable from west.

```sh
flayer control route owner west east 10.27.8.0/24 --json
flayer control routes owner
flayer control events owner --json
```

Expect `west east 10.27.8.0/24 allow group-allow` with the walkthrough's policy.
Each successful edit advances the shared revision and records a `route` or
`unroute` event. Re-export any pending policy draft after a route edit.
The controller signs `route west 10.27.8.0/24` for east and
`export east 10.27.8.0/24` for west. Other devices receive neither line.

- Use aligned RFC 1918, `100.64.0.0/10` or IPv6 ULA subnets. Single-host
  `/32` and `/128` grants work. The network needs a pool in that family.
  Exclude the virtual pools, underlay endpoints and controller address.
  For a controller hostname check all resolved addresses and track changes.
- The limit is 128 grants per network. A client cannot import overlapping
  subnets or import a subnet it exports. One gateway can export the same LAN
  to several clients with separate grants.

## 3. Opt in on each device

Run these examples once for **new** `network.local.conf` files. For existing
files merge the indicated lines, preserving other settings. Use a regular
file owned by the device account, mode 0600, with no symbolic or hard links.
Use the canonical CIDR from `control routes`. Keep signed files intact.

On west, export to east.

```sh
flayer sync west
(
  umask 077
  set -C
  printf '%s\n' 'export east 10.27.8.0/24' > west/network.local.conf
)
flayer check west
flayer status west --json
flayer network show west --json
```

On east, import from west.

```sh
flayer sync east
(
  umask 077
  set -C
  printf '%s\n' 'route west 10.27.8.0/24' > east/network.local.conf
)
flayer check east
flayer status east --json
flayer network show east --json
flayer network route east 10.27.8.10
```

Confirm both caches have active leases and have reached the grant revision.
In `network show`, find the matching `routes` row on each side. Expect
`export=true` on west and `export=false` on east. All three fields below
should be true on both devices.

| Field | Meaning when true |
| --- | --- |
| `requested` | This node opted in through its local file. |
| `granted` | The signed cache authorizes this peer, direction and prefix. |
| `effective` | Both conditions hold and local policy permits a path to the peer. |

Expect `peer=west` from the route lookup. These checks read local files
without sending a packet or inspecting the running process.

### Optional public exit

Private subnets require their own grants even with an exit. A client can
use one exit per family and cannot also serve that family. For dual stack,
grant both families on the controller.

```sh
flayer control route owner west east 0.0.0.0/0
flayer control route owner west east ::/0
```

Add one matching line to each local file. Use only the row you intend.

| Owner grants | `east/network.local.conf` | `west/network.local.conf` |
| --- | --- | --- |
| `0.0.0.0/0` | `exit west ipv4` | `serve-exit east ipv4` |
| `::/0` | `exit west ipv6` | `serve-exit east ipv6` |
| Both | `exit west both` | `serve-exit east both` |

Repeat `sync` and `check` on each device. Linux automatic exit routing
selects traffic sourced from the client's virtual address. The ordinary
system default stays in place. On macOS the client needs `external-routes`
and administrator-managed routing. That option also leaves imported subnet
routes to the administrator. See [gateway setup](gateways.md) before starting.

## 4. Start and verify forwarding

For separate hosts, prepare forwarding, return routes or NAT and a restrictive
firewall on west. Restart each node after local file edits. With interface
permissions, run `flayer up west` on the gateway and `flayer up east` on the
client. For separate privileges use `flayer sync NODE --watch` as the device
owner and `flayer run NODE` as the authorized native process.

Wait for `path-up`. On the Linux client, check the route without sending
traffic. Replace the source with east's assigned virtual address.

```sh
ip route get 10.27.8.10 from 100.80.0.1
```

Verify the expected TUN interface, then try a permitted service on the LAN.
For an exit, bind a test application to the virtual source and check the
observed source at a destination you control. A successful lookup alone
does not establish reachability.

## 5. Withdraw and confirm

On the controller, remove the exact grant. Run the two optional exit removals
only for families previously granted.

```sh
flayer control route owner west east 10.27.8.0/24 --remove
# flayer control route owner west east 0.0.0.0/0 --remove
# flayer control route owner west east ::/0 --remove
flayer control routes owner --json
flayer control events owner --json
```

Run `flayer sync west` and `flayer sync east` on their respective hosts.
Check the new revisions with `flayer status NODE --json`. With the local
lines still in place, `flayer network show NODE --json` should now show
`requested=true`, `granted=false` and `effective=false` for that prefix. The lookup
`flayer network route east 10.27.8.10` should now fail. Use `SIGUSR1` on each
native process to check applied revisions in [metrics](metrics.md).
An offline node can keep using its last valid lease until it expires.
For immediate containment, enforce a local firewall block as well.

The client can retain a requested OS route and drop packets after permission
is withdrawn. To retire it, remove the matching local lines on both nodes,
restart them and review any externally managed routes. Check where the OS
will send traffic once the route disappears.

## Troubleshooting

| Symptom | Action |
| --- | --- |
| `deny blocked` or `deny group-deny` | Check `control access owner west east`. A manual block or matching deny group suspends grants. `control allow owner west east` only clears a manual block. Review retained grants before restoring access. |
| Replaced device has no grants | Revoking either device deletes its grants. Verify the new identity and approve routes again, even if it reuses the name. |
| Lookup fails after a grant | Compare peer names, direction, canonical CIDR, family and local opt-in. Check the signed revision, expiry, clock and sync errors on both devices. |
| Lookup succeeds but packets fail | Check native process revisions, path health, existing interface and route conflicts, source selection, forwarding, firewall and the return path. Restart after local edits. |
| Older client rejects a signed update | Upgrade the binary and its resources together and sync again. Preserve `membership.signed` and `.membership-state` for rollback protection. |
