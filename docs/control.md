# Self-hosted device networks

[简体中文](control.zh-CN.md) · [Project home](../README.md) · [Offline host networks](overlay.md) · [Metrics](metrics.md)

A network owner can invite, approve and withdraw individual devices.
The owner manages policy locally. Each node periodically fetches signed
membership, chooses its own paths and exchanges traffic directly with its peers.
Existing offline `network init` installations continue to work.

**New managed networks deny communication by default.** Approval admits a
device. Group rules authorize two-way access to a whole host. Protect services
on the virtual addresses with a firewall, including wildcard listeners.
An organization name labels a local registry. Each owner directory controls
one independent network. The OS account holding that directory has administrative
authority. User login, delegated administration, per-port group rules and
cross-organization sharing remain outside this version.

## Local walkthrough

Install `flayer` with its `share/flayer` resources and place its `bin` directory
on `PATH`. Check for `control` and `device_tls` both set to `true` in
`flayer version --json`. Management commands use Python 3.10+ with the standard
`ssl` and `sqlite3` modules and TLS 1.3. `-DFLAYER_HTTPS=OFF` affects signed
pool downloads only. The controller always uses HTTPS.
`-DFLAYER_DEVICE_TLS=OFF` disables managed networks.

Use two terminals in the same new, private directory outside the checkout
(mode 0700). These steps use loopback only and need no network administration
privileges or TUN device. If the port is occupied, pick a new one at initialization.

### 1. Start the controller

In terminal one, wait for `ready` and leave the process running.

```sh
umask 077
flayer version --json
flayer control init owner --organization studio --url https://127.0.0.1:44443 \
  --ipv4 100.80.0.0/24 --ipv6 fd42:1234::/64 --lease 3600
flayer control serve owner
```

`init` creates a membership signing key, a separate self-signed HTTPS
certificate and a SQLite registry. `serve` listens on loopback by default
and handles only device enrollment and synchronization. Use local owner
commands for approvals and policy changes.

### 2. Invite and verify devices

In terminal two, issue a single-use invitation. The first device needs approval.

```sh
umask 077
flayer control invite owner east 127.0.0.1:21000 east.invite --slot 1
flayer join east.invite east
flayer status east
flayer control show owner east
```

Expect `pending` for east. Compare `public` from the device with `key` in
the owner view. In a deployment, get the device public key over an independent
trusted channel and verify ownership before approval. This example reads it
from the local demo directory. The second example preapproves west with
`--auto`. The first holder to redeem that invitation acquires the identity.
Only preapprove invitations you can deliver securely.

```sh
east_key=$(flayer device-public east/device.key)
flayer control approve owner east --key "$east_key"
flayer sync east
flayer control invite owner west 127.0.0.1:22000 west.invite --slot 2 --auto
flayer join - west < west.invite
flayer sync east
flayer control access owner east west
flayer control list owner --json
```

Both devices should now be `active`, with `100.80.0.1` assigned to east and
`100.80.0.2` to west. Expect `deny default-deny` from `access`.
An active cached membership can outlast a device going offline.

### 3. Preview and publish group rules

Export the current policy. Keep its network ID, organization, schema and
revision intact. This change permits the operators group to communicate
with the storage group in both directions.

```sh
flayer control policy owner --json > policy.json
python3 - <<'PY'
import json
from pathlib import Path

path = Path("policy.json")
policy = json.loads(path.read_text())
policy["groups"] = {"operators": ["east"], "storage": ["west"]}
policy["allow"] = [["operators", "storage"]]
path.write_text(json.dumps(policy, indent=2) + "\n")
PY
flayer control policy owner policy.json
flayer control policy owner policy.json --apply
flayer control access owner west east
flayer sync east
flayer sync west
flayer check east
flayer network show east --json
flayer network route east 100.80.0.2
flayer network route west fd42:1234::1
```

Check that the preview adds only `east west` before running the line with
`--apply`. Expect `allow group-allow operators storage` after publication.
Use the same private regular file (mode 0600, owned by you) for preview and
apply. Export again and review the changes if another operation advances the
revision. `network route` checks the signed cache. Actual connectivity also
needs an interface, a successful handshake, a usable path and firewall access.

### 4. Block a pair and withdraw a device

The final operation revokes west. Save this step for last if you want to
try the devices on separate machines first.

```sh
flayer control block owner east west
flayer control access owner east west
flayer sync east
flayer sync west
flayer control allow owner east west
flayer control mode owner east adaptive
flayer sync east
flayer sync west
flayer control revoke owner west
flayer sync east
flayer sync west
flayer status west --json
flayer control events owner --json
```

The first `access` should report `deny blocked`. `allow` clears that manual
block and restores group policy evaluation. At the end, expect `revoked`
on west. East has withdrawn west's pin. Stop the example controller with
Ctrl+C. Keep credentials and logs out of Git and dispose of the test
directory and invitations securely.

## Run on separate hosts

1. Initialize with an `https://HOST:PORT` reachable from all devices.
   The port is mandatory. Run `flayer control serve OWNER --bind IP` on a
   concrete local unicast address. A DNS name is fine in the URL. Arrange DNS
   and firewall access separately. Clients pin the exact certificate and
   reject redirects, so connect directly to the controller.
2. Invite each host with its own assigned, mutually reachable underlay
   address. The example loopback addresses only work locally. Send each
   device its own invitation over a confidential authenticated channel.
   Run `flayer join INVITATION NODE` there. The device generates its private
   key locally and sends its public key and a sync credential. Keep the
   owner directory and signing key on the control host.
3. Approve the devices and publish access on the controller. Run
   `flayer sync NODE`, `flayer check NODE` and `flayer doctor NODE` locally
   on each device. Verify that virtual addresses do not overlap other networks,
   underlay ports are available and host firewalls enforce your intended scope.
4. Use `flayer up NODE` if the same account already has permission to set up
   the interface. It synchronizes before starting the native process and
   attaches a background sync helper that exits with it. To separate privileges,
   prefer `flayer sync NODE --watch` as the directory owner and grant the
   trusted native `flayer run NODE` process the required network permissions.
   Avoid running `up` under a different account or granting system network
   privileges to Python or the GUI.
5. Linux requires `/dev/net/tun` and `CAP_NET_ADMIN` in the target namespace.
   The macOS utun implementation still needs privileged field testing.
   Review [interface and route requirements](overlay.md). `ready` indicates
   local startup. After both sides report `path-up`, test connectivity in
   both directions using a service or a peer's virtual address.

### Parameters and limits

| Option | Behavior |
| --- | --- |
| `init --organization NAME` | Defaults to `local`. A random network ID, signing key and separate registry isolate each network. |
| `--ipv4 CIDR`, `--ipv6 CIDR` | Private or shared IPv4 and IPv6 ULA. Longest prefixes /30 and /126. Omitting both sets IPv4 only, `100.80.0.0/24`. Only /32 and /128 host routes are installed. |
| `--transport udp\|tcp`, `--mtu N` | Defaults to UDP and 1280. MTU range 1280–1500. Transport and pool settings apply to the whole network. |
| `--access deny\|allow` | Default `deny`. Explicit `allow` enables communication between all active devices by default, including future members. |
| `--mode MODE` | Initial outbound policy, default `best`. Change one device with `control mode OWNER NAME MODE`. Choices are `auto`, `game`, `bandwidth`, `stable`, `cost`, `economy`, `best`, `duplicate`, `adaptive` and `stripe`. |
| `invite --ttl N` | Invitation validity 1–86400 seconds, default 600. Single use. Expiration leaves an already redeemed request pending. |
| `--slot N` | Stable address offset 1–254 within the pools. Defaults to the first free slot. Up to 32 reserved names including previously published, withdrawn devices. |
| `--link IP:BASE` | Append a path after the primary, 1–32 total per device. Use the same IP family in each position on all devices. Use `[IP]:BASE` for IPv6. |
| `init --lease N` | Signed authorization lifetime 5–86400 seconds, default 3600. Keep clocks accurate. |
| `sync --watch`, `up --interval N` | Default to a quarter of the lease, rounded down and bounded to 1–5 seconds. Pending devices wait one second. Set `--interval` to a fixed 1–3600 seconds, allowing time for renewal and retries. |

A listener uses its local `BASE + remote slot − 1`. For UDP both ends listen.
For TCP the lexicographically earlier name dials, with case-sensitive ordering.
The UDP example uses 21001 on east and 22000 on west. Reserve enough ports
and limit underlay sources. Direct connectivity is the default. Add
[a relay plan](relay-plan.md) for UDP registration or a fixed chain.
For LANs and exits, combine [owner grants](control-routes.md) with
[each node's local plan](gateways.md). Internal DNS is a separate local opt-in.

## Authorization and operations

- Use 1–40 ASCII letters, digits, underscores or hyphens for devices, groups
  and organization names. Device names and group names must each be unique
  ignoring case. Define up to 32 groups of previously published device names.
  Membership may overlap. For an intra-group rule write `[["team","team"]]`.
  Rules are symmetric. The same group pair cannot appear in both lists.
- Inactive membership takes precedence, followed by a manual block, group
  denials, group allows and the default. `control access OWNER A B` explains
  a decision. `control show OWNER NAME --json` lists effective peers, group
  names and explicit blocks. A preview lists changes among active devices.
  Even blocked members can see published names, addresses and underlay
  endpoints in the signed configuration that reserves their host routes.
- `control revoke OWNER NAME` can cancel invitations and pending approvals.
  To replace a published device, revoke it, verify withdrawal on the other
  nodes and re-invite the same name with its original links and slot.
  Use a new device directory. The replacement inherits group memberships,
  blocks and path mode for that name. A later invitation can reclaim an
  expired or withdrawn reservation that was never published. Published
  names keep their slots to prevent an unrelated device taking over an address.
- `control events OWNER --json` returns the latest 256 management events.
  `last_seen` is a sampled sync time. `reported_revision` is a client's
  report of its cache. Neither proves adoption by the native process.
  Send `SIGUSR1` and inspect [`flayer metrics`](metrics.md) for applied and
  observed revisions, expiry and update errors.
- Native processes check for signed updates every 500 ms or on `SIGUSR2`.
  If adding a peer fails because of a port or route conflict, verified
  withdrawals take effect first. Unaffected peers keep their old deadline
  while the process retries. Linux rolls back confirmed route additions.
  A concurrent conflict during a macOS route update can require a node restart.
- Online nodes enforce a withdrawal when each verifies it. An offline node
  can continue using a valid cache. At expiration it stops passing traffic
  and retains installed host routes. A valid renewal can restore forwarding.
  After shutdown, existing system routes decide where traffic goes.
  For immediate containment, also block a lost device on hosts or firewalls
  you control.
- Protect `device.key`, `trust.local.conf`, `client.json`, `membership.signed`
  and `.membership-state`. Inconsistent signed copies prevent a new process
  starting. Keep the directory and try `sync`, including after a lost join
  response. Restoring an old backup or removing both copies defeats rollback
  protection. Never clone a node directory onto another device.
- The controller holds an online signing key. Its pinned HTTPS leaf lasts
  about two years. There is no automated certificate or signing-root rotation
  or replicated controller. Stop the controller before backing up its complete
  directory. Keep the database, keys and certificate together. Plan for
  reprovisioning and enrollment before expiry. Existing offline deployments
  keep their configuration. Migration requires fresh registrations with
  separate addresses and ports.
