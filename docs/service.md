# Run one node in the background

English · [简体中文](service.zh-CN.md) · [Offline preflight](doctor.md) · [Usage](usage.md)

`flayer service` registers a single configuration with the current user's
service manager. The manager runs the installed `flayer run CONFIG` directly.
You can close the terminal and use a different terminal under the same
account to manage the node. Python 3.10+ is needed for the management command.
The GUI and terminal menu continue to own only the processes they start.

This command manages a single configuration file. For a network directory,
follow the [node startup procedure](overlay.md), run a separate [sync helper](control.md)
if managed and review [gateway privileges and rollback](gateways.md).
Installing the user service grants no additional network permissions.

## Register and start

Use a stable executable path and a trusted configuration file, or a single
node directory containing `flayer.local.conf`. For a pair or gateway group,
select the directory for the node on this machine. Stop any foreground
copy using the same ports. In this example, `office` names the registration.

```sh
node="$HOME/Flayer nodes/entry"
flayer service check "$node"
flayer service install office "$node"
flayer service start office
flayer service status office --json
flayer service enable office
```

- Use a short name of 1–48 lowercase ASCII letters, digits, underscores or
  hyphens, starting with a letter or digit. Avoid sensitive names.
- Use an operator-owned regular config of at most 1 MiB with mode 600 and
  no links. Keep it in a trusted directory, preferably mode 700, outside
  the [private service directory](#platform-and-storage). That directory
  and its subdirectories are reserved for logs and records for all registrations.
  Protect all referenced files as well. The executable and enclosing directories
  must belong to this account or root and deny writes by group and others.
  Use a trusted PATH and HOME. Do not use sudo.
- `check` runs the native configuration check privately without contacting a
  manager. It cannot check port availability or remote connectivity.
  Use `flayer doctor "$node"` for more detail.
- `install` registers a stopped node. Add `--autostart` to also enable startup
  with the next user session. Add `--no-restart` to turn off automatic
  failure retries. Repeating the same install leaves the job alone.
  Conflicting names or settings fail. To move the executable or config
  or change retry policy, uninstall, register again and start.
- `start` waits for a fresh native `ready` line when starting a process.
  Check the actual application separately. A running process can still
  lack a usable path.

## Change the running node

Prefer a **separate candidate beside the live file**. Prepare it with the
same ownership and permissions. Keep the original configuration path stable
so relative keys and saved permission revisions remain associated with it.

```sh
flayer service reload office --from "$node/next.conf"
flayer service status office
```

The command checks the candidate, replaces the live file atomically and
checks again at the live path. It asks the manager to send SIGUSR2 to the
registered service, waits for `reloaded` or `reload-rejected`, then verifies
the process identity. A port conflict can still fail after validation.
On rejection the previous accepted file is restored and the candidate is
left intact. If the live file differs from the saved version before staging,
`--from` refuses to replace it.

If you already edited the live file, use `flayer service reload office`.
A rejected direct edit is saved as `office.rejected-*` in the private
service directory before restoration. Restoration checks for intervening
edits and stops on a mismatch. Use one writer per config. A second editor,
independent signal, automatic restart, interrupted command or disk error
can make the live file and running process disagree. Registration saves
the initial file. After an acknowledged start, restart or reload the command
rereads the live file before updating the saved copy. If the contents have
changed since validation, the command reports an error and leaves the newer
edit and the previous saved copy in place. The process may already be using
that edit. Inspect the file and the running service before retrying.
This covers only the config file. Keys, permits,
revision records, quotas, remote nodes and open connections have their
own lifetimes.

The acknowledgement window is five seconds and at most 1 MiB of new log
data. If signal delivery times out, the reply is missing, or the process
identity cannot be confirmed, the node may already be using the candidate.
An automatic restart can load the new file even before the signal is sent.
The command reports an error and leaves the live file and the saved copy
in place. Check status, inspect the private log and test a request.
To confirm the reviewed live file, retry
`flayer service reload office` without `--from`. To revert to the saved
copy, stop the node and [restore it](#restore-a-stopped-node). Stopping
closes existing connections.

## Apply a signed path permit

For a new device pair, [sign and install the first permit](device.md#sign-the-first-path-permit)
before starting both nodes.

Use `reload-permit` on each running `entry` or `exit` with a configured
`permit`. Replace the referenced permit file atomically with a signed,
unexpired statement for that endpoint and a **higher revision**. Leave
the node configuration unchanged.

```sh
flayer service reload-permit office
```

An acknowledgement such as `permit revision=42 mask=0` confirms that the
endpoint accepted revision 42 and withdrew every path. A nonzero mask sets
the permitted paths. Local rules, quotas and path health still apply.
To restore access, publish a newer grant and run the command again.
An already running node rejects a repeated revision.

Ordinary `service reload` updates configuration. It can succeed while the
previous permit remains active. Use that command for a `peer-key revoked`
edit. A permit cannot restore a revoked peer. Finish pending configuration
changes before applying a permit.

`reload-permit` checks the accepted configuration and requests a fresh
SIGUSR1 snapshot to confirm the running role. It then asks the manager to
send SIGHUP, checks the PID and matches a new acknowledgement against the
signed file and the node's saved revision record. Each reply has the same
five-second, 1 MiB limit as a configuration reload. The command never
restores an older permit. A timeout or process change can leave the outcome
uncertain. Inspect `service status`, the private log and application traffic
before publishing another revision.

## Restore a stopped node

When the live file was deleted or damaged, stop the job and restore the
last configuration accepted through this command. Inspect the result before
starting again.

```sh
flayer service stop office
flayer service restore office
flayer service check "$node"
flayer service start office
```

`restore` checks the saved file beside the node, keeps a displaced private
file as `office.rejected-*` and checks the final path again. It refuses a
running or transitioning service, links and files that fail the usual
ownership, size and permission checks. The restored file is private.
Restoration leaves login policy unchanged and starts no process.
An accepted configuration may depend on a key, permit or quota file that
has since changed. Review those resources separately.

If installation or removal was interrupted, `status` may show `unregistered`
while `office.accepted` remains in the [private service directory](#platform-and-storage).
That file blocks a new registration under the same name. Keep it private.
Verify the job is stopped and the unit and login item are gone before moving
the saved copy to a separate private directory. Keep the original bytes for
recovery and validate a working copy beside the node before registering again.

## Stop or remove

| Command | Effect |
| --- | --- |
| `flayer service stop office` | Stop the node now. Keep registration and login policy. |
| `flayer service start office` | Start now. An already running node keeps its PID. |
| `flayer service restart office` | Check the file, stop and start. Use for changes that require a new process. |
| `flayer service disable office` | Remove login startup. The running node continues. |
| `flayer service enable office` | Enable future login startup. Start separately for this session. |
| `flayer service uninstall office` | Stop, remove startup and unregister. Keep the original node files, log and rejected edits. |

`status NAME --json` reports schema version 1, manager, registration,
state, PID or null, requested startup and failure retry policy. An absent
registration reports `unregistered`. A successful query exits 0 even when
stopped or failed. Operation errors exit 1 and invalid arguments exit 2.
The report omits paths, configuration contents and raw manager output.

## Inspect a local problem

```sh
flayer service logs office --lines 20
flayer service metrics office
flayer service metrics office --format prometheus
```

`logs` is for the service owner. Keep its output private. It can include
addresses, paths and parser errors. It reads the last 64 KiB even for a
stopped registration, skips partial boundary lines and emits one escaped
JSON string per complete line. The default is 30 lines, allowed range
1–200. Lines longer than 1024 bytes are shortened with `...`.

`metrics` asks the manager for a new SIGUSR1 snapshot from a running job.
It checks the PID, reads only new output within the acknowledgement window
and passes the sample to [flayer metrics](metrics.md). A failed request
returns an error instead of returning a previous snapshot. JSON is the
default. Neither command opens a network listener or schedules polling.

## Platform and storage

- **Linux** requires an active [systemd user manager](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
  with `--kill-whom=main` support (systemd 252+). Paths can include spaces.
  For [systemd 252 compatibility](https://github.com/systemd/systemd/blob/v252/src/core/load-fragment.c#L862-L881)
  keep quotes and backslashes out of the executable path. The unit is
  `$XDG_CONFIG_HOME/systemd/user/flayer-office.service` and private files are
  under `$XDG_CONFIG_HOME/flayer/services/`. The default config root is
  `~/.config`. Keep it consistent with the user manager. The unit retries
  failures after 15 seconds and allows four starts in two minutes. After a
  rate limit, correct the cause and retry once the window passes.
  The host controls whether the user manager survives logout or starts
  at boot. This command leaves that policy unchanged.
- **macOS** requires a graphical login and uses a
  [per-user LaunchAgent](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html)
  in `gui/UID`. The manual plist and private records live in
  `~/Library/Application Support/FlayerConnect/services/`.
  Enabling adds a matching `~/Library/LaunchAgents/org.flayerconnect.office.plist`
  for future logins. Failure retries use a 30-second throttle and may
  continue until stopped. System login restrictions still apply. The
  command rejects an unrecognized job origin or `launchctl print` format.

Both managers write stdout and stderr to `office.log` in the private
service directory. The file may contain local addresses, paths and errors.
Keep all service files private. **Logs append without automatic rotation.**
Monitor space and arrange retention. For manual rotation, stop, move
the log into private storage and start again. Review and remove obsolete
rejected edits privately. Keep generated units and login files unchanged.

The [local test](../tests/service_ops.py) uses simulated managers, private
files and a real loopback forwarder. Verify actual login, logout, crash
recovery and application traffic on the intended host before relying on it.
