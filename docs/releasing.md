# Verify a source release

Use a Git checkout with Python 3.10 or newer. The [build instructions](../README.md)
cover the compiler and library dependencies. The commands below use version
`0.6.0` as an example.

## Prepare the candidate

1. Review the exact commit, including examples and test fixtures, for credentials,
   private addresses, local paths, logs and captures. Check [third-party notices](../THIRD_PARTY.md)
   when dependencies change.
2. Set the three-part numeric version in [CMakeLists.txt](../CMakeLists.txt)
   before committing the candidate. Both the executable and archive use this version.
3. Run the following commands at the root of the reviewed checkout.

```sh
git status --short
git rev-parse HEAD
python3 tests/source_dist.py
python3 tools/source_dist.py --expect-version 0.6.0 --output out/dist
```

The packager reads the committed tree at `HEAD`. Staged edits, other working
tree changes and untracked files stay local. It rejects links, unsafe paths,
common private filenames and missing license files. Review the contents too,
since secrets can appear under ordinary filenames. Use a fresh output directory
for another build of the same version. Existing artifacts are preserved.

The test compares the archive file list with Git, checks internal guide links
and the commit ID stored in the tar header, and compares two independent builds byte for byte. Git supplies
the commit time and file modes. The gzip header omits the input name and uses
time zero. Use the same Git, Python and compression library versions when
reproducing the bytes.

## Check the archive

Compare the checksum with a trusted copy. Anyone able to replace both files
can also recalculate the checksum. The following commands run from the repository
root on Linux. On macOS use `shasum -a 256 -c` in place of `sha256sum -c`.

```sh
(cd out/dist && sha256sum -c flayerconnect-0.6.0.tar.gz.sha256)
gzip -dc out/dist/flayerconnect-0.6.0.tar.gz | git get-tar-commit-id
```

Check the displayed commit against the candidate. Extract the reviewed archive
into a temporary directory, then build, run the tests and verify the installation.

```sh
work=$(mktemp -d)
tar -xzf out/dist/flayerconnect-0.6.0.tar.gz -C "$work"
src="$work/flayerconnect-0.6.0"
cmake -S "$src" -B "$work/build" -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build "$work/build" --parallel 2
ctest --test-dir "$work/build" --parallel 1 --output-on-failure --no-tests=error
cmake --install "$work/build" --prefix "$work/install"
python3 "$src/tests/installed.py" "$work/install"
```

The last command checks the version, console commands, installed assets and
license files from an empty working directory. It also checks the installed
device tools and the English and Chinese pairing, network and gateway examples
on a device-enabled build. It starts no network listeners.

For transport changes, also run the [HTTP/3 interoperability test](transport.md#udp-services-and-http3)
and record the [benchmark configuration and results](transport-bench.md). Run
throughput tests separately from other tests that exercise loopback.
For the virtual network, record the [paired throughput and idle cost](overlay-performance.md)
with both binary digests. Report skipped samples, late deliveries and drops.

For device builds, check both enabled and disabled configurations. Run the
[device expiry, rotation and duplex checks](device.md#upgrade-and-verify) on
the installed executable. Record OpenSSL versions and distinguish host
loopback from physical links. Test a separate build with
`-DFLAYER_DEVICE_TLS=OFF` to verify PSK compatibility and rejection of device
profiles. Keep private deployment directories outside the source tree.

## Check upgrades and rollback

When an earlier build is available, keep its executable and record the
source revision and compiler options for both builds. Use two trusted
executables built for the same host. Set `baseline` to the earlier executable.
The test prints both SHA-256 digests and rejects identical binaries.

```sh
python3 "$src/tests/upgrade.py" "$baseline" "$work/install/bin/flayer" --signed-pool
# With a 0.2 PSK baseline and a device-enabled 0.6 candidate, append --device above.
# When the baseline is 0.1, also check capability changes across a live peer restart.
python3 "$src/tests/transport_limits.py" "$work/install/bin/flayer" --baseline "$baseline"
```

A 0.2 baseline exercises PSK compatibility. Enable device mode only after
upgrading both endpoints and updating any permits. A rollback from device
mode requires restoring a matching PSK configuration at both ends.

The test runs on loopback with disposable keys and a temporary quota file.
It pairs the earlier entry with the candidate exit, then swaps their roles,
for both TCP and UDP. Each run checks that the endpoints reject changing
to plaintext or switching to numbered services in place. It replaces one
relay with the candidate and stops the
other relay. The same TCP connection or UDP mapping must keep working.
Both builds must agree on the usage and read a limit updated by the candidate.

With an installed 0.5 baseline, append `--mixed-overlay` to test dual-stack
host traffic over TCP and UDP, changing the version of the plan generator
and each endpoint. Also run
`python3 tests/control_routes.py CANDIDATE --baseline BASELINE` with the two
executable paths to check registry migration, legacy sync and withdrawal. Follow the [deployment sequence](control-routes.md). Test the
actual TUN dataplane in an isolated Linux VM with `overlay_gateway_linux`
and `overlay_nat_linux` before enabling gateway roles.

With a device-enabled 0.4 baseline, append `--control-upgrade`. It generates
offline plans with each build and passes IPv4 and IPv6 over mixed two-path
TCP and UDP tunnels. The older checker must reject managed directories.
Keep the original offline directories during an upgrade. Managed mode
requires new enrollment and at least version 0.5 on every participant.

For an installed 0.3 baseline with device TLS, append `--network-upgrade` instead.
It checks TCP and UDP service pairs with the old binary on each side, a five-second
rekey and loss of the first relay. It also checks that the baseline rejects both
the offline host directory and a standalone IP peer configuration. Upgrade
both hosts to at least 0.4 before enabling [network mode](overlay.md).

For a PSK-only baseline, `--device` adds four tests. With the older build on
either end, the UDP tunnel must stay unpaired. The baseline checker must
reject device-mode entry and exit configurations. With both endpoints upgraded,
older fixed relays must forward a complete rekey over TCP and UDP. Each
application session must survive a relay failure and live relay replacement.

The `--signed-pool` option adds four mixed-version subscription runs.
They exercise a rejected rollback, a tampered feed, a temporary outage,
a retired relay and a replacement. After shutdown, each executable must
read both endpoints' accepted revision and reject a tampered cache.
Omit this option for a baseline without signed subscriptions and record
the gap. The four basic runs still require quota and live reload support.

Record the results alongside the digests. The tested formats and pair of
builds define the compatibility claim. Before rolling back, stop the
endpoint and restore a compatible configuration. Older binaries can reject
new directives even when the wire format is unchanged. Preserve the current
traffic totals and signed high-water records. A process restart ends live
application connections.

Run the [relay endurance check](soak.md) separately from tests that meter
loopback traffic. Collect the per-protocol JSON, machine configuration and
cycle count. Check failures before deleting the temporary build directory.

The [flow limit test](../tests/flow_limits.py) fills 128 TCP connections and
512 UDP mappings in separate runs. It checks rejection of one more client,
survival of a relay failure and reuse of the slot released by a service
removal. It skips when the soft file descriptor limit is below 600. Record
that gap before drawing conclusions about supported capacity.

## Managed network checks

Use the [controller walkthrough](control.md) with the installed binary.
`control_store`, `control_cache`, `control_policy`, `control_e2e_*` and
`managed_routes` exercise the CLI, signed cache, running peers, policy
conflicts, outage, recovery and withdrawn credentials. Test the larger
configuration separately with the following command.

```sh
python3 "$src/tests/control_store.py" "$work/install/bin/flayer" --scale
```

The configuration check signs and parses 32 devices with 32 paths each
over loopback HTTPS. For real TUNs, run the following as an authorized
administrator **inside a disposable Linux guest** with TUN, network namespaces,
veth, bridge, iproute2, nftables and Python `os.setns`. Use only trusted binaries and source.

```sh
FLAYER_TEST_REQUIRE_TUN=1 FLAYER_TEST_REQUIRE_VETH=1 ctest --test-dir "$work/build" \
    --parallel 1 --output-on-failure --no-tests=error -R '^(overlay|control|overlay_gateway|overlay_nat)_linux$'
python3 "$src/tests/control_mesh_linux.py" "$work/install/bin/flayer" --transport udp
python3 "$src/tests/control_mesh_linux.py" "$work/install/bin/flayer" --transport tcp
```

The optional mesh test starts two nodes, expands to 32 real interfaces,
checks every ordered device pair over IPv4 and IPv6 and withdraws one
member while it retains an old lease. Record UDP application deliveries,
unexpected duplicates, blocked traffic and continuity of two TCP streams.
Each node uses one underlay on a private bridge. This test measures
functional coverage within a guest. Evaluate WAN performance separately.

## CI and manual artifacts

The [CI workflow](../.github/workflows/ci.yml) runs on pull requests, pushes
to `main` and manual requests. Linux and macOS build the extracted archive,
check HTTPS support, run the regular tests and verify a private installation.
Linux also builds the two optional BPF objects and exercises virtual hosts,
gateways and NAT fallback in private network namespaces. Kernel attachment tests remain
opt-in and tests requiring extra privileges can be skipped. A portable Linux
debug build runs the smoke tests with ASan and UBSan, with HTTPS, BPF and
batched UDP disabled.

The Linux build embeds both BPF objects in the executable. CI checks that their
debug records omit the absolute checkout and build paths. To verify a local
build, compare `observe.bpf.o` and `relay.bpf.o` after building the same
source in two directories with the same toolchain and dependencies. Keep
the relative source information for diagnostics. This check does not establish
binary reproducibility across compiler or dependency versions.

To collect the candidate, select **Actions → CI → Run workflow** on the
reviewed ref. After all builds pass, download the artifact named
`flayerconnect-source-<commit>` within seven days. It contains the source
archive and its SHA-256 file. Upload requires a match with the digest of the
archive used for the Linux release build. Publication and tagging are separate maintainer
decisions. The workflow has read-only repository access.
