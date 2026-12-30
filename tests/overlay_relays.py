"""Generate, deploy and interrupt relay chains on private loopback overlay links."""

import contextlib
import shutil
import stat
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from integration import LOCAL, Child, check
from mesh import reserve
from overlay_tools import active, bundle, path_snapshot, replace

from overlay import deliver, quiet, start

FRAGMENT = "network.local.conf"


def run(binary, *args):
    return subprocess.run(
        [binary, *args], text=True, capture_output=True, timeout=15, check=False
    )


def command(binary, *args):
    result = run(binary, *args)
    check(result.returncode == 0, f"{args[0]} failed: {result.stderr}")
    return result.stdout


def generate(binary, root, body, name):
    source, dest = root / f"{name}.plan", root / name
    source.write_text(body)
    command(binary, "network", "relay-plan", source, dest)
    check((dest / ".gitignore").read_text() == "*\n", "unprotected export")
    for item in [dest, *dest.rglob("*")]:
        expected = 0o700 if item.is_dir() else 0o600
        check(stat.S_IMODE(item.stat().st_mode) == expected, "not a private bundle")
        if item.suffix == ".key":
            check(
                (item.parent / ".gitignore").read_text() == "*\n",
                "distributable key directory missing ignore rule",
            )
        if item.suffix == ".conf" and item.name != FRAGMENT:
            command(binary, "check", item)
    return dest


def plan_limits(binary, root):
    """Each plan format keeps its own byte budget and physical line numbers."""
    for action, label, limit, body in (
        (
            "init",
            "network",
            256 * 1024,
            "ipv4 100.80.0.0/24\nnode a 127.0.0.1:21000 1\nnode b 127.0.0.1:22000 2\n",
        ),
        (
            "relay-plan",
            "relay",
            64 * 1024,
            (
                "transport udp\npath 1\npair a 127.0.0.1:21001 b 127.0.0.1:22000\n"
                "relay 127.0.0.1:23100\n"
            ),
        ),
    ):
        source, dest = root / f"{label}.plan", root / f"{label}-limit"
        source.write_text("# one\n\nunexpected argument\n")
        error = run(binary, "network", action, source, dest)
        check(
            error.returncode > 0 and f"{label} plan line 3:" in error.stderr,
            "missing plan error location",
        )
        padding, tail = divmod(limit - len(body), 4097)
        exact = body + ("#" * 4096 + "\n") * padding + "#" * tail
        source.write_text(exact + "\n")
        result = run(binary, "network", action, source, dest)
        check(result.returncode > 0 and not dest.exists(), "oversized plan accepted")
        source.write_text(exact)
        command(binary, "network", action, source, dest)


def validation(binary, directory):
    pair = "pair a 127.0.0.1:20101 b 127.0.0.1:20200"
    fixed = f"transport udp\n{pair}\npath 1\nrelay 127.0.0.1:20300\n"
    automatic = (
        f"transport udp\n{pair}\npath 1\nrendezvous 127.0.0.1:20300\n"
        "fallback 2 500000\nscope a 127.0.0.1/32\nscope b 127.0.0.1/32\n"
    )
    source = directory / "source"
    dest = directory / "out"

    def create():
        return run(binary, "network", "relay-plan", source, dest)

    def no_leaks():
        check(not list(directory.glob(".flayer-network.*")), "orphaned staging files")

    for body in (
        "",
        fixed.replace("transport", "other"),
        fixed.replace("path 1", "path 0"),
        fixed.replace("path 1", "path 33"),
        fixed + "transport udp",
        fixed.replace("pair a", "pair ../a"),
        fixed.replace("pair a", "pair B"),
        fixed.replace("pair a", "pair z"),
        fixed.replace("udp", "tcp"),
        fixed.replace(":20200", ":0"),
        fixed.replace(":20300", ":20101"),
        fixed.replace("127.0.0.1:20300", "[::1]:20300"),
        fixed.replace("127.0.0.1:20300", "0.0.0.0:20300"),
        fixed.replace("127.0.0.1:20300", "224.0.0.1:20300"),
        fixed + "relay 127.0.0.1:20300",
        fixed + "".join(f"relay 127.0.0.1:{i}\n" for i in range(1, 7)),
        fixed + "relay 127.0.0.1:21000 extra",
        fixed + "\x00",
        fixed + "#" * 4097,
        fixed + "#\n" * 32768,
        automatic.replace("fallback 2", "fallback 1"),
        automatic.replace("fallback 2", "fallback 0"),
        automatic.replace("rendezvous 127.0.0.1:20300", "rendezvous 127.0.0.1:20101"),
        automatic.replace("500000", "0"),
        automatic.replace("500000", "18446744073709551616"),
        automatic.replace("scope a", "scope b"),
        automatic.replace("scope b", "scope c"),
        automatic.replace("scope b 127.0.0.1/32", ""),
        automatic.replace("127.0.0.1/32", "::1/128"),
        automatic.replace("/32", "/24"),
        automatic.replace("udp", "tcp").replace(":20101", ":0"),
        automatic + "relay 127.0.0.1:21000",
    ):
        source.write_text(body)
        check(create().returncode > 0 and not dest.exists(), "bad relay plan accepted")
        no_leaks()

    ipv6 = "transport tcp\npair a [::1]:0 b [::1]:22000\npath 32\n" + "".join(
        f"relay [::1]:{23000 + i}\n" for i in range(6)
    )
    output = generate(binary, directory, ipv6, "ipv6")
    check(len(list(output.glob("relay-*.conf"))) == 6, "wrong number of hops")
    check(
        (output / "nodes" / "b" / FRAGMENT).read_text() == "relay a 32 [::1]:0\n",
        "TCP exit must match the preceding IP and ephemeral port",
    )
    check(
        (output / "relay-2.conf")
        .read_text()
        .endswith("left [::1]:0\nright [::1]:23002\ntarget-source ::1\n"),
        "wrong intermediate TCP neighbors",
    )
    relay = (output / "relay-2.conf").read_text()
    for invalid in (
        relay.replace("target-source ::1", "target-source 127.0.0.1"),
        relay.replace("protocol tcp", "protocol udp").replace(
            "left [::1]:0", "left [::1]:23000"
        ),
    ):
        replace(source, invalid)
        check(
            run(binary, "check", source).returncode > 0,
            "incorrect target-source accepted",
        )

    ipv6_nat = automatic.replace("127.0.0.1/32", "::1/128").replace(
        "127.0.0.1:", "[::1]:"
    )
    ipv6_nat = ipv6_nat.replace("500000", "18446744073709551615")
    output = generate(binary, directory, ipv6_nat.rstrip(), "ipv6-nat")
    check(
        "relay-limit 18446744073709551615\n"
        in (output / "server/register.conf").read_text(),
        "truncated the relay budget",
    )

    source.write_text(automatic)
    dest.mkdir()
    check(
        create().returncode > 0 and not list(dest.iterdir()),
        "overwrote empty directory",
    )
    dest.rmdir()
    dest.symlink_to(output, target_is_directory=True)
    check(create().returncode > 0 and dest.is_symlink(), "overwrote symlink")
    dest.unlink()
    with ThreadPoolExecutor(2) as workers:
        attempts = [workers.submit(create) for _ in range(2)]
        outcomes = [job.result().returncode == 0 for job in attempts]
    check(sum(outcomes) == 1, "concurrent generation did not have exactly one winner")
    keys = list(dest.rglob("rv-*.key"))
    check(
        len(keys) == 3 and len({k.name for k in keys}) == 1,
        "expected one key per participant",
    )
    material = keys[0].read_bytes()
    check(
        len(material) == 32 and all(k.read_bytes() == material for k in keys),
        "different registration keys",
    )
    other = generate(binary, directory, automatic, "second")
    (new_key,) = (other / "server").glob("*.key")
    check(
        new_key.read_bytes() != material and new_key.name != keys[0].name, "key reused"
    )
    no_leaks()


class Relay(Child):
    """Run the exact generated server files without rewriting the configuration."""

    def __init__(self, binary, config):
        self.path = config
        self.name = config.stem
        self.log = config.with_suffix(".log")
        with self.log.open("w") as stream:
            self.process = subprocess.Popen(
                [binary, "run", config], stdout=stream, stderr=subprocess.STDOUT
            )

    def close(self):
        if self.process.poll() is None:
            self.stop()


def launch(stack, binary, config):
    child = Relay(binary, config)
    stack.callback(child.close)
    child.wait("ready")
    return child


def install(binary, root, *plans):
    for name in "ab":
        destination = root / name
        fragments = []
        for plan in plans:
            source = plan / "nodes" / name
            for key in source.glob("*.key"):
                check(not (destination / key.name).exists(), "unexpected key collision")
                shutil.copy2(key, destination / key.name)
            fragments.append((source / FRAGMENT).read_text())
        replace(destination / FRAGMENT, "".join(fragments))
        command(binary, "check", destination)


def exercise(fds):
    for source, destination in ("ab", "ba"):
        for ipv6 in (False, True):
            for size in (96, 1280):
                deliver(fds, source, destination, size, v6=ipv6)
    quiet(fds)


def views(nodes):
    for node in nodes.values():
        paths = path_snapshot(node)
        check(set(paths) == {1, 2}, "missing path diagnostics")
        yield paths


def plan_header(transport, path, left, right):
    entry = 0 if transport == "tcp" else left + 1
    return f"transport {transport}\npath {path}\npair a {LOCAL}:{entry} b {LOCAL}:{right}\n"


def chains(binary, transport):
    left, right, extra, backup, one, two, three, four = reserve(8, 2, [])
    links = [
        f"node a {LOCAL}:{left} 1",
        f"node b {LOCAL}:{right} 2",
        f"link a 2 {LOCAL}:{extra}",
        f"link b 2 {LOCAL}:{backup}",
    ]
    with (
        bundle(binary, transport=transport, dual_path=True, links=links) as root,
        contextlib.ExitStack() as live,
    ):
        main = plan_header(transport, 1, left, right)
        # Distinct Linux loopback addresses make each TCP hop enforce the
        # preceding relay's target-source. macOS only guarantees 127.0.0.1.
        for index, port in enumerate((one, two, three), 2):
            host = f"127.0.0.{index}" if sys.platform.startswith("linux") else LOCAL
            main += f"relay {host}:{port}\n"
        other = plan_header(transport, 2, extra, backup) + f"relay {LOCAL}:{four}\n"
        primary = generate(binary, root.parent, main, "primary")
        secondary = generate(binary, root.parent, other, "secondary")
        install(binary, root, primary, secondary)
        # Withhold path two until a real round trip across all three hops.
        middle = primary / "relay-2.conf"
        launch(live, binary, primary / "relay-3.conf")
        target = launch(live, binary, middle)
        launch(live, binary, primary / "relay-1.conf")
        nodes, fds = start(live, binary, root, "ab")
        active(nodes, 1)
        exercise(fds)
        for paths in views(nodes):
            check(int(paths[1]["tx_payload_bytes"]) > 0, "idle three-hop chain")
        launch(live, binary, secondary / "relay-1.conf")
        active(nodes, 3)
        exercise(fds)
        target.stop(crash=True)
        active(nodes, 2)
        exercise(fds)
        launch(live, binary, middle)
        active(nodes, 3)
        exercise(fds)
        for paths in views(nodes):
            check(int(paths[2]["tx_payload_bytes"]) > 0, "idle backup chain")


def registration(binary, allow_direct):
    from control_helpers import control, revoked

    with (
        control(binary, transport="udp", lease=120) as lab,
        contextlib.ExitStack() as live,
    ):
        left, right = lab.bases["a"], lab.bases["b"]
        excluded = [port + d for port in lab.bases.values() for d in range(32)]
        x, y, port = reserve(3, 2, excluded)
        for name, base in (("a", x), ("b", y)):
            lab.enroll(name, links=[f"{LOCAL}:{base}"])
        for name in "ab":
            lab.sync(name)
        scope = "127.0.0.1/32" if allow_direct else "192.0.2.0/24"
        body = plan_header("udp", 1, left, right) + (
            f"rendezvous {LOCAL}:{port}\nfallback 2 1048576\n"
            f"scope a {scope}\nscope b {scope}\n"
        )
        output = generate(binary, lab.directory, body, "registration")
        install(binary, lab.root, output)
        server = launch(live, binary, output / "server" / "register.conf")
        nodes, fds = start(live, binary, lab.root, "ab")
        active(nodes, 3 if allow_direct else 2, timeout=15)
        exercise(fds)
        for paths in views(nodes):
            check(
                paths[1]["kind"] == "punch" and paths[2]["kind"] == "via",
                "wrong transport",
            )
            check(paths[2]["standby"] == "1", "fallback not in standby")
            used = {i for i, fields in paths.items() if int(fields["tx_payload_bytes"])}
            check(used == ({1} if allow_direct else {2}), "wrong payload path")
        if allow_direct:
            # Once paired, the data path no longer depends on registration.
            server.stop()
            active(nodes, 1)
            exercise(fds)
        lab.owner("block", "a", "b")
        lab.sync("a")
        revoked(nodes["a"], "b")
        lab.owner("allow", "a", "b")
        lab.sync("a")
        if allow_direct:
            launch(live, binary, output / "server" / "register.conf")
        active(nodes, 3 if allow_direct else 2, timeout=15)
        exercise(fds)


def main(binary):
    with tempfile.TemporaryDirectory() as tmp:
        plan_limits(binary, Path(tmp))
        validation(binary, Path(tmp))
    for transport in ("udp", "tcp"):
        chains(binary, transport)
    for direct in (False, True):
        registration(binary, direct)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
