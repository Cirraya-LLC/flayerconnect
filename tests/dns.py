"""Offline DNS policy selection and a persistent PowerDNS ABI 3 conversation."""

import os
import select
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ZONE = """zone Edge.Example.
ns ns1.example.
ns ns2.example
ttl 30
serial 42
health ingress.status
endpoint near 192.0.2.1 10 10000 8
endpoint wide 192.0.2.2 40 90000 1
endpoint wide6 2001:db8::1 20 45000 1
hint 198.51.100.0/25 wide 5
hint 198.51.100.0/28 wide 50
hint 2001:db8:1::/48 near 70
name play.edge.example game all
name movie.edge.example bandwidth wide,near
name cheap.edge.example cost near,wide
name spare.edge.example stable all
name edge.example auto all
name dedicated.edge.example game near
"""
PLAY = "play.edge.example"
CLIENT = "198.51.100.7"


def replace(path, contents):
    # An atomic replacement can have the same mtime and size.
    temp = path.with_suffix(".new")
    temp.write_text(contents)
    os.utime(temp, (1700000000, 1700000000))
    temp.replace(path)


def ask(owner=PLAY, rr="A", ecs="198.51.100.0/28"):
    return f"Q\t{owner}\tIN\t{rr}\t-1\t203.0.113.8\t192.0.2.20\t{ecs}"


def conversation(child, config, status, snapshot, until):
    def exchange(line, expected):
        child.stdin.write((line + "\n").encode())
        for item in expected:
            assert select.select([child.stdout], [], [], 3)[0], line
            value = child.stdout.readline().decode().rstrip("\n")
            if isinstance(item, tuple):
                assert value in item, (line, value, item)
            else:
                assert value == item, (line, value, item)

    fail = ["FAIL"]
    end = ["END"]
    near = f"DATA\t28\t1\t{PLAY}\tIN\tA\t30\t1\t192.0.2.1"
    wide = near[:-1] + "2"
    v6 = f"DATA\t28\t1\t{PLAY}\tIN\tAAAA\t30\t1\t2001:db8::1"
    soa = "DATA\t0\t1\tedge.example\tIN\tSOA\t30\t1\tns1.example hostmaster.edge.example 42 3600 600 86400 30"
    ns = [f"DATA\t0\t1\tedge.example\tIN\tNS\t30\t1\tns{i}.example" for i in (1, 2)]
    exchange(ask(), fail)
    exchange("HELO\t2", fail)
    exchange("HELO\t3", ["OK\tFlayerConnect"])
    exchange("HELO\t5", fail)
    exchange(ask(), fail)
    exchange("HELO\t3", ["OK\tFlayerConnect"])
    exchange(ask(PLAY.upper() + ".", "ANY"), [near, v6, *end])
    scoped = ask().replace(
        "-1\t203.0.113.8\t192.0.2.20", "1\tfe80::1%eth0\tfe80::2%eth0"
    )
    exchange(scoped, [near, *end])
    exchange(ask("edge.example", "SOA", "0.0.0.0/0"), [soa, *end])
    exchange(ask("edge.example", "NS"), ns + end)
    apex = [
        row.replace("DATA\t0\t", "DATA\t28\t").replace(PLAY, "edge.example")
        for row in (soa, *ns, wide, v6)
    ]
    exchange(ask("edge.example", "ANY"), apex + end)
    exchange(ask(ecs="198.51.100.16/28"), [wide, *end])
    exchange(ask(ecs="198.51.100.0/25"), [wide, *end])
    exchange(ask(ecs="0.0.0.0/0"), [near, *end])
    exchange(ask(ecs="2001:db8:1::/48"), [wide.replace("28", "48", 1), *end])
    exchange(ask(ecs="198.51.100.32/28"), [wide.replace("28", "27", 1), *end])
    exchange(ask("movie.edge.example", "AAAA"), end)
    exchange(ask(rr="TXT"), end)
    for owner in ("*.edge.example", ".", "edge.example.net", "badedge.example"):
        exchange(ask(owner, "ANY"), end)
    for invalid in (
        "AXFR\t1",
        "Q\tbad",
        ask() + "\textra",
        ask() + "\t",
        ask() + "\0",
        ask() + "\r",
        ask() + "a" * 8192,
        ask().replace("IN", "CH"),
        ask().replace("-1", "-2"),
        ask().replace("192.0.2.20", "192.0.2.0/24"),
        ask().replace("203.0.113.8", "203.0.113.8%eth0"),
        ask(ecs="198.51.100.1/24"),
        ask(ecs="2001:db8::1/65"),
        ask(ecs="invalid"),
    ):
        exchange(invalid, fail)
    exchange(ask(), [near, *end])

    # The process survives expired, malformed, removed and restored snapshots.
    for state in (
        f"down {until}",
        f"up {until} 90000 10 0",
        f"up {until} 90000 100",
        f"up {until} 0",
        "up 1",
    ):
        replace(status, f"near {state}\nwide up {until}\n")
        exchange(ask(), [wide, *end])
    replace(status, f"wide up {until}\n")
    exchange(ask(), [wide, *end])
    exchange(ask("dedicated.edge.example"), fail)
    replace(status, f"wide6 up {until}\n")
    exchange(ask(), fail)
    exchange(ask(rr="ANY"), [v6.replace("DATA\t28", "DATA\t0"), *end])
    replace(status, "near up 1\n")
    exchange(ask(), fail)
    exchange(ask(rr="ANY"), fail)
    replace(status, snapshot + "wrong\n")
    exchange(ask(), fail)
    exchange(ask(), fail)
    status.unlink()
    exchange(ask(), fail)
    exchange(ask("edge.example", "SOA"), [soa, *end])
    # Never consume a symlink, FIFO, oversized file or a partial snapshot.
    actual = status.with_suffix(".real")
    replace(actual, snapshot)
    status.symlink_to(actual)
    exchange(ask(), fail)
    status.unlink()
    os.mkfifo(status)
    exchange(ask(), fail)
    replace(status, snapshot + "\0")
    exchange(ask(), fail)
    replace(status, snapshot + "#\n" * 524288)
    exchange(ask(), fail)
    replace(status, snapshot)
    exchange(ask(), [near, *end])
    replace(status, snapshot.replace("10000 1 1", "10000 1 0"))
    exchange(ask(), [wide, *end])
    replace(status, snapshot)
    replace(config, ZONE.replace("wide 50", "wide 01"))
    exchange(ask(), [wide, *end])
    replace(config, ZONE + "ttl 90\n")
    exchange(ask(), fail)
    exchange("HELO\t3", fail)
    replace(config, ZONE + "name play.sub.edge.example game all\n")
    exchange(ask(), fail)
    exchange("HELO\t3", ["OK\tFlayerConnect"])
    sub = "sub.edge.example"
    exchange(ask(sub, "ANY"), [f'DATA\t0\t1\t{sub}\tIN\tTXT\t0\t1\t""', *end])
    exchange(ask(sub), end)
    exchange(ask("ub.edge.example", "ANY"), end)
    exchange(ask("example", "ANY"), end)
    exchange(ask("play." + sub), [near.replace(PLAY, "play." + sub), *end])
    replace(config, ZONE)
    exchange(ask(), [near, *end])
    exchange(ask(sub, "ANY"), end)

    # Expiry must also take effect when neither file changes.
    expires = int(time.time()) + 2
    replace(status, f"near up {expires}\nwide up {until}\n")
    short = tuple(near.replace("\t30\t", f"\t{ttl}\t") for ttl in (1, 2))
    exchange(ask(), [short, *end])
    time.sleep(max(0, expires - time.time()))
    exchange(ask(), [wide, *end])


def test(binary, directory):
    config = directory / "edge.conf"
    status = directory / "ingress.status"
    until = int(time.time()) + 3600
    snapshot = (
        f"near up {until} 10000 1 1\nwide up {until} 90000 20 1\nwide6 up {until}\n"
    )
    replace(config, ZONE)
    replace(status, snapshot)

    def run(action, *args, ok=True):
        p = subprocess.run(
            [binary, "dns", action, config, *args],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        assert p.returncode == (0 if ok else 1), (action, args, p.stderr)
        return p.stdout.strip()

    assert run("check") == "zone=edge.example names=6 endpoints=3 health=3"
    assert run("lookup", PLAY, "A", CLIENT) == (
        f"{PLAY} 30 IN A 192.0.2.1 id=near scope=28"
    )
    assert run("lookup", PLAY, "AAAA", CLIENT).endswith("2001:db8::1 id=wide6 scope=0")
    for owner, choice in (
        ("movie.edge.example", "wide"),
        ("cheap.edge.example", "wide"),
        ("spare.edge.example", "near"),
        ("edge.example", "wide"),
        ("dedicated.edge.example", "near"),
    ):
        assert f"id={choice} " in run("lookup", owner, "A", CLIENT)
    replace(status, snapshot.replace("90000 20", "300 20"))
    assert "id=near " in run("lookup", "movie.edge.example", "A", CLIENT)
    # The two candidates tie, so endpoint ID wins regardless of list order.
    replace(config, ZONE.replace("40 90000 1", "10 10000 8"))
    replace(status, snapshot.replace("90000 20", "10000 1"))
    assert "id=near " in run("lookup", "movie.edge.example", "A", "203.0.113.4")
    replace(config, ZONE)
    run("lookup", PLAY, "A", "not-an-ip", ok=False)
    run("lookup", "other.example", "A", CLIENT, ok=False)
    for invalid in (
        "ttl 0",
        "endpoint some 0.0.0.0 0 1000 0",
        "endpoint some ::ffff:192.0.2.5 0 1000 0",
        "endpoint all 192.0.2.3 1 5000 1",
        "endpoint other 192.0.2.1 1 5000 1",
        "endpoint repeated 192.0.2.3 1 0 1",
        "name invalid.example game all",
        "name *.edge.example auto all",
        "name PLAY.EDGE.Example. cost wide",
        "name new.edge.example cost near,near",
        "name new.edge.example cost near,",
        "name new.edge.example game unknown",
        "name new.edge.example fast near",
        "hint 192.0.2.7/24 near 10",
        "hint 198.51.100.0/25 wide 4",
        "hint ::/0 wide 4",
        "hint 2001:db8::/129 near 10",
        "ns ns.edge.example",
        "#" * 5000,
    ):
        replace(config, ZONE + invalid + "\n")
        run("check", ok=False)
    replace(config, ZONE)
    for row in (
        "near up 5 10 101",
        "near up 5 10 0 2",
        "near up 5 1000000001",
        "near up 18446744073709551616",
        "unlisted up 1",
        "near up -2",
        "",
    ):
        replace(status, row)
        run("check", ok=False)
    replace(status, snapshot + snapshot)
    run("check", ok=False)
    replace(status, "near up 1\n")
    assert run("check").endswith("health=1")
    run("lookup", PLAY, "A", CLIENT, ok=False)
    replace(status, snapshot)
    with subprocess.Popen(
        [binary, "dns", "pipe", config],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        bufsize=0,
    ) as child:
        try:
            conversation(child, config, status, snapshot, until)
            child.stdin.close()
            assert child.wait(5) == 0
            assert child.stdout.read() == b""
        finally:
            if child.poll() is None:
                child.kill()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="flayer-dns-") as root:
        test(sys.argv[1], Path(root))
