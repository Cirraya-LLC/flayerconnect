"""Install a customer package, reload a live deployment and exercise both consoles."""

import os
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from integration import LOCAL, Child, check, read_exact
from menu import Menu
from mesh import reserve

from panel import Session

BINARY = Path(sys.argv[1]).resolve()


def sample(ui, name, condition):
    end = time.monotonic() + 9
    while time.monotonic() < end:
        ui.command("refresh", name)
        n = ui.request("/api/state?node=" + name)["current"]
        check(n["name"] == name, "wrong selected node")
        if condition(n):
            return n
        time.sleep(0.08)
    raise AssertionError(f"no expected sample for {name}")


def wizard(root, app, service, src, dst, gate, *, device=False):
    with ExitStack() as stack:
        menu = Menu(stack, BINARY, "--sessions", root / "saved")
        menu.send(
            "p",
            3,
            1,
            "office",
            *(("tcp-device", 73) if device else ("tcp",)),
            app,
            "",
            service,
            "",
            "local",
            1,
            2,
            src,
            "",
            dst,
            1,
            "gate",
            "",
            gate,
            "zone1",
            root / "owner",
        )
        menu.wait("已保存到发布目录")
        menu.send("p", 7, root / "owner/v1/entry")
        menu.wait("revision=1")
        menu.send("p", 8)
        menu.wait("built=")
        menu.send(0)
        menu.finish()


def late_registration(root):
    """A sleeping client still renews registration if the first hop starts last."""
    with ExitStack() as stack:

        def start(name):
            child = Child(
                BINARY, root, "late-" + name, "", ["run", root / "owner/v1" / name]
            )
            stack.callback(child.stop)
            child.wait("ready")
            return child

        entry = start("entry")
        origin = start("exit")
        for endpoint in (entry, origin):
            endpoint.wait("probe-mode idle interval_ms=10000")
        start("node-gate")
        for endpoint in (entry, origin):
            endpoint.wait("path-up id=1 ", timeout=4)


def bundle(root, app, target):
    owner = root / "owner"
    check(
        "auto all" in (owner / "v1/entry/flayer.local.conf").read_text(),
        "missing smart routing default",
    )
    graph = owner / "topology.local.conf"
    previous = graph.read_text()
    check("layers 2" in previous and "1 1 gate" in previous, "invalid wizard topology")
    with ExitStack() as stack:
        ui = Session(stack, BINARY, "--bundle", owner / "v1")
        check("subscriptionView" in ui.request("/subscriptions.js"), "missing page")
        ui.command(
            "subscription-install",
            "entry",
            409,
            source=str(owner / "v1/entry"),
            name="fail",
        )
        check(len(ui.request()["nodes"]) == 3, "incomplete deployment")
        n = sample(
            ui,
            "entry",
            lambda p: (
                p["live"] == 1
                and len(p.get("segment", [])) == 2
                and all(s["known"] for s in p["segment"])
            ),
        )
        check(
            n["pool"]["revision"] == "1"
            and n["subscribed"]
            and n["roaming"]
            and n["transport"] == "udp"
            and n["protocol"] == "tcp",
            "wrong metadata",
        )
        check(
            n["segment"][0]["from"] == "entry" and n["segment"][1]["to"] == "exit",
            "wrong hops",
        )
        sample(
            ui, "node-gate", lambda p: p.get("access") and p["access"][0]["registered"]
        )
        sock = stack.enter_context(socket.create_connection((LOCAL, app), timeout=5))
        target.settimeout(5)
        conn = stack.enter_context(target.accept()[0])
        conn.settimeout(5)
        for rev in ("1", "2"):
            sock.sendall(rev.encode())
            check(read_exact(conn, 1) == rev.encode(), "wrong request")
            conn.sendall(b"ok")
            check(read_exact(sock, 2) == b"ok", "wrong response")
            if rev == "1":
                menu = Menu(stack, BINARY, "--sessions", root / "saved")
                menu.send("p", 4, owner, graph, "")
                menu.wait("尚未发布")
                menu.send("p", 5, owner, 2, "y")
                menu.wait("本地清单已替换")
                menu.send(0)
                menu.finish()
                for node in ("entry", "node-gate", "exit"):
                    ui.command("pool-refresh", node)
                    sample(ui, node, lambda p: p["pool"]["revision"] == "2")
    with ExitStack() as stack:
        menu = Menu(stack, BINARY, "--bundle", owner / "v1")
        menu.send("", "p")
        menu.wait("订阅 office   版本 2")
        menu.wait("分段质量    线路")
        menu.send("u", "4", 0)
        menu.wait("已请求检查节点池")
        menu.finish()


def layered(root, app, service):
    """Verify actual paths through each member, including a shared ingress failure."""
    owner = root / "layered"
    conf = root / "grid.conf"
    conf.write_text(f"""protocol tcp
group grid
service {LOCAL}:{app} {LOCAL}:{service}
rule {LOCAL}/32 economy all
probe-ms 75
pool-source local
""")
    src, dst, *ports = reserve(8, 8, [app, service])
    main = f"client 0.0.0.0:{src}\nexit {LOCAL}:{dst}\nlayers 2 2 2\n"
    for i, name in enumerate(("inA", "inB", "midA", "midB", "outA", "outB")):
        main += f"member {i // 2 + 1} {i % 2 + 1} {name} {LOCAL}:{ports[i]} dc-{name}\n"
    mesh = root / "grid.mesh"
    mesh.write_text(main)
    subprocess.run(
        [BINARY, "pool", "init", conf, mesh, owner],
        capture_output=True,
        timeout=8,
        check=True,
    )
    with ExitStack() as stack:
        ui = Session(stack, BINARY, "--bundle", owner / "v1")
        before = sample(ui, "entry", lambda p: p["live"] == 8)
        check(
            before["layers"][0][0] == {"name": "inA", "paths": [1, 2, 3, 4], "live": 4},
            "wrong ingress",
        )
        ui.command("stop", "node-inA")
        after = sample(ui, "entry", lambda p: p["live"] == 4)
        counts = [[item["live"] for item in layer] for layer in after["layers"]]
        check(counts == [[0, 4], [2, 2], [2, 2]], "incorrect downstream counts")
        check(
            [p["id"] for p in after["paths"] if p["usable"]] == [5, 6, 7, 8],
            "stale paths",
        )
    with ExitStack() as stack:
        menu = Menu(stack, BINARY, "--bundle", owner / "v1")
        menu.send("", "r")
        menu.wait("按节点汇总")
        menu.wait("第 3 层  outA")
        menu.send(0)
        menu.finish()


def customer(root, source, app, service):
    conf = root / "https.conf"
    conf.write_text(f"""protocol tcp
group road
service {LOCAL}:{app} {LOCAL}:{service}
rule {LOCAL}/32 best all
rate 384 512
source-rate 192
pool-source https://{LOCAL}:{source}/latest.pool
pool-interval 300
""")
    owner = root / "secure"
    subprocess.run(
        [BINARY, "pool", "init", conf, root / "owner/topology.local.conf", owner],
        capture_output=True,
        timeout=8,
        check=True,
    )
    saved = root / "saved"
    with ExitStack() as stack:
        menu = Menu(stack, BINARY, "--sessions", saved)
        menu.send("p", 1, owner / "v1/entry", "lab", "y")
        menu.wait("订阅 road   版本 1")
        menu.send("2", "7", "y", 0)
        menu.wait("上传限速 384 KiB/s")
        menu.wait("每个来源 IP 上传 192 KiB/s")
        menu.finish()
    installed = saved / "pools/lab"
    disguised = saved / "pools/link"
    disguised.symlink_to(installed)
    with ExitStack() as stack:
        ui = Session(stack, BINARY, "--sessions", saved)
        check(ui.request()["subscriptions"] == ["lab"], "wrong installed list")
        for name in ("../lab", "link", "missing", [1]):
            ui.command("subscription-open", "", 409, name=name)
        name = ui.command("subscription-open", "", name="lab")["name"]
        ui.command("subscription-open", "", 409, name="lab")
        n = ui.request()["current"]
        check(
            n["name"] == name
            and n["pool"]["revision"] == "1"
            and n["ports"]["0"] == app,
            "subscription not active",
        )
        check(
            not n["edit"]
            and not n["quota_edit"]
            and "tunnel" not in n
            and len(n["rate"]) == 1
            and n["rate"][0]["send_kib_s"] == 384
            and n["rate"][0]["source_kib_s"] == 192,
            "installed subscription lost rate metadata or became editable",
        )
        ui.command("tunnel-services", "", 409, name="lab")
        ui.command(
            "tunnel-edit",
            "",
            409,
            name="lab",
            id=1,
            service={"upload": "10"},
            confirm=True,
            revisions={},
        )
        ui.command("pool-refresh", name)
        ui.command("stop", name)
        check(not ui.request()["nodes"] and installed.is_dir(), "lost saved client")
        path = installed / "flayer.local.conf"
        original = path.read_text()
        check(
            "rate 384 512\n" in original and "source-rate 192\n" in original,
            "subscription limits not preserved",
        )
        path.write_text(original.replace("role entry", "role exit"))
        ui.command("subscription-open", "", 409, name="lab")
        path.write_text(original)
        package = str(owner / "v1/entry")
        for invalid in (
            "",
            "entry",
            "~someone/entry",
            str(owner / "v1/../v1/entry"),
            "https://invalid.example/entry",
            package + "\0",
            str(disguised),
            str(owner / "v1/exit"),
            str(root / "owner/v1/entry"),
            [package],
        ):
            ui.command("subscription-install", "", 409, name="work", source=invalid)
        for bad_name in ("../new", "lab", "link", "x" * 41, None):
            ui.command("subscription-install", "", 409, name=bad_name, source=package)
        check(ui.request()["subscriptions"] == ["lab"], "failed install left files")
        result = ui.command("subscription-install", "", name="work", source=package)
        check(result == {"name": "work"}, "unexpected install details")
        state = ui.request()
        check(
            not state["nodes"] and state["subscriptions"] == ["lab", "work"],
            "client missing or launched on import",
        )
        check(
            (saved / "pools/work/tunnel.key").read_bytes()
            == (owner / "v1/entry/tunnel.key").read_bytes(),
            "incomplete import",
        )
    with ExitStack() as stack:
        menu = Menu(stack, BINARY, "--sessions", saved)
        menu.send("p", 2, 1)
        menu.wait("订阅 road   版本 1")
        menu.send(0, 0, "y")
        menu.finish()


def run():
    os.environ["NO_PROXY"] = os.environ["no_proxy"] = "*"
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as target:
        root = Path(tmp)
        target.bind((LOCAL, 0))
        target.listen(1)
        service = target.getsockname()[1]
        app, src, dst, gate, source = reserve(5, 2, [service])
        if "device_tls=1" in subprocess.check_output([BINARY, "hardware"], text=True):
            key_root = root / "devices"
            key_root.mkdir()
            wizard(key_root, app, service, src, dst, gate, device=True)
            for side in ("entry", "exit"):
                node = key_root / "owner" / "v1" / side
                cfg = (node / "flayer.local.conf").read_text()
                check(
                    "rekey-seconds 73" in cfg and "device-key " in cfg, "device profile"
                )
                check(not (node / "tunnel.key").exists(), "pool wizard generated PSK")
        wizard(root, app, service, src, dst, gate)
        late_registration(root)
        bundle(root, app, target)
        layered(root, app, service)
        if "pool_https=1" not in subprocess.check_output(
            [BINARY, "hardware"], text=True
        ):
            denied = subprocess.run(
                [
                    BINARY,
                    "pool",
                    "install",
                    root / "owner/v1/entry",
                    "lab",
                    root / "saved",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
            check(
                denied.returncode and "HTTPS support" in denied.stderr,
                "missing build diagnostic",
            )
            return
        customer(root, source, app, service)
        if "--browser" in sys.argv[2:]:
            subprocess.run(
                [
                    "node",
                    Path(__file__).with_name("subscriptions_browser.cjs"),
                    BINARY,
                    root,
                ],
                check=True,
                timeout=90,
            )


if __name__ == "__main__":
    run()
