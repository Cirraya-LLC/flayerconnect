#!/usr/bin/env python3
"""Forward one local service through two local FlayerConnect relay processes."""

import argparse
import contextlib
import signal
import socket
import subprocess
import tempfile
import threading
from pathlib import Path

LOCAL = "127.0.0.1"
DEFAULT_BINARY = Path(__file__).resolve().parents[1] / "build" / "flayer"


def configs(args):
    tcp = args.protocol == "tcp"
    proto = f"protocol {args.protocol}\n"
    common = proto + "key-file demo.key\n"
    if args.standby:
        common += f"standby {args.standby}\n"
    entry = (
        common
        + f"role entry\nservice {LOCAL}:{args.listen}\nrule {LOCAL}/32 {args.mode} 1,2\n"
    )
    exit_conf = common + f"role exit\nservice {LOCAL}:{args.target}\n"
    relays = {}
    with contextlib.ExitStack() as ports:

        def reserve():
            while True:
                sock = ports.enter_context(
                    socket.socket(
                        socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM
                    )
                )
                sock.bind((LOCAL, 0))
                port = sock.getsockname()[1]
                if port not in (args.listen, args.target):
                    return port

        for i in (1, 2):
            left = 0 if tcp else reserve()
            middle, right = reserve(), reserve()
            prefix = f"path {i} local-{i} {LOCAL}:"
            entry += f"{prefix}{left} {LOCAL}:{middle}\n"
            exit_conf += f"{prefix}{right} {LOCAL}:{0 if tcp else middle}\n"
            relays[str(i)] = (
                proto
                + f"role relay\nlisten {LOCAL}:{middle}\nleft {LOCAL}:{left}\nright {LOCAL}:{right}\n"
            )
    return {**relays, "exit": exit_conf, "entry": entry}


def run(args, root):
    binary = args.binary.resolve()
    subprocess.run([binary, "keygen", root / "demo.key"], check=True)
    processes = {}
    live = {
        (role, path): threading.Event()
        for role in ("entry", "exit")
        for path in ("1", "2")
    }

    down = {key: threading.Event() for key in live}

    def log(name, pipe):
        with pipe:
            for line in pipe:
                print(f"[{name}] {line}", end="", flush=True)
                if line.startswith(("path-up ", "path-down ")):
                    path = line.split()[1].removeprefix("id=")
                    event = live[name, path]
                    if line.startswith("path-up "):
                        down[name, path].clear()
                        event.set()
                    else:
                        event.clear()
                        down[name, path].set()

    def wait_ready(path):
        for role in ("entry", "exit"):
            if not live[role, path].wait(5):
                raise SystemExit(f"{role} did not confirm path {path} within 5 seconds")
        for name, (child, _) in processes.items():
            if child.poll() is not None:
                raise SystemExit(f"{name} exited during startup")

    def stop(name):
        child, reader = processes.pop(name)
        child.terminate()
        try:
            child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
        reader.join()

    def start(name):
        child = subprocess.Popen(
            [binary, "run", root / f"{name}.conf"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        reader = threading.Thread(target=log, args=(name, child.stdout), daemon=True)
        processes[name] = (child, reader)
        reader.start()

    try:
        for name, text in configs(args).items():
            (root / f"{name}.conf").write_text(text)
            start(name)
        for path in ("1", "2"):
            wait_ready(path)
        print(
            f"{args.protocol.upper()} {LOCAL}:{args.listen} -> {LOCAL}:{args.target} ({args.mode})",
            flush=True,
        )
        print(f"Temporary configs in {root}", flush=True)
        print(
            "Enter 1 or 2 to stop or restart that relay. Enter s for stats. Enter q to quit.",
            flush=True,
        )
        while True:
            name = input().strip()
            if name == "q":
                break
            if name == "s":
                for role in ("entry", "exit"):
                    processes[role][0].send_signal(signal.SIGUSR1)
                continue
            if name not in ("1", "2"):
                continue
            if name in processes:
                stop(name)
                print(f"Stopped relay {name}", flush=True)
                # UDP notices a silent relay outage only after several probes.
                # Wait for both to mark it down before accepting a restart.
                for role in ("entry", "exit"):
                    if not down[role, name].wait(5):
                        raise SystemExit(f"{role} did not confirm path {name} down")
            else:
                start(name)
                wait_ready(name)
                print(f"Started relay {name}", flush=True)
    finally:
        for name in reversed(list(processes)):
            stop(name)


def interrupt(*_):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("protocol", choices=["tcp", "udp"])
    parser.add_argument("listen", type=int, help="local listening port")
    parser.add_argument("target", type=int, help="port of an existing local service")
    parser.add_argument(
        "--mode",
        choices=[
            "auto",
            "game",
            "bandwidth",
            "stable",
            "cost",
            "best",
            "duplicate",
            "adaptive",
            "stripe",
            "economy",
        ],
        default="duplicate",
    )
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument(
        "--standby", choices=["1", "2"], help="only use this relay when the other fails"
    )
    args = parser.parse_args()
    if (
        args.listen == args.target
        or not 1024 <= args.listen <= 65535
        or not 1 <= args.target <= 65535
    ):
        parser.error("choose different ports and an unprivileged listening port")
    signal.signal(signal.SIGTERM, interrupt)
    with tempfile.TemporaryDirectory(prefix="flayer-demo-") as root:
        try:
            run(args, Path(root))
        except (KeyboardInterrupt, EOFError):
            pass


if __name__ == "__main__":
    main()
