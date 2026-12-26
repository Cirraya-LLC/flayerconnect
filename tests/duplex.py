"""Carry 32 MiB each way through six failures, replacements or quota stops on loopback."""

import argparse
import hashlib
import socket
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from device_tools import DeviceLab
from integration import LOCAL, Lab, check, expect_quiet, paced_wait

BLOCK = 8192
BLOCKS = 4096
CUTS = 6
MODES = ("best", "duplicate", "adaptive", "stripe", "economy")


def send(sock, tag, phase, device=False):
    digest = hashlib.sha256()
    for i in range(BLOCKS):
        # Synchronize the start of each 4 MiB phase, then keep writing while
        # the control thread removes a relay and waits for it to rejoin.
        if i % 512 == 0 and i < CUTS * 512:
            phase.wait()
        data = (i.to_bytes(4, "big") + tag) * (BLOCK // 8)
        sock.sendall(data)
        digest.update(data)
        paced_wait(0.002 if device else 0.00075)
    sock.shutdown(socket.SHUT_WR)
    return digest.digest()


def receive(sock):
    digest = hashlib.sha256()
    total = 0
    while data := sock.recv(65536):
        total += len(data)
        digest.update(data)
    check(total == BLOCKS * BLOCK, f"received {total} bytes")
    return digest.digest()


def exercise(lab, listener, mode, replace, metered):
    device = isinstance(lab, DeviceLab)
    listener.bind((LOCAL, lab.origin))
    listener.listen(1)
    listener.settimeout(8)

    def quota(action, *args):
        reply = subprocess.run(
            [lab.binary, "quota", action, lab.root / "package.quota", *args],
            check=True,
            text=True,
            capture_output=True,
            timeout=5,
        )
        return dict(word.split("=", 1) for word in reply.stdout.split()[1:])

    rule = f"rule {LOCAL}/32 {mode} 1,2"
    if metered:
        quota("create", "1MiB", "--direction", "tx", "--day", "0")
        rule += "\nquota 1 package.quota"
    # A standby yields immediately when the preferred path recovers. Two
    # ordinary paths can stay on the alternate for the full one-second hold,
    # longer than the test writer takes to reach its next barrier.
    lab.start(rule, standby=2 if metered else None)
    phase = threading.Barrier(3, timeout=12)
    with (
        socket.create_connection((LOCAL, lab.app), timeout=8) as client,
        listener.accept()[0] as origin,
        ThreadPoolExecutor(max_workers=4) as pool,
    ):
        origin.settimeout(8)
        sent = [
            pool.submit(send, client, b"up  ", phase, device),
            pool.submit(send, origin, b"down", phase, device),
        ]
        received = [pool.submit(receive, origin), pool.submit(receive, client)]
        relays = [lab.a, lab.b]
        for step in range(CUTS):
            phase.wait()
            # Both writers have sent 4 MiB at step 1. The last barrier still
            # holds back 12 MiB in each direction until rekeying is confirmed.
            if device and step == 1:
                lab.checkpoint()
            if device and step == CUTS - 2:
                lab.wait_rotation()
            index, cycle = step % 2, step // 2
            time.sleep(0.09)
            if metered:
                # Let transferred bytes trigger each withdrawal. Preserve the
                # lifetime count on each top-up and re-probe before reuse.
                lab.entry.wait("quota-paused id=1", step + 1)
                lab.exit.wait("peer-quota paths=1", step + 1)
                state = quota("show")
                ceiling = (step + 1) * 1024**2
                check(
                    state["blocked"] == "1"
                    and ceiling - 17000 < int(state["used"]) <= ceiling,
                    "wrong cutoff",
                )
                new_limit = f"{step + 2}MiB" if step + 1 < CUTS else "256MiB"
                check(
                    quota("update", "--limit", new_limit)["used"] == state["used"],
                    "top-up lost usage",
                )
                lab.entry.wait("quota-restored id=1", step + 1)
                lab.exit.wait("peer-quota paths=0", step + 1)
                for endpoint in (lab.entry, lab.exit):
                    endpoint.wait("path-up id=1 ", step + 2)
                continue
            if replace:
                relays[index] = lab.replace_relay(index, relays[index], lab.extra[step])
                continue
            relays[index].stop(crash=True)
            for endpoint in (lab.entry, lab.exit):
                endpoint.wait(f"path-down id={index + 1}", cycle + 1)
            time.sleep(0.11)
            relays[index] = lab.relay(index, f"restart-{step}")
            for endpoint in (lab.entry, lab.exit):
                endpoint.wait(f"path-up id={index + 1} ", cycle + 2)
        for writer, reader in zip(sent, received):
            check(
                writer.result(timeout=20) == reader.result(timeout=20),
                "SHA-256 mismatch",
            )
    expect_quiet(listener)
    for stats in lab.finish():
        check(stats["opened"] == 1, "extra TCP connection")
    event = (
        "quota stops and top-ups" if metered else "replacements" if replace else "cuts"
    )
    print(
        f"{mode}: 32 MiB each way on one TCP session, both SHA-256 digests matched after {CUTS} {event}"
        + (" and device key rotation" if device else "")
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--mode", choices=MODES)
    parser.add_argument(
        "--device",
        action="store_true",
        help="rotate pinned device sessions during transfer",
    )
    scenarios = parser.add_mutually_exclusive_group()
    scenarios.add_argument(
        "--quota",
        action="store_true",
        help="let a shared allowance run out six times and raise it without restarting",
    )
    scenarios.add_argument(
        "--replace",
        action="store_true",
        help="switch to new relay ports during transfer",
    )
    args = parser.parse_args()
    for mode in [args.mode] if args.mode else MODES:
        with (
            tempfile.TemporaryDirectory(prefix="flayer-duplex-") as root,
            socket.socket() as listener,
        ):
            lab_type = DeviceLab if args.device else Lab
            lab = lab_type(root, "tcp", args.binary, extra=CUTS if args.replace else 0)
            failed = True
            try:
                exercise(lab, listener, mode, args.replace, args.quota)
                failed = False
            finally:
                lab.cleanup(failed)


if __name__ == "__main__":
    main()
