"""Carry 32 MiB each way through six relay failures or live replacements on loopback."""

import argparse
import hashlib
import socket
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from integration import LOCAL, Lab, check, expect_quiet

BLOCK = 8192
BLOCKS = 4096
CUTS = 6
MODES = ("best", "duplicate", "adaptive", "stripe")


def send(sock, tag, phase):
    digest = hashlib.sha256()
    for i in range(BLOCKS):
        # Synchronize the start of each 4 MiB phase, then keep writing while
        # the control thread removes a relay and waits for it to rejoin.
        if i % 512 == 0 and i < CUTS * 512:
            phase.wait()
        data = (i.to_bytes(4, "big") + tag) * (BLOCK // 8)
        sock.sendall(data)
        digest.update(data)
        time.sleep(0.00075)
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


def exercise(lab, listener, mode, replace):
    listener.bind((LOCAL, lab.origin))
    listener.listen(1)
    listener.settimeout(8)
    lab.start(f"rule {LOCAL}/32 {mode} 1,2")
    phase = threading.Barrier(3, timeout=12)
    with (
        socket.create_connection((LOCAL, lab.app), timeout=8) as client,
        listener.accept()[0] as origin,
        ThreadPoolExecutor(max_workers=4) as pool,
    ):
        origin.settimeout(8)
        sent = [
            pool.submit(send, client, b"up  ", phase),
            pool.submit(send, origin, b"down", phase),
        ]
        received = [pool.submit(receive, origin), pool.submit(receive, client)]
        relays = [lab.a, lab.b]
        for step in range(CUTS):
            phase.wait()
            index, cycle = step % 2, step // 2
            time.sleep(0.09)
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
    event = "replacements" if replace else "cuts"
    print(
        f"{mode}: 32 MiB each way on one TCP session, both SHA-256 digests matched after {CUTS} {event}"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--mode", choices=MODES)
    parser.add_argument(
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
            lab = Lab(root, "tcp", args.binary, extra=CUTS if args.replace else 0)
            failed = True
            try:
                exercise(lab, listener, mode, args.replace)
                failed = False
            finally:
                lab.cleanup(failed)


if __name__ == "__main__":
    main()
