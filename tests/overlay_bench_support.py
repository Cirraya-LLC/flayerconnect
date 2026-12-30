"""Clock sampling and bounded bidirectional traffic for overlay_bench.py."""

import ctypes
import errno
import os
import select
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

from integration import check, paced_wait

from overlay import checksum, packet


def cpu_reader(pid):
    """Read user + system CPU in ns while the process is alive, without polling."""
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform == "darwin":
        # rusage_info_v0 starts with a 16-byte UUID then ten uint64_t fields.
        # Its user/system counters are Mach ticks, not ns on Apple Silicon.
        info = (ctypes.c_uint64 * 12)()
        scale = (ctypes.c_uint32 * 2)()
        check(libc.mach_timebase_info(scale) == 0, "missing Mach timebase")

        def read():
            if libc.proc_pid_rusage(pid, 0, ctypes.byref(info)) != 0:
                raise OSError(ctypes.get_errno(), "proc_pid_rusage")
            return (info[2] + info[3]) * scale[0] // scale[1]

        return read
    if sys.platform.startswith("linux"):
        clock = ctypes.c_int()
        error = libc.clock_getcpuclockid(pid, ctypes.byref(clock))
        if error:
            raise OSError(error, "clock_getcpuclockid")
        return lambda: time.clock_gettime_ns(clock.value)
    raise RuntimeError("This benchmark needs Linux or macOS process counters")


def stop_and_measure(process):
    """Return one endpoint's peak RSS in bytes, never the Python parent's."""
    peak = None
    if sys.platform.startswith("linux"):
        # wait4 can include the larger Python address space before exec.
        # VmHWM belongs to the current mm and is lost on process exit.
        status = Path(f"/proc/{process.pid}/status").read_text()
        row = next(
            (line for line in status.splitlines() if line.startswith("VmHWM:")), ""
        )
        fields = row.split()
        check(len(fields) == 3 and fields[2] == "kB", "missing Linux VmHWM")
        peak = int(fields[1]) * 1024
    process.terminate()
    deadline = time.monotonic() + 3
    while True:
        pid, status, usage = os.wait4(process.pid, os.WNOHANG)
        if pid:
            process.returncode = os.waitstatus_to_exitcode(status)
            check(process.returncode == 0, "overlay did not shut down cleanly")
            # Darwin reports bytes. RUSAGE_CHILDREN would mix in prior trials.
            return usage.ru_maxrss if peak is None else peak
        check(time.monotonic() < deadline, "overlay shutdown timed out")
        paced_wait(0.005)


def socket_pair():
    # Darwin's default Unix datagram receive buffer can be only 4 KiB.
    pair = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        for sock in pair:
            for option in (socket.SO_RCVBUF, socket.SO_SNDBUF):
                sock.setsockopt(socket.SOL_SOCKET, option, 128 * 1024)
    except BaseException:
        for sock in pair:
            sock.close()
        raise
    return pair


def prefix(source, destination, size, warmup):
    """One IPv4/UDP header checksum for every sequence and its complement."""
    head = bytearray(packet(source, destination, size))
    head[28] = int(warmup)
    head[-8:] = b"\0" * 4 + b"\xff" * 4
    head[26:28] = b"\0\0"
    pseudo = head[12:20] + struct.pack("!BBH", 0, 17, size - 20)
    struct.pack_into("!H", head, 26, checksum(pseudo + head[20:]) or 65535)
    return bytes(head[:-8])


class Direction:
    def __init__(self, src, dst, links, tags, size, warmup):
        self.source = links[src]
        self.sink = links[dst]
        self.prefix = prefix(src, dst, size, warmup)
        self.size = size
        self.tags = tags
        self.sent = self.valid = self.duplicates = self.invalid = 0
        self.blocked = self.expired = 0
        self.seen = bytearray(len(tags))

    def fill(self, window):
        # New credits come from verified deliveries, never from successful
        # writes alone. A stalled consumer cannot fill unbounded kernel queues.
        end = min(len(self.tags), self.valid + self.expired + window)
        while self.sent < end:
            try:
                n = self.source.send(self.prefix + self.tags[self.sent])
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS):
                    raise
                self.blocked += 1
                break
            check(n == self.size, "short injection")
            self.sent += 1

    def drain(self, window):
        for _ in range(window):
            try:
                data = self.sink.recv(2048)
            except BlockingIOError:
                return
            if len(data) != self.size:
                self.invalid += 1
                continue
            serial = struct.unpack_from("!I", data, -8)[0]
            if serial >= self.sent or data != self.prefix + self.tags[serial]:
                self.invalid += 1
            elif self.seen[serial]:
                self.duplicates += 1
            else:
                self.seen[serial] = 1
                self.valid += 1

    def stats(self, timed):
        return {
            "sent": self.sent,
            "valid": self.valid,
            "lost": self.sent - self.valid,
            "late": self.valid - timed,
            "duplicates": self.duplicates,
            "invalid": self.invalid,
            "blocked_sends": self.blocked,
            "expired_credits": self.expired,
        }


def native_exchange(native, links, size, count, window, clocks, warmup):
    """Keep Python out of the data path. Only the two markers bracket endpoint CPU."""
    fds = links["a"].fileno(), links["b"].fileno()
    cmd = [native, *map(str, (*fds, size, count, window))]
    with subprocess.Popen(
        cmd, pass_fds=fds, stdin=subprocess.PIPE, stdout=subprocess.PIPE
    ) as driver:
        try:
            for src, dst in ("ab", "ba"):
                driver.stdin.write(prefix(src, dst, size, warmup))
            driver.stdin.flush()
            check(
                select.select([driver.stdout], [], [], 5)[0], "native startup timeout"
            )
            check(driver.stdout.readline() == b"ready\n", "native driver not ready")
            before = [read() for read in clocks]
            driver.stdin.write(b"g")
            driver.stdin.flush()
            check(
                select.select([driver.stdout], [], [], 65)[0], "native transfer timeout"
            )
            done = driver.stdout.readline().split()
            cpu = [read() - start for read, start in zip(clocks, before, strict=True)]
            check(len(done) == 2 and done[0] == b"done", "native transfer failed")
            elapsed = int(done[1])
            # Read both reports through the same buffered stream as the markers.
            check(driver.wait(timeout=3) == 0, "native driver failed")
            rows = [
                {k: int(v) for k, v in (item.split("=") for item in line.split())}
                for line in driver.stdout.read().decode("ascii").splitlines()
            ]
        finally:
            if driver.poll() is None:
                driver.kill()
    check(len(rows) == 2 and elapsed > 0, "incomplete native results")
    thread_cpu = [r["driver_cpu_ns"] for r in rows]
    return {
        "a_to_b": rows[0],
        "b_to_a": rows[1],
        "elapsed_ns": elapsed,
        "driver_cpu_pct": 100 * sum(thread_cpu) / elapsed,
        "driver_peak_thread_pct": 100 * max(thread_cpu) / elapsed,
        "endpoint_cpu_ns": cpu,
    }


def exchange(links, size, count, window, clocks, *, native=None, warmup=False):
    """Keep both directions open without requesting snapshots in the timed loop."""
    if native:
        return native_exchange(native, links, size, count, window, clocks, warmup)
    tags = [struct.pack("!II", i, 0xFFFFFFFF - i) for i in range(count)]
    ab = Direction("a", "b", links, tags, size, warmup)
    ba = Direction("b", "a", links, tags, size, warmup)
    sockets = list(links.values())
    for sock in sockets:
        sock.setblocking(False)
    start_cpu = [read() for read in clocks]
    driver = time.process_time_ns()
    start = time.perf_counter_ns()
    deadline = start + 60_000_000_000
    while ab.valid < count or ba.valid < count:
        check(time.perf_counter_ns() < deadline, "transfer exceeded 60 seconds")
        ab.fill(window)
        ba.fill(window)
        # Wait for either direction, then drain both before injecting again.
        if select.select(sockets, [], [], 0.05)[0]:
            ab.drain(window)
            ba.drain(window)
        elif ab.sent == ba.sent == count:
            break
        else:
            # Lost packets can consume a whole window. Allow further sends
            # but mark the trial, and keep accepting late sequence numbers.
            for flow in (ab, ba):
                flow.expired = max(flow.expired, flow.sent - flow.valid)
    elapsed = time.perf_counter_ns() - start
    driver = time.process_time_ns() - driver
    cpu = [read() - old for read, old in zip(clocks, start_cpu, strict=True)]

    # Look for trailing duplicates outside the throughput interval. Count
    # delayed deliveries as late, never as bytes transferred during timing.
    ab_timed, ba_timed = ab.valid, ba.valid
    deadline = time.monotonic() + 0.05
    while (remaining := deadline - time.monotonic()) > 0:
        if not select.select(sockets, [], [], remaining)[0]:
            break
        ab.drain(window)
        ba.drain(window)
    return {
        "a_to_b": ab.stats(ab_timed),
        "b_to_a": ba.stats(ba_timed),
        "elapsed_ns": elapsed,
        "driver_cpu_pct": 100 * driver / elapsed,
        "driver_peak_thread_pct": 100 * driver / elapsed,
        "endpoint_cpu_ns": cpu,
    }
