"""Single terminal input stream, prompt validation and safe output for local commands."""

import contextlib
import os
import select
import signal
import subprocess
import sys
import time
from pathlib import Path

from service_rows import MODE
from sessions import port_range, unicast
from tunnels import CIPHERS, DEFAULT_CIPHER
from validation import Problem, number

LOCAL = "127.0.0.1"


class Cancel(Exception):
    pass


class TerminalInput:
    """Wait for a line or an interrupt, including signals delivered to a worker."""

    def __init__(self):
        self.pending = bytearray()
        self.wakeup = None

    @contextlib.contextmanager
    def listen(self):
        # A worker may receive SIGTERM while the main thread is blocked in
        # read(). Wake that thread so Python can raise KeyboardInterrupt and
        # run the workspace's normal process cleanup without another keypress.
        with contextlib.ExitStack() as stack:
            reader, writer = os.pipe()
            stack.callback(os.close, reader)
            stack.callback(os.close, writer)
            os.set_blocking(writer, False)
            previous = signal.set_wakeup_fd(writer)
            stack.callback(signal.set_wakeup_fd, previous)
            for sig in (signal.SIGTERM, signal.SIGHUP):
                prior = signal.signal(sig, signal.default_int_handler)
                stack.callback(signal.signal, sig, prior)
            self.wakeup = reader
            try:
                yield
            finally:
                self.wakeup = None
                self.pending.clear()

    def line(self, timeout=None):
        deadline = None if timeout is None else time.monotonic() + timeout
        while b"\n" not in self.pending:
            wait = None if deadline is None else max(0, deadline - time.monotonic())
            ready = select.select([sys.stdin, self.wakeup], [], [], wait)[0]
            if not ready:
                return None
            if self.wakeup in ready:
                os.read(self.wakeup, 4096)
                continue
            if sys.stdin.isatty():
                return input()
            # Keep read-ahead visible to the next prompt and to watch modes.
            # TextIOWrapper can hide subsequent commands from select().
            chunk = os.read(sys.stdin.fileno(), 4096)
            if not chunk:
                if not self.pending:
                    raise EOFError
                break
            self.pending.extend(chunk)
        line, _, self.pending = self.pending.partition(b"\n")
        return line.rstrip(b"\r").decode(sys.stdin.encoding, sys.stdin.errors)


terminal_input = TerminalInput()


def safe(text):
    return "".join(c if c.isprintable() else "?" for c in str(text))


def safe_lines(value):
    return "\n".join(safe(row) for row in value.splitlines())


def show_error(exc):
    if isinstance(exc, Problem):
        print("未完成。" + safe(exc))
    else:
        print("未完成。请检查文件路径、权限和本机端口是否可用。")


def prompt(label, default=None):
    suffix = f" [{default}]" if default is not None else ""
    print(f"{label}{suffix} > ", end="", flush=True)
    value = terminal_input.line().strip()
    if value.lower() in {"q", "返回"}:
        raise Cancel
    return value or (str(default) if default is not None else "")


def choice(label, options, default=None):
    while True:
        value = prompt(label, default).lower()
        if value in options:
            return value
        print("可选项为 " + "、".join(options) + "，输入 q 返回。")


def yes(label, default=False):
    return choice(
        label + " (y/n)", ("y", "n", "是", "否"), "y" if default else "n"
    ) in ("y", "是")


def integer(label, lo, hi, default=None):
    while True:
        try:
            return str(number(prompt(label, default), lo, hi))
        except Problem:
            print(f"请输入 {lo} 到 {hi} 之间的整数。")


def ask_ports(label, default, count=None):
    while True:
        try:
            return port_range(prompt(label, default), count=count)
        except Problem as exc:
            print(exc)


def address(label, default=LOCAL):
    while True:
        try:
            return unicast(prompt(label, default))
        except ValueError:
            pass
        print("请填写具体的数字 IP 地址，例如 127.0.0.1 或 ::1。")


def local_path(question):
    text = prompt(question)
    if not text:
        raise Cancel
    return Path(text).expanduser().absolute()


def run_tool(binary, *args):
    result = subprocess.run(
        [binary, *args],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
        check=False,
    )
    if result.returncode:
        detail = safe(result.stderr.strip())[:350]
        raise Problem(f"操作失败，请核对配置、路径和文件权限。{detail}")
    return result.stdout.strip()


def choose_policy(*legacy, default="auto"):
    # The existing wizards intentionally keep their original numeric shortcuts.
    options = dict(zip("agbsc", ("auto", "game", "bandwidth", "stable", "cost")))
    print("    ".join(f"{key} {MODE[mode]}" for key, mode in options.items()))
    print(
        "    ".join(
            f"{i} {MODE.get(mode, '仅故障备用')}" for i, mode in enumerate(legacy, 1)
        )
    )
    print("自动智能按会话的发送需求选择低延迟或高带宽。极致稳定尽量双发，会增加流量。")
    options.update({str(i): mode for i, mode in enumerate(legacy, 1)})
    current = next(k for k, mode in options.items() if mode == default)
    return options[choice("选路", options, current)]


def choose_cipher(binary, *, encrypted=False):
    report = run_tool(binary, "hardware").split()
    choices = {"1": DEFAULT_CIPHER, "2": "xsalsa20-poly1305"}
    if "aes256gcm=1" in report:
        choices["3"] = "aes-256-gcm"
    if not encrypted:
        choices["4"] = "none"
    print("仅保护入口与出口之间的连接。两端需使用相同算法。")
    label = "   ".join(k + " " + CIPHERS[c] for k, c in choices.items())
    return choices[choice(label, choices, "1")]


def profile_protocol(binary, *, numbered):
    tls = "device_tls=1" in run_tool(binary, "hardware").split()
    if numbered:
        options = {"1": "tcp", "2": "udp"}
        label = "应用协议  1 TCP   2 UDP"
        device = {"3": "tcp", "4": "udp"}
        extra = "   3 TCP 设备身份   4 UDP 设备身份"
    else:
        options = {"tcp": "tcp", "udp": "udp"}
        label = "业务协议 tcp / udp"
        device = {"tcp-device": "tcp", "udp-device": "udp"}
        extra = "，设备身份用 tcp-device / udp-device"
    if tls:
        options.update(device)
        label += extra
    selected = choice(label, options, next(iter(options)))
    if selected not in device:
        return options[selected], []
    period = integer("会话密钥轮换间隔，秒", 5, 86400, 3600)
    print("设备身份 · TLS 1.3。每端各用自己的私钥，只部署对应子目录。")
    return options[selected], ["auth device", f"rekey-seconds {period}"]
