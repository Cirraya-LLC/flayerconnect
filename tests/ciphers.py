"""Check each supported tunnel cipher and prevent downgrade on reload."""

import contextlib
import os
import socket
import subprocess
import sys
import tempfile

from integration import LOCAL, Lab, check, udp_roundtrip
from reconfigure import exchange, pair
from services import backend


def run(binary, protocol, cipher):
    with (
        tempfile.TemporaryDirectory(prefix="flayer-cipher-") as root,
        contextlib.ExitStack() as stack,
    ):
        lab = Lab(root, protocol, binary)
        failed = True
        try:
            target = backend(stack, lab, lab.origin)
            lab.start(f"rule {LOCAL}/32 duplicate 1,2", cipher=cipher)
            chosen = cipher or "xchacha20-poly1305"
            for child in (lab.entry, lab.exit):
                report = subprocess.check_output(
                    [binary, "check", child.path], text=True
                )
                check(f"cipher={chosen}" in report, "wrong active cipher")
                check(
                    ("WARNING" in report) == (chosen == "none"),
                    "plaintext warning lost",
                )
                check(
                    f"cipher={chosen}" in child.log.read_text(),
                    "missing startup report",
                )

            if protocol == "tcp":
                stream = pair(stack, target, lab.app)

                def roundtrip():
                    exchange(stream, os.urandom(32768))
            else:
                s = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
                s.settimeout(3)
                s.connect((LOCAL, lab.app))
                assoc = udp_roundtrip(s, target, b"")

                def roundtrip():
                    check(
                        udp_roundtrip(s, target, os.urandom(1100)) == assoc,
                        "UDP mapping changed",
                    )

            roundtrip()
            for child in (lab.entry, lab.exit):
                original = child.path.read_text()
                alt = "none" if chosen != "none" else "xsalsa20-poly1305"
                new = original.replace(f"cipher {chosen}\n", "") + f"cipher {alt}\n"
                child.replace_config(new, "reload-rejected")
                roundtrip()
                child.replace_config(original)
            lab.a.stop(crash=True)
            roundtrip()
            lab.finish()
            failed = False
            print(protocol, cipher or "default", "ok")
        finally:
            lab.cleanup(failed)


if __name__ == "__main__":
    binary, protocol = sys.argv[1:]
    status = subprocess.check_output([binary, "hardware"], text=True)
    choices = [None, "xchacha20-poly1305", "xsalsa20-poly1305", "none"]
    if "aes256gcm=1" in status:
        choices.append("aes-256-gcm")
    for choice in choices:
        run(binary, protocol, choice)
