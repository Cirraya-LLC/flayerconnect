"""Use local prefix lists and ASN CSVs without sending client addresses anywhere."""

import contextlib
import socket
import subprocess
import sys
import tempfile

from integration import LOCAL, Lab, check, expect_quiet, udp_roundtrip
from reconfigure import exchange, pair
from services import backend


def run(lab, stack):
    labels = lab.root / "providers.local"
    labels.write_text("127.0.0.0/8 cable\n::/0 other\n2001:db8::/32 fibre\n")
    asn = lab.root / "asn.csv"
    asn.write_text(
        "network,autonomous_system_number,autonomous_system_organization\n"
        '127.0.0.1/32,64512,"Example, local"\n"2001:db8:1::/48","64513",example\n'
    )
    target = backend(stack, lab, lab.origin)
    rules = """carrier-file providers.local
carrier-file asn.csv
carrier AS64512 adaptive 2
carrier AS64513 stripe 1
carrier cable best 1
carrier fibre duplicate 1,2
rule 127.0.0.1/32 duplicate 1,2
rule 127.0.0.2/32 best 2
rule 127.0.0.0/8 best 1,2
rule 2001:db8::/32 duplicate 1,2
rule 192.0.2.0/24 best 2"""
    tcp = lab.protocol == "tcp"
    if tcp:
        rules += "\nclient-rtt-ms 120"
    lab.start(rules)
    entry = lab.entry

    def explain(source, expected):
        line = subprocess.check_output(
            [lab.binary, "explain", entry.path, source], text=True
        )
        check(line.strip() == expected, f"unexpected result {line}")

    explain(LOCAL, "carrier=AS64512 service=0 mode=adaptive paths=2")
    explain("127.0.0.2", "carrier=cable service=0 rule=denied")
    explain("127.0.0.3", "carrier=cable service=0 mode=best paths=1")
    explain("192.0.2.1", "carrier=unknown service=0 mode=best paths=2")
    explain("2001:db8:1::1", "carrier=AS64513 service=0 mode=stripe paths=1")
    explain("2001:db8:2::1", "carrier=fibre service=0 mode=duplicate paths=1,2")
    explain("::1", "carrier=other service=0 rule=denied")
    if tcp:
        stream = pair(stack, target, lab.app)

        def send():
            exchange(stream, b"live session")
    else:
        client = stack.enter_context(socket.socket(socket.AF_INET, lab.kind))
        client.connect((LOCAL, lab.app))
        client.settimeout(3)

        def send():
            udp_roundtrip(client, target, b"live session")

    send()
    log = entry.traffic(1)
    check(log["tx_flow_bytes"] == 0, "carrier restriction ignored")
    entry.wait("carrier=AS64512")
    if tcp and sys.platform in ("darwin", "linux"):
        entry.wait("client_rtt_ms=")
        entry.wait("client_retransmits=")
    initial = entry.path.read_text()
    text = labels.read_text()
    labels.write_text(text + "127.0.0.1/32 conflicting\n")
    entry.replace_config(initial, "reload-rejected duplicate carrier prefix")
    send()
    labels.write_text(text)
    entry.replace_config(initial.replace("AS64512 adaptive 2", "AS64512 best 1"))
    if tcp:
        check(not stream[0].recv(1), "TCP policy change did not close old flow")
        stream = pair(stack, target, lab.app)
    send()
    check(entry.traffic(1)["tx_payload_bytes"] > 0, "new rule did not move the flow")
    expect_quiet(target)
    lab.finish()


def main(binary, protocol):
    with (
        tempfile.TemporaryDirectory(prefix="flayer-carrier-") as root,
        contextlib.ExitStack() as stack,
    ):
        lab = Lab(root, protocol, binary)
        failed = True
        try:
            run(lab, stack)
            failed = False
        finally:
            lab.cleanup(failed)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
