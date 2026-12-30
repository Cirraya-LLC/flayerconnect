"""Optional HTTP/3 interop via a real QUIC connection on loopback.

Requires aioquic. The endpoint certificate is ephemeral, is trusted only by
this client and has a subjectAltName for the test origin.
"""

import argparse
import asyncio
import datetime
import os
import tempfile

from aioquic.asyncio import QuicConnectionProtocol, connect, serve
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from device_tools import DeviceLab
from integration import LOCAL, Lab, check


def endpoints(size):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
        .sign(key, hashes.SHA256())
    )
    options = {"alpn_protocols": ["h3"], "max_datagram_size": size, "idle_timeout": 6}
    server = QuicConfiguration(
        is_client=False, certificate=cert, private_key=key, **options
    )
    client = QuicConfiguration(
        is_client=True,
        cadata=cert.public_bytes(serialization.Encoding.PEM),
        server_name="localhost",
        **options,
    )
    return server, client


class Http(QuicConnectionProtocol):
    """One outstanding POST per connection, with an echoed response body."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = None
        self.responses = asyncio.Queue()
        self.headers = {}
        self.body = bytearray()

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            check(event.alpn_protocol == "h3", "HTTP/3 was not negotiated")
            self.http = H3Connection(self._quic)
        if self.http is None:
            return
        for h3 in self.http.handle_event(event):
            if isinstance(h3, HeadersReceived):
                self.headers = dict(h3.headers)
            elif isinstance(h3, DataReceived):
                self.body.extend(h3.data)
            else:
                continue
            if h3.stream_ended:
                data = bytes(self.body)
                if self.headers.get(b":method") == b"POST":
                    self.http.send_headers(h3.stream_id, [(b":status", b"200")])
                    self.http.send_data(h3.stream_id, data, end_stream=True)
                    self.transmit()
                else:
                    self.responses.put_nowait(
                        (h3.stream_id, self.headers.get(b":status"), data)
                    )
                self.headers = {}
                self.body.clear()

    async def exercise(self):
        data = os.urandom(65536)
        stream = self._quic.get_next_available_stream_id()
        headers = [
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"localhost"),
            (b":path", b"/echo"),
        ]
        self.http.send_headers(stream, headers)
        self.http.send_data(stream, data, end_stream=True)
        self.transmit()
        result = await asyncio.wait_for(self.responses.get(), 8)
        check(result == (stream, b"200", data), "HTTP/3 round trip changed")


async def exchange(lab, size):
    server_cfg, client_cfg = endpoints(size)
    device = isinstance(lab, DeviceLab)
    if device:
        server_cfg.idle_timeout = client_cfg.idle_timeout = 18
    server = await serve(
        LOCAL, lab.origin, configuration=server_cfg, create_protocol=Http
    )
    try:
        async with connect(
            LOCAL, lab.app, configuration=client_cfg, create_protocol=Http
        ) as client:
            await client.exercise()
            # Keep both HTTP/3 requests on the very same QUIC connection.
            if device:
                await asyncio.to_thread(lab.checkpoint)
            await asyncio.to_thread(lab.a.stop, crash=True)
            await asyncio.to_thread(lab.entry.wait, "path-down id=1")
            if device:
                await asyncio.to_thread(lab.wait_rotation)
            await client.exercise()
    finally:
        server.close()


def scenario(binary, mtu, size, device=False):
    with tempfile.TemporaryDirectory() as root:
        lab_type = DeviceLab if device else Lab
        lab = lab_type(root, "udp", binary)
        try:
            options = f"path-mtu {mtu}"
            lab.start(
                f"rule {LOCAL}/32 best 1,2",
                entry_services=f"service {LOCAL}:{lab.app}\n{options}",
                exit_services=f"service {LOCAL}:{lab.origin}\n{options}",
            )
            asyncio.run(asyncio.wait_for(exchange(lab, size), timeout=24))
            for endpoint in (lab.entry, lab.exit):
                check(endpoint.traffic(1)["tx_fragments"] > 0, "no HTTP/3 fragments")
                check(
                    endpoint.traffic(2)["tx_fragments"] > 0,
                    "failover did not carry HTTP/3",
                )
            entry, exit_stats = lab.finish()
            for stats in (entry, exit_stats):
                check(
                    stats["opened"] == 1 and stats["rejected"] == 0,
                    "mapping changed or rejected",
                )
            print(
                f"HTTP/3 echoed both requests intact, path-mtu={mtu}, QUIC datagram size={size}"
                + (", device keys rotated" if device else "")
            )
        finally:
            lab.cleanup(False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument(
        "--device",
        action="store_true",
        help="rotate pinned device sessions between requests",
    )
    args = parser.parse_args()
    scenario(args.binary, 1280, 1200, args.device)
    scenario(args.binary, 576, 1452, args.device)
