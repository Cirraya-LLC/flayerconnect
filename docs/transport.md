# TCP windows, path MTU and QUIC

English · [简体中文](transport.zh-CN.md) · [Loopback benchmark](transport-bench.md) · [Record protocol](protocol.md)

Upgrade both endpoints to 0.2 to use the new defaults. Check a [snapshot](metrics.md)
under a representative load before tuning. Single-host `forward` takes neither setting.

## Configure a sender

This excerpt carries a TCP service over UDP. Keep the key, paths, service and
source rules from your configuration. Replace any existing lines for these settings.

```text
protocol tcp
transport udp
tcp-window 1024
path-mtu 1280
```

| Setting | Default | Applies to | Effect |
| --- | ---: | --- | --- |
| `tcp-window` | 1024 records | TCP services, 16–4096 | Caps outstanding records per direction per flow. Use 16 for a fixed-window comparison. |
| `path-mtu` | 1280 bytes | UDP carriers, 576–65535 | One outbound budget for all paths on this endpoint. Size it for the smallest path. |

Each direction is independent. Changing a limit requires restarting that endpoint,
which closes its application sockets. A live reload that changes a limit fails
and leaves the previous configuration active. Remove both settings from files
you roll back to a 0.1 executable.

## How the window changes

Each direction starts at 16 records. The receiver acknowledges contiguous data
after writing it to its local socket. With sustained demand, acknowledgements
open the window and the sender paces small batches. Loss, stalled feedback or
persistently delayed acknowledgements shrink the window. An idle sender
starts small again. Shared buffers, carrier queues, service rates and quotas can
restrict flight size. A higher ceiling can increase memory use and reorder delay.

On TCP carriers, normal data waits when all selected output queues are at
least half full. Interactive traffic can use reserved capacity. A slow secondary
cannot block a healthy primary by filling only its own queue. In duplicate
mode, a full queue may leave only one copy accepted. Only accepted copies
count as sent. A rejected TCP repair stays pending for another attempt.

Multiply target bytes per second by the acknowledgement round trip in seconds,
divide by bytes per record and round up. At 100 Mbps, 38 ms and 1100 bytes per
record this gives 432 records before allowing for losses, overhead, small writes
or processing. A slow leg of a stripe can delay cumulative acknowledgements.

## Size the path

A UDP carrier limits the body to `min(1100, path-mtu - 168)` bytes. The reserve
covers a basic IPv6 header (40), UDP (8), an active-relay wrapper (26) and record
overhead (94). This margin on direct IPv4 paths lets the same record move to
another path. The default allows 1100 bytes, and an MTU of 576 allows 408.
Larger MTUs never raise the limit above 1100. A TCP carrier allows 16 KiB per
TCP service record or 1100 bytes for UDP services.

This is a configured encapsulation budget. The program leaves interfaces alone
and does no automatic path MTU discovery. Allow for extra VPNs, IP extension
headers and smaller downstream links. Smaller records increase processing and
header overhead. A local setting cannot limit records sent by the other endpoint.

## UDP services and HTTP/3

```text
protocol udp
transport udp
path-mtu 1280
```

The tunnel accepts 0–1500 bytes of UDP application payload. Above the local
record limit, a datagram uses two to four independently authenticated pieces,
each with a four-byte prefix. The receiver holds up to 256 partial datagrams for
at most one second from each first piece. Only complete datagrams reach the
local socket. A missing piece can lose the entire datagram. Feedback modes
retry whole datagrams. Quotas charge framing, copies and repairs.

A UDP datagram carrying a [QUIC client Initial](https://datatracker.ietf.org/doc/html/rfc9000#section-14.1)
needs at least 1200 bytes of payload. Applications keep their own QUIC stack and
certificates. The optional [HTTP/3 test](../tests/quic_http3.py) verifies a local
certificate, sends a request, stops the primary relay and sends a second request
on the same connection.

```sh
python3 -m venv out/quic-env
out/quic-env/bin/python -m pip install aioquic==1.10.0
out/quic-env/bin/python -B tests/quic_http3.py build/flayer
```

For CTest, configure with `-DFLAYER_TEST_QUIC=ON` and
`-DPython3_EXECUTABLE="$PWD/out/quic-env/bin/python"`. Normal builds and the
runtime need no aioquic dependency.

## Inspect a mixed deployment

Send `SIGUSR1` to the endpoint and read a complete snapshot with `flayer metrics entry.log`.

- `transport.peer_transport` is 0 until the peer's own probe arrives, 1 for
  legacy support or 2 for the new transport. This is independent of service
  numbering. A peer restart resets detection.
- `record_payload` limits body bytes. `path_mtu` and `tcp_window_limit` appear
  only when applicable. TCP stays at 16 records until support is confirmed.
  Legacy peers accept only single-record datagrams, up to 1100 bytes by
  default and potentially fewer with a smaller local MTU.
- Each path's `tx_fragments` counts transmitted pieces including copies and
  repairs. Compare it with `repairs`, `tx_bytes` and `summary.rejected`.
- The native TCP `session` row shows `tcp_window`, `tcp_inflight`,
  `tcp_inflight_bytes`, `tcp_reorder_bytes` and `tcp_window_cuts`.
  The exporter omits per-flow details.
