# Your first encrypted TCP tunnel

[简体中文](quickstart.zh-CN.md) · [Build FlayerConnect](../README.md)

This example uses the default pre-shared key. For separate endpoint keys
and automatic rotation, follow the [device pairing walkthrough](device.md).

Run from the checkout with a built `./build/flayer` and a POSIX shell.
The [native-only build](../README.md#build) skips the Python test dependency.
The tunnel needs no Python or GUI. All three ports stay on `127.0.0.1`.

```text
client → entry :18080 → encrypted TCP path → exit :24001 → service :8080
```

1. Use an existing TCP service on port `8080`. For an interactive test, open
   a terminal and start a listener with BSD or OpenBSD netcat if available.

   ```sh
   /usr/bin/nc -l 127.0.0.1 8080
   ```

2. Start the pair in another terminal. If `flayer` is on your PATH, omit
   `FLAYER=./build/flayer`.

   ```sh
   FLAYER=./build/flayer sh examples/quickstart/run.sh
   ```

3. Wait for `Tunnel ready`. Point your application at **127.0.0.1:18080**.
   With the netcat listener, run the following in a third terminal. Type a
   line and press Enter. Reply from the first terminal to check both directions.

   ```sh
   /usr/bin/nc 127.0.0.1 18080
   ```

4. Press Ctrl+C in the launcher terminal to stop both endpoints and delete the
   temporary keys. Close any remaining netcat sessions. If either endpoint
   exits unexpectedly, the launcher stops the other and reports a failure.

The [launcher](../examples/quickstart/run.sh) uses `flayer pair` to generate
private endpoint directories, `flayer check` on both files and `flayer run`
for each endpoint. Readiness confirms the encrypted path. The first client
connection tests the service itself. For busy ports, copy the
[manifest](../examples/quickstart/pair.conf), change the ports and pass the
copy as the launcher's first argument.

## Move to two machines you control

Run `flayer ips` on each host. In a copy of the manifest, replace the two
`path` addresses with reachable interface IPs in entry, exit order. Keep TCP
source port `0` and allow only the entry host to reach exit port `24001`.
The existing `service` and `rule` keep the client and target local to their
respective hosts.

Run `flayer pair pair.conf my-tunnel` **once** in a private directory.
Securely copy only the matching `entry` or `exit` subdirectory to each host.
From inside each one, start the exit first, then the entry.

```sh
flayer check flayer.local.conf
flayer run flayer.local.conf
```

Default XChaCha20-Poly1305 protects the entry-to-exit hop. Keep application
TLS where end-to-end protection matters. This example has one path. Restarting
either endpoint breaks established TCP sessions. See the [protocol](protocol.md),
[usage guide](usage.md) and [multi-IP guide in Chinese](ip-pool.zh-CN.md).
