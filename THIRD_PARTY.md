# Third-party notices

The [Apache License 2.0](LICENSE) covers FlayerConnect's own code and
documentation unless a file specifies other terms. Dependencies retain
their own licenses. Builds use system headers and libraries.

| Component | Use | Notice and terms |
| --- | --- | --- |
| [Standalone Asio](https://think-async.com/Asio/) | C++ networking headers | [Copyright](licenses/asio.txt) and [Boost Software License 1.0](licenses/BSL-1.0.txt) |
| [libsodium](https://github.com/jedisct1/libsodium) | Cryptography | [ISC](licenses/libsodium.txt) |
| [OpenSSL 3.0+](https://openssl-library.org/) | TLS 1.3 for device pairing in the default CLI build | [Apache License 2.0](https://openssl-library.org/source/license/) |
| [libcurl](https://curl.se/libcurl/) | Optional HTTPS pool updates | [curl license](licenses/curl.txt) |
| [libbpf](https://github.com/libbpf/libbpf) | Optional Linux BPF integration | [BSD 2-Clause option](licenses/libbpf.txt) |

The two embedded Linux programs in `src/bpf/` retain their existing
`Dual BSD/GPL` kernel license declarations. The [Linux kernel licensing
guide](https://docs.kernel.org/process/license-rules.html) describes the
role of loader-visible declarations.

Installed Python tools use the standard library. The optional HTTP/3 test
in the source tree (`tests/quic_http3.py`) uses [aioquic](https://pypi.org/project/aioquic/)
(BSD-3-Clause) and [cryptography](https://pypi.org/project/cryptography/)
(Apache-2.0 or BSD-3-Clause).
These test packages are installed separately and are not bundled.
The interpreter, compilers, operating
system and optional external services are supplied separately. When packaging
binaries, check the exact versions and transitive libraries in your build
and include their applicable notices. The notices here reflect a reference
build and upstream license texts.
