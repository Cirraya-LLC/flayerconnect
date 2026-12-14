<img src="assets/icon.svg" width="64" height="64" alt="">

# FlayerConnect

FlayerConnect is an experimental C++23 networking project for forwarding traffic over
independently managed paths. Endpoints choose their own routes from an explicit set
of peers. The first milestone tests whether a session can survive a relay failure.

## Build and test

Use CMake 3.22+, a C++23 compiler, standalone Asio, pkg-config and libsodium 1.0.18+.
Build on macOS or Linux.

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```
