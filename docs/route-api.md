# Use the route selector from C

English · [简体中文](route-api.zh-CN.md) · [C header](../include/flayer/route.h) · [Runnable example](../examples/route/main.c)

Use `libflayer_route` to pick paths in a program that already owns its
transport. It shares the CLI's ranking, demand classification, hysteresis
and weighted distribution code. The library opens no sockets and starts no
worker threads. You supply trusted measurements and enforce access, quotas
and delivery.

## Build only the library

The full project builds the library by default. To build just the library
and its tests, use CMake 3.22+, Ninja and C11 and C++23 compilers. This
configuration needs no Asio, libsodium, Python or pkg-config.

```sh
cmake -S . -B out/route -G Ninja -DCMAKE_BUILD_TYPE=Release -DFLAYER_BUILD_CLI=OFF
cmake --build out/route --parallel 2
ctest --test-dir out/route --output-on-failure
cmake --install out/route --prefix "$PWD/out/prefix"
cmake -S examples/route -B out/consumer -G Ninja -DCMAKE_PREFIX_PATH="$PWD/out/prefix"
cmake --build out/consumer
./out/consumer/route_example
```

The installed CMake package exports `Flayer::route`. A C application can
use `find_package(FlayerRoute 0.1 CONFIG REQUIRED)` and link that target.
The library uses the platform C++ runtime internally. For a CLI-only build
set `-DFLAYER_BUILD_SDK=OFF`.

## Replay the example

The [example](../examples/route/main.c) uses two synthetic paths. It never
contacts a service. The first frame is a 64-byte request. The next four are
16 KiB chunks, 10 ms apart. Before the last frame the example marks path 2 down.

| Frame | Input | Decision |
| --- | --- | --- |
| 0 | Small request | Path 1 at 12 ms |
| 4 | Sustained data | Path 2 at 100,000 kbit/s |
| 5 | Only path 1 remains live | Path 1 immediately |

## Call order and ownership

1. Check `flayer_route_abi() == FLAYER_ROUTE_ABI` (currently 1). Create a
   table and a flow for each independent sending direction. Check creation
   for null. Flows can share a read-only table. Serialize calls on one flow
   and exclude readers while changing or destroying a table.
2. Use `flayer_table_replace` with a complete snapshot of up to 32 paths.
   The library copies the input. An invalid snapshot preserves the old
   table. On a failed refresh, enforce any withdrawals in the allowed mask
   before another send. An empty snapshot withdraws everything.
3. Assign stable IDs 1–32. Set `FLAYER_UP` only for reachable paths.
   Paths with the same `domain`, including zero, share a failure domain.
   The API accepts one domain per path. Use conservative grouping for
   multi-hop routes. A live standby is eligible only when all permitted
   regular paths are down or excluded.
4. Call `flayer_flow_select` once per original data frame. The allowed mask
   is the intersection of policy and current budget eligibility. Build it
   with `flayer_path_bit(id)`. Zero denies all. The overdue mask is a hint
   for feedback-aware modes. Time is nondecreasing in milliseconds per
   flow, including feedback calls. Supply the original payload length for
   demand classification and a positive frame length including overhead
   for weighted distribution.
5. Send only on bits in `transmit_mask` after rechecking authority and
   available credit. A striped decision selects one path per frame.
   A duplicated decision requests two copies. The preferred `primary`
   and repair candidate `reserve` are path IDs. A reserve alone never
   requests another transmission.
6. For `auto`, `game`, `cost` or `economy`, a positive delay passed to
   `flayer_flow_feedback` temporarily avoids a path after missing feedback.
   Pass zero on a confirmed delivery. Do authentication, deduplication,
   retransmission, queueing and accounting in the caller.
7. Release each flow and table with their destroy functions. Start a new
   flow when changing mode or reusing the same IDs for unrelated routes.

`FLAYER_NO_ROUTE` means no authorized live path at that instant. The
observation can still update demand and time. Negative results indicate
an invalid input, allocation failure or internal error. Any non-success
result clears the decision if provided. Never reuse an earlier mask.

See the [mode descriptions](usage.md#choosing-paths), [field ranges](../include/flayer/route.h)
and [C tests](../tests/route_api.c). The API is experimental. Pin the header
and library to the same version while evaluating it.
