# 按机器选择的转发优化

```sh
./build/flayer hardware
cmake --build build --target flayer_bench
./build/flayer_bench
ctest --test-dir build -R 'core|hardware' --output-on-failure
```

`profile` 表示调优策略，`family` 和 `model` 是十进制 CPUID 值。型号相近的机器可能共享同一策略。
`rank` 是当前进程选用的候选路径查找内核。`cache_line` 单位为字节，`l2_kib` 为系统报告的二级缓存大小，
0 表示未知。`buffers_per_class` 是每个端点每种尺寸最多保留的空闲密文缓冲区数量。

## 服务器与指令集

默认构建可在同一架构的不同机器间使用。C11 内核检查 x86 的 CPUID、OSXSAVE 和 XCR0，
确认系统能保存相应寄存器后再使用向量指令。虚拟机隐藏能力时会自动降级。
查找首先检查排名第一的线路，命中即返回。其余情况按 4、8 或 16 个候选一组查找允许的最前一项。

| 常见机器或微架构 | 首选查找实现 | 可选的 `FLAYER_TUNE` |
| --- | --- | --- |
| Xeon E5-2660 / 2670 / 2680，初代和 v2 | SSE2 | `sandybridge`、`ivybridge` |
| 同系列 v3 和 v4 | AVX2 | `haswell`、`broadwell` |
| Xeon Scalable，Skylake / Cascade Lake | AVX2 | `skylake-avx512` |
| Ice Lake、Sapphire Rapids、Emerald Rapids、Granite Rapids | AVX-512F | `icelake-server`、`sapphirerapids`、`graniterapids` |
| EPYC 7002 / 7003 | AVX2 | `znver2`、`znver3` |
| EPYC 9004 | AVX2 | `znver4` |
| EPYC 9005 | AVX-512F | `znver5` |
| Apple Silicon、AArch64 NEON 构建 | NEON | 留空 |
| 其他 CPU | 根据实际能力选 AVX2、SSE2、NEON 或标量 | 留空 |

型号分组参照 [Linux 的 Intel 型号表](https://github.com/torvalds/linux/blob/master/arch/x86/include/asm/intel-family.h)
和 [LLVM 的 x86 处理器识别](https://github.com/llvm/llvm-project/blob/main/llvm/lib/TargetParser/Host.cpp)。
芯片能力参考 [Intel E5-2680 v4](https://www.intel.com/content/www/us/en/products/sku/91754/intel-xeon-processor-e52680-v4-35m-cache-2-40-ghz/specifications.html)
和 [AMD EPYC 9005 架构说明](https://www.amd.com/content/dam/amd/en/documents/epyc-technical-docs/user-guides/58462_amd-epyc-9005-tg-architecture-overview.pdf)。
表中偏好是工程选择。对较早的 512 位平台保留 256 位默认值，能否更快需要用目标机的服务负载实测。
加密仍由 libsodium 自行选择其支持的实现，`rank` 不改变加密算法或帧格式。

如果一个构建只用于同一代 x86-64 服务器，可以额外指定编译器的指令调度偏好。例如 EPYC 7003 用

```sh
cmake -S . -B build/zen3 -G Ninja -DCMAKE_BUILD_TYPE=Release -DFLAYER_TUNE=znver3
cmake --build build/zen3
./build/zen3/flayer hardware
```

只使用 `-mtune`，保留基线指令集。编译器若不支持所选代号会在配置时报错。删去调优选项并用新的构建目录即可恢复自动选择。

## 内存和多路处理器

- 顺序包更新环形位图中对应的一个位。每经过 64 个序号清理进入窗口的字，允许 8192 个有效序号跨 129 个字。过旧或重复序号不交付。
- 所有会话共享同一份 128 字节对齐的路径顺序。得分变化后延迟到下一次选路再排序。不同来源的许可、滞回和保护时间仍各自计算。
- 分流计数只在一条流第一次使用多条线路分摊数据时分配。TCP 关闭后保留末次确认所需的选路状态，释放分流计数。
  UDP 入口复用端口监听器的输入缓冲。每个出口套接字仍有独立的异步接收缓冲。
  在本机 macOS arm64 的 Apple Clang 构建中，`Selector` 从 288 B 缩到 32 B，UDP 入口的
  `DatagramFlow` 从 1728 B 缩到 288 B，出口的 `TargetFlow` 为 1472 B，TCP 关闭记录从 336 B 缩到 80 B。
  这些是编译器报告的对象大小，不含额外分配、容器、套接字和进程共享内存。
- 密文分成小控制帧、常用数据报和完整流帧三档。每档按 L2 容量决定保留 2 到 16 块，未知时保留 4 块，
  小缓存的老款 Xeon 和 Zen 2/3 另设上限。按需分配，限额跨线路共享。TCP 写完成后才回收。
  `SIGUSR1` 的 `buffers reused=... allocated=...` 只统计这个发送池，未包含排队中、重发中、系统套接字或应用内存。
- 发送时为 TCP 长度字段预留空间，在同一片内存组装并加密。接收先做长度和认证检查，再构造业务数据。
  原地加密参考 [libsodium 的同缓冲区测试](https://github.com/jedisct1/libsodium/blob/master/test/default/aead_xchacha20poly1305.c)。
- Linux 可用 `./build/flayer --cpu 2 run entry.conf` 在建立套接字、分配缓冲区前绑定一个可用逻辑 CPU。
  部署多个端口组时可把各进程放在网卡所在 NUMA 节点的不同物理核上。只允许原有亲和集合内的 CPU，
  不修改网卡、中断、内存策略或系统参数。默认交给系统调度。一个转发进程仍使用一个事件循环。

## 如何读微基准

`flayer_bench` 各项都输出平均纳秒和校验数。`admit` 测连续序号，`select32` 测稳定探测结果下连续变更允许位图的双路选择。
后两项从封装、加密、解密到载荷校验，TCP 包含长度前缀。使用临时密钥，不建立网络连接。

在一台 Apple M3 Pro 上，Release 构建各运行三次，取每项中位数。顺序去重从 131.89 降到 3.16 纳秒，
32 条路径中选主备从 430.36 降到 11.96 纳秒。1100 字节加解密从 8290.96 降到 8195.22 纳秒，
16384 字节从 85056.50 降到 83456.60 纳秒。前两项包含算法变化和缓存复用，无法单独归因于 SIMD。
后两项差异较小，可能受运行波动影响。这些数值只适用于该次本地微基准。服务器整机吞吐、CPU 占用和尾延迟需要在对应硬件上另测。

`tests/fast.c` 对每个本机可运行的内核做标量差分验证，检查非对齐访问、高位路径、掩码、乱序、窗口边界与序号跳变。
对未暴露的 CPU 能力只做分派逻辑测试。

## Linux 固定 UDP 中继

Linux 默认使用 [recvmmsg](https://manpages.debian.org/trixie/manpages-dev/recvmmsg.2.en.html)
和 [sendmmsg](https://man7.org/linux/man-pages/man2/sendmmsg.2.html) 在单次系统调用中收发已就绪的数据报。
收到一个就能立即转发，无需等满一批。每批按本机缓存取 4 到 32 个包，处理完让出事件循环。
各包独立检查来源地址、端口、长度和截断标志。只移动描述符，发送部分成功时只单发剩余的包。
系统不支持时退回逐包收发。可通过 `-DFLAYER_BATCH_UDP=OFF` 构建逐包版本。
`flayer hardware` 的 `udp_relay_batch` 是编译版本在本机的批量上限，逐包时为 1。
实际批次数、峰值包数和发送错误见中继快照的 `batches`、`batch_peak` 和 `errors`。
端点和带身份登记的中继不使用这个批量实现。

用 `python3 tests/relay_bench.py 逐包版路径 批量版路径` 可在回环上分别发单包和连续 32 包，
每包 256 字节，核对全部返回数据。各三轮取中位数，CPU 值包含子进程启停。
一次 Debian 13 arm64 本机虚拟机测试中，连续发 32 包时每包中继 CPU 时间从 1677 降至 1174 纳秒，
每批平均实收 2.76 个包。发一个等一个时从 8037 增至 8742 纳秒。
以稀疏交互为主的部署可以实测逐包版本。虚拟机回环数据不能预测物理网卡吞吐。
