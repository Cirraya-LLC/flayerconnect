# 测量虚拟网络的吞吐和资源占用

[English](overlay-performance.md) · [主机组网](overlay.zh-CN.md) · [网关部署](gateways.zh-CN.md) · [端口转发基准](transport-bench.zh-CN.md)

用[双版本测试](../tests/overlay_bench.py)在同一台 Linux 或 macOS 主机上测转发开销。
用[规模测试](../tests/overlay_scale.py)核对各方向的实际收发，并测量启用子网和 DNS 后的空闲 CPU。
各项实验分开跑，避开编译、压测和对整个回环接口计量的测试。结果放在 `out` 或工作区外。

## 测转发开销

两版使用相同 Release 构建选项并启用设备 TLS，保留各自的安装资源。
从候选版源码根目录运行，替换下面两处可执行文件路径。需要 Python 3.10 或更新版本。
[原生驱动](../tests/overlay_bench_native.cpp)无需安装，每个方向用一个工作线程。
省略 `--native` 时使用 Python，发包端可能先到上限。两版应共用同一套驱动。

```sh
mkdir -p out
cmake --build build --target flayer_overlay_driver
base=/path/to/0.5/install/bin/flayer
new=/path/to/0.6/install/bin/flayer
python3 tests/overlay_bench.py "$base" "$new" --native build/flayer_overlay_driver \
  --transport udp --rounds 8 --packets 40000 --window 16 --json > out/burst.json
python3 tests/overlay_bench.py "$base" "$new" --native build/flayer_overlay_driver \
  --transport udp --rounds 6 --packets 20000 --window 1 --json > out/single.json
python3 tests/overlay_bench.py "$base" "$new" --native build/flayer_overlay_driver \
  --transport tcp --rounds 6 --packets 30000 --window 16 --json > out/tcp.json
```

- 每个样本启动两个固定对端身份的原生进程，使用 IPv4 回环、单路径、`best`、
  100 毫秒探测和 1500 字节内层 MTU。UDP 外层预算为 1500 字节。
  使用已连接的 Unix 数据报套接字对模拟 TUN，无需特权，也不修改系统网卡。
- 每种包长单独预热和计时。默认内层是 1280 和 96 字节的 IPv4 包，承载 UDP。
  两个方向的在途窗口各自独立。窗口为 1 时包含更频繁的唤醒开销，不能据此推算往返时延。
- 每轮交换先后顺序。保留 JSON 中的二进制及驱动摘要、参数、各方向计数、端点快照和排除原因。
  读 `summary` 时一起看 `runs`。总量包含所有轮次，中位数只用两版都合格的配对。

| 字段 | 读法 |
| --- | --- |
| `valid`、`lost`、`duplicates`、`invalid`、`late` | 有效去重交付、未收到、重复、异常包、计时结束后才交付的有效包 |
| `pps`、`inner_mbps` | 两个方向按时交付的有效包速率与十进制 Mbit/s，包含内层 IP 首部 |
| `cpu_ns_per_packet` | 两个端点累计 CPU 时间除以按时交付包数。驱动 CPU 另计 |
| `a.peak_rss_bytes`、`b.peak_rss_bytes` | 进程运行期间各自的峰值驻留内存。Linux 在退出前读 `VmHWM`，macOS 通过 `wait4` 取得 |
| `clean_rounds` | 合格配对数。没有合格样本时不输出吞吐、CPU 或内存中位数 |

交付异常、发送遇阻、在途名额超时、端点丢弃或计数不符都会排除整对。
驱动最忙线程达到单核的 85%，或包速率达到直接套接字对基准的 80%，会标为 `driver_limit`。
同一轮中的另一版可能标为 `other_build_excluded`。复测前先查原因。
驱动已饱和时，不能从结果推断端点能力上限。

## 测空闲线路的代价

沿用上面的 `new`，对比两种 `economy` 设置。多轮测试时交替运行顺序。
每轮保留最后一行 JSON。

```sh
for period in 75 1000; do
  python3 tests/overlay_scale.py "$new" --nodes 32 --transport udp --gateways \
    --idle-seconds 10 --idle-probe-ms "$period"
done
```

32 个节点分别导入 31 个远端的 IPv4 和 IPv6 LAN，并向每个对端导出本机两个 LAN。
测试在虚拟主机之间和站点之间各发送 1500 字节包，核对所有对端的 A 和 AAAA 记录及逐路径指标。
业务安静后测量 CPU，再让每个节点额外发一包验证恢复。`idle.cpu_pct_one_core`
是全部节点进程的累计占用，以一个逻辑核为 100%。`median_peak_rss_bytes`
取各进程整个运行期间峰值的中位数。进程可能共享内存页，不能直接把各进程 RSS 之和当作物理内存消耗。

空闲间隔变长可能延迟故障发现，部署前还要测试恢复。上述实验只覆盖本机软件路径。
真实 TUN 收发、网关中断、双侧 NAT 和撤权请看[隔离 Linux 验收](releasing.md#managed-network-checks)。
物理网卡性能、广域网时延、供应商计费和长期生产负载需另行验证。

## 0.6.0 的本机样本

下表比较 `ead4829`（0.5.0）和 `115a012`（0.6.0）。在一台 Apple M3 Pro 上分别运行
macOS arm64（Apple Clang 21）和无外部网卡的 Debian 13 arm64 虚拟机（5 vCPU、GCC 14.2）。
两版使用 `-O3 -DNDEBUG` 和上文的原生驱动、包长、轮次及在途窗口。两套系统的测量分开进行。

主试验 80 对样本全部通过筛选，两版合计按时交付 9,920,000 / 9,920,000 包。
每格给出 **0.5 → 0.6** 的中位数。窗口按单方向统计，吞吐和每包 CPU 合计两端。
RSS 列取两个进程各自峰值中位数中的较大值。

| 系统 | 承载 × 窗口 | 包长 B | 有效配对 | Mbit/s | CPU µs/包 | RSS MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| macOS | UDP × 16 | 96 | 8/8 | 112.82 → 138.29 | 13.56 → 11.09 | 11.38 → 11.51 |
| macOS | UDP × 16 | 1280 | 8/8 | 657.42 → 718.47 | 29.45 → 27.31 | 11.39 → 11.52 |
| macOS | UDP × 1 | 96 | 6/6 | 43.75 → 43.05 | 16.97 → 17.45 | 11.40 → 11.49 |
| macOS | UDP × 1 | 1280 | 6/6 | 372.17 → 499.43 | 33.90 → 33.95 | 11.42 → 11.55 |
| macOS | TCP × 16 | 96 | 6/6 | 66.04 → 65.03 | 13.74 → 13.99 | 11.43 → 11.62 |
| macOS | TCP × 16 | 1280 | 6/6 | 383.28 → 381.91 | 28.96 → 29.30 | 11.51 → 11.65 |
| Linux 虚拟机 | UDP × 16 | 96 | 8/8 | 222.69 → 346.99 | 6.83 → 4.40 | 15.40 → 15.58 |
| Linux 虚拟机 | UDP × 16 | 1280 | 8/8 | 1426.44 → 1652.08 | 14.18 → 12.36 | 15.39 → 15.57 |
| Linux 虚拟机 | UDP × 1 | 96 | 6/6 | 32.33 → 32.28 | 17.86 → 18.22 | 15.36 → 15.59 |
| Linux 虚拟机 | UDP × 1 | 1280 | 6/6 | 414.26 → 368.86 | 25.46 → 26.22 | 15.39 → 15.57 |
| Linux 虚拟机 | TCP × 16 | 96 | 6/6 | 190.75 → 202.22 | 7.88 → 7.49 | 15.38 → 15.60 |
| Linux 虚拟机 | TCP × 16 | 1280 | 6/6 | 1173.41 → 1173.00 | 17.42 → 17.44 | 15.39 → 15.65 |

逐包等待时，调度和唤醒开销可能抵消连续读包的收益。另用 `--transport udp --window 1 --rounds 12 --packets 30000`
独立复测。按 96 / 1280 字节顺序，两版吞吐中位数的相对变化分别为 macOS -3.9% / +34.0%，
Linux 虚拟机 -1.4% / -8.3%。复测的 48 对中有 47 对用于比较。macOS 1280 字节的
第 5 轮，驱动在测量 0.6 时触发了 50 毫秒收包超时，临时增加在途名额（`expired_credits=2`）。
该轮两版各 60,000 包均在计时内交付。按相同筛选规则排除整对，保留 11 对。
复测与主试验分开统计。

32 节点空闲实验每种间隔各测 4 轮，每轮 10 秒。空闲探测从 75 毫秒调到 1000 毫秒时，
32 个进程合计的 CPU 占用中位数（一个逻辑核为 100%）在 macOS 上为 104.54% → 18.04%，Linux 虚拟机为 54.13% → 14.16%。
每轮 32 个节点均通过恢复收包检查。间隔增大仍可能延迟第一次故障探测。
这些数值只覆盖本机回环和套接字对，不能推断跨机吞吐或生产容量。
