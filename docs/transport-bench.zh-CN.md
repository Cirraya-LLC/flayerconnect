# 在本机回环测量 TCP 有效吞吐量

[English](transport-bench.md) · 简体中文 · [中继故障测试](soak.zh-CN.md)

[编译命令行程序](../README.zh-CN.md#编译)后，在源码根目录运行[基准脚本](../tests/transport_bench.py)。
适用于 Linux 和 macOS，使用 Python 3.10 及以上版本的标准库、仓库测试辅助模块和指定的可执行文件。
脚本只用回环套接字。密钥、配置和进程日志保存在私有临时目录。建议单独运行，尤其要避开按回环
网卡计量的额度测试。

```sh
python3 -B tests/transport_bench.py build/flayer --smoke
mkdir -p out
python3 -B tests/transport_bench.py build/flayer > out/candidate.jsonl
```

默认运行八组。业务始终使用 TCP，加密隧道分别用 UDP 和 TCP 承载。每种承载先用一条
`best` 路径，再用两条等权 `stripe` 路径。前四组仅增加延迟，后四组还会给**每条路径的每个方向**
分别设置 16 Mbps 上限。两组对照可以分开观察时延对单连接的影响，以及两条独立限速线路分流后的收益。

| 设置 | 默认 | `--smoke` |
| --- | ---: | ---: |
| 每路附加往返时延 | 38 ms | 8 ms |
| 每条流每轮传输量 | 2 MiB | 128 KiB |
| 每组轮数 | 3 | 1 |
| 业务套接字超时 | 180 秒 | 8 秒 |

快速检查验证交付和路径使用情况，不设吞吐量及提速倍数门槛。显式参数可覆盖这些默认值。

## 选择负载

```sh
# 同一条 UDP 路径上并发传输四条 TCP 业务流，不限速
python3 -B tests/transport_bench.py build/flayer --transport udp --mode best --rate-mbps 0 --streams 4

# 每路独立限速，增加单次上传量，对照单路和双路
python3 -B tests/transport_bench.py build/flayer --transport tcp --rate-mbps 16 --size-kib 32768 --rounds 5

# 为两条 UDP 路径分别设置时延与速率
python3 -B tests/transport_bench.py build/flayer --transport udp --mode stripe --rtt-ms 25,65 --rate-mbps 16,32
```

- `--transport` 可选 `tcp`、`udp` 或 `both`。`--mode` 可选 `best`、`stripe` 或 `both`。两项默认均为 `both`。
- `--rtt-ms` 范围为 0–500。`--rate-mbps` 指定本次只跑一种限速条件，0 表示不限速，
  其余可选 1–10000，单位为十进制 Mbps。这两个选项都可填一个数应用于全部线路，
  也可按路径顺序填两个数，用英文逗号分隔。单路用第一个值。
- `--streams` 指定 1–16 条 TCP 连接，默认 1 条。`--rounds` 指定 1–100 轮。
  `--size-kib` 每条流至少 64 KiB，每轮合计不超过 128 MiB。大文件传输可能超过套接字
  超时时间，按需增大 `--timeout`，范围为 1–3600 秒。

从 v0.2 起，可以用同一个可执行文件比较发送窗口上限，或改变 UDP 承载下的单条记录长度。
下面每项都重新启动两端，给入口和出口相同配置。前两项只改变发送窗口上限，第一项限制为
16 片，第二项沿用该版本的默认行为。第三项在默认窗口下缩小可用 MTU。

```sh
python3 -B tests/transport_bench.py build/flayer --transport udp --mode best --rate-mbps 0 --tcp-window 16
python3 -B tests/transport_bench.py build/flayer --transport udp --mode best --rate-mbps 0
python3 -B tests/transport_bench.py build/flayer --transport udp --mode best --rate-mbps 0 --path-mtu 1000
```

`--tcp-window` 设置每条流每方向可在途的片数上限，范围为 16–4096。
`--path-mtu` 限定显式指定 `--transport udp` 时使用，范围为 576–65535 字节。
单片正文上限为 `min(1100, path-mtu - 168)` 字节。此选项只配置端点，不更改本机网卡 MTU。
不指定这两项时，脚本不写对应配置，可与 v0.1 比较。

对比两个版本时，在同一台机器上使用同一份脚本和参数，只改变可执行文件路径。再交换顺序复测，
同时比较实测业务 RTT 和吞吐量。机器温度、并发编译和定时器调度都可能影响结果。
保存 JSON 时建议另记编译选项和 CPU 型号。

## 如何读结果

每组成功后输出一行 JSON，包含数据格式版本、可执行文件 SHA-256、平台、Python 版本和实验设置。
`tcp_window`、`path_mtu` 为 `null` 时表示沿用程序默认值。`upload_seconds` 和 `goodput_mbps`
按轮次一一对应。`app_rtt_ms` 是单独的预热后抽样，其余统计值和每路计数都是整组结果。
失败时脚本以非零状态退出，此前输出的部分结果只代表已完成的组。

- 每组启动新端点，组内各轮复用原有连接。各流先进行一次预热。上传前在第一条流连续回显五次
  48 字节数据，`app_rtt_ms` 记录五次往返，`median_app_rtt_ms` 是中位数，包含隧道处理和调度开销。
- `upload_seconds` 从提交写任务开始，到读完本轮最后一个上传字节为止。`goodput_mbps`
  为各轮所有业务流合计的有效吞吐量，`median_goodput_mbps` 为其中位数。计时前生成随机数据，
  计时后逐字节核验，最后双向半关闭并检查多余字节和额外连接。
- `app_bytes` 是各轮计时上传量之和。预热回显后和半关闭后依次采集两端快照，`tx_bytes`
  是两个端点发送计数的增量之和。`extra_bytes` 减去业务量后保留帧开销、确认、探测、
  关闭和补发流量。不计中继再次转发、IP 与传输层头部以及内核重传。
- `paths` 给出各路设置和两端计数增量。入口的 `entry_tx_payload_bytes` 反映上传分配，
  其中可能包含重传数据。每条配置的路径都必须实际承载上传数据。`repairs` 和 `repair_bytes`
  统计已接受发送的补发次数与字节，`retries` 为重试次数，`unsent` 为发送失败的帧数。
- `endpoint_cpu_seconds` 合计两个端点的用户态和内核态 CPU 时间，包含启动、预热和退出，
  不含密钥生成、Python 中继及客户端。`case_seconds` 为整组耗时。

每条中继按速率给两个方向独立排队，排队后再加一半指定的往返延迟。每路队列上限为 16 MiB。
中继不主动丢包，调度和套接字缓冲仍可能引起停顿或丢包。使用 TCP 承载时，中继在本地套接字
之间延迟字节块，内核 TCP 确认仍在本机完成。结果仅适用于这一实验环境，不能推断实网性能或供应商账单。
