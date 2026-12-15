# 导出进程指标

[English](metrics.md) · 简体中文

`flayer metrics` 从单个进程的标准输出中读取一份快照。只需 Python 3.10+
和标准库。命令不会监听端口或发送信号，读完文件或标准输入后就退出。

## 离线试用

```sh
printf '%s\n' 'snapshot version=1 role=relay' 'summary bytes=42 active=1' | flayer metrics -
```

```json
{"schema_version":1,"role":"relay","summary":{"bytes":42,"active":1},"paths":[]}
```

## 采集运行中的进程

为每个 `flayer run` 或 `flayer forward` 进程单独保存标准输出，限制原始日志
的读取权限，保留原始行首，不添加时间戳或其他前缀。进程输出 `ready` 后，
可以向该进程发送 `SIGUSR1` 请求快照。正常退出时也会输出最后一份报告。
需要最新数据时，请等 `summary` 行写完再采集。

```sh
flayer metrics entry.log
flayer metrics --format json <entry.log
flayer metrics --format prometheus entry.log
```

使用 Prometheus 文本文件采集器时，在采集器或运维人员管理的目录里先写
临时文件，导出成功后再重命名，避免采集器读到只写了一半的文件。

```sh
tmp=$(mktemp ./entry.prom.XXXXXX) || exit 1
flayer metrics --format prometheus entry.log >"$tmp" && mv "$tmp" entry.prom || {
    rm -f "$tmp"
    exit 1
}
```

最近一份完整报告可能已经过时。请另外记录采集失败和上次请求报告的时间。
只看导出成功与否，无法判断进程是否仍在运行。

## 格式版本 1

| 字段 | 含义 |
| --- | --- |
| `role` | `entry`、`exit`、`forward`、`relay`、`transit` 或 `rendezvous` |
| `summary` | 原生进程报告中的累计值和当前状态。字段取决于角色及中继传输协议。 |
| `paths` | 入口或出口的线路健康度和流量，按数字槽位 `id`（1–32）排序。没有端点线路时为空数组。 |
| `paths[].usable` | 线路已启用、本地可用、探测在线，且未触及发送上限、本地或对端额度未暂停时为 1。即使具体服务没有选中某条备用线路，它也可能处于可用状态。 |

JSON 保留毫秒单位、0/1 状态值和最大为 `2^64 - 1` 的整数计数。精确统计字节时，
请使用能保留大整数的 JSON 读取器。探测丢包率取值为 0 到 1。进程重启可能使
计数归零。线路编号代表槽位，重载配置后同一个槽位可以指向不同的对端。

Prometheus 进程指标以 `flayer_` 开头，线路指标以 `flayer_path_` 开头。
累计计数以 `_total` 结尾。开关状态、当前连接数、映射数、队列大小、
批处理峰值、中继额度上限和时间测量值均为 gauge。毫秒会换算成秒，例如
`rtt_ms` 对应 `rtt_seconds`。`loss` 对应 `loss_ratio`，`relay_limit` 对应
`relay_limit_bytes`。标签仅有 `role` 和线路的 `path_id`。同一角色的多个
进程请使用独立的采集目标，以免生成重复的时间序列。

```text
# TYPE flayer_path_rtt_seconds gauge
flayer_path_rtt_seconds{role="entry",path_id="1"} 0.0075
# TYPE flayer_path_tx_bytes_total counter
flayer_path_tx_bytes_total{role="entry",path_id="1"} 1024
```

## 输入和错误处理

- 每份报告以 `snapshot version=1 role=…` 开始，以带换行符的 `summary` 行结束。
  旧日志缺少起始标记，需要用支持此格式的程序重新采集。请勿混用多个进程的日志。
- 遇到未写完的报告，仍可读取前一份完整报告。新的 `ready` 或 `cipher=` 启动行
  会清除之前的结果。最新一份写完的报告若有重复的线路编号、健康度与流量行不匹配
  等格式错误，导出会失败。
- 普通文件最多扫描末尾 16 MiB。标准输入上限为 16 MiB。单行含换行符最多 16 KiB。
- 退出码 0 表示成功，1 表示输入或读写错误，2 表示参数错误。错误提示省略输入
  原文和文件名。仅导出已知的数值字段，两种格式都不包含会话编号、地址、凭据、
  文件路径或用户自定义名称。
