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
| `role` | `entry`、`exit`、`forward`、`relay`、`transit`、`rendezvous` 或 `network` |
| `summary` | 原生进程报告中的累计值和当前状态。字段取决于角色及中继传输协议。 |
| `peers` | 仅[虚拟网络](overlay.zh-CN.md)输出。`peer_index` 按名字顺序从 1 编号，包含 `online`、`live_mask`、`enabled_mask`、重复、重试、拒绝和会话密钥计数，不导出名字、地址或密钥。 |
| `paths` | 入口或出口的线路健康度和流量，按数字槽位 `id`（1–32）排序。没有端点线路时为空数组。 |
| `membership` | 仅[托管节点](control.zh-CN.md)输出。`revision` 为已完整应用的版本，`seen` 为已核实版本，`expires` 为生效租约的 Unix 秒截止时间。`active`、`revoked`、`restricted`、`update_error` 是标志位。首台设备可以有零个对端。 |
| `paths[].usable` | 线路已启用、本地可用、探测在线，且未触及发送上限、本地或对端额度未暂停时为 1。即使具体服务没有选中某条备用线路，它也可能处于可用状态。 |
| `transport` | 可选的[对端能力和本端发送上限](transport.zh-CN.md)。包含 `peer_transport`、`record_payload`，适用时另有 `tcp_window_limit` 和 `path_mtu`。 |
| `paths[].tx_fragments` | 该路径发出的 UDP 分片总数，包含补发和副本。旧快照没有该字段。 |
| `backends` | 可选的 [TCP 后端样本](backend.zh-CN.md)。出口用数字服务号 `service`，单机转发用本地序号 `listener_index`。两者都带目标位置 `slot`（1–8）。 |
| `udp_backends` | 可选的 [UDP 后端样本](udp-backend.zh-CN.md)。数字标签和 TCP 相同。即使只对主目标检查健康状态，也会有一行。 |
| `rates` | 可选的业务限速和准入计数，按发送端的数字服务号 `service` 区分。 |

JSON 保留毫秒单位、0/1 状态值和最大为 `2^64 - 1` 的整数计数。精确统计字节时，
请使用能保留大整数的 JSON 读取器。探测丢包率取值为 0 到 1。进程重启可能使
计数归零。线路编号代表槽位，重载配置后同一个槽位可以指向不同的对端。

可选数组只在进程报告相关行时出现。未编号的服务记作 0。所有 Prometheus
样本都带 `role` 标签。同一角色的多个进程请使用独立采集目标，避免重复时间序列。

传输状态的 gauge 包括 `flayer_transport_peer_version`、`flayer_transport_record_payload_bytes`、
`flayer_transport_path_mtu_bytes` 和 `flayer_transport_tcp_window_limit`。
按路径累计的分片计数为 `flayer_path_tx_fragments_total`。

Prometheus 进程指标以 `flayer_` 开头，线路指标以 `flayer_path_` 开头并带 `path_id` 标签。
累计计数以 `_total` 结尾。开关状态、当前连接数、映射数、队列大小、
批处理峰值、中继额度上限和时间测量值均为 gauge。毫秒会换算成秒，例如
`rtt_ms` 对应 `rtt_seconds`。`loss` 对应 `loss_ratio`，`relay_limit` 对应
`relay_limit_bytes`。

```text
# TYPE flayer_path_rtt_seconds gauge
flayer_path_rtt_seconds{role="entry",path_id="1"} 0.0075
# TYPE flayer_path_tx_bytes_total counter
flayer_path_tx_bytes_total{role="entry",path_id="1"} 1024
```

### TCP、UDP 后端与业务限速

- `flayer_backend_` 和 `flayer_udp_backend_` 指标带 `service_id` 或 `listener_index`，以及 `slot`。
  主目标的 `slot` 为 1。按后端报告中监听地址和端口首次出现的顺序从 1 编号。
  同一地址和端口的两个协议共用序号。两个位置都只代表**当前快照**，重载后可能对应
  其他后端或其他监听。导出时省略 IP、端口、健康文件名和目标名称。
- TCP 的 `state` 用 0 表示尚无握手结果，1 表示上次握手成功，2 表示冷却中，
  3 表示可重试，4 表示正在验证恢复。其他 gauge 包括剩余冷却时间 `cooldown_ms`、
  拨号中数量 `pending` 和活动连接数 `active`。累计计数包括成功 `connected`、
  失败 `failures`、超时 `timeouts` 和跳过 `skipped`。超时已计入失败。
  TCP 握手成功不能证明业务请求成功。
- UDP 的 `eligible` 为 1 表示本地健康状态允许新映射使用该目标。`active` 为当前映射数。
  `opened` 累计建立的映射数，`withdrawn` 累计目标失去资格后关闭的映射数。
  应用实际收到的数据报数量需要单独统计。
- `flayer_rate_` 指标带 `service_id`。JSON 的 `send_kib_s` 在入口表示服务上传限额，
  在出口表示服务下载限额。`source_kib_s` 为入口每个来源 IP 的限额。0 表示该项无限制。
  Prometheus 将这两个设置值乘以 1024，分别输出 `send_bytes_per_second`
  和 `source_bytes_per_second`。实际吞吐量需要单独测量。
- `waits` 为 TCP 等待次数，`dropped` 和 `dropped_bytes` 为 UDP 限速丢弃的包数与字节数，
  `source_overflow` 为来源计量表容量不足的次数。两种输出都不附加客户标识。

```text
# TYPE flayer_backend_active gauge
flayer_backend_active{role="exit",service_id="7",slot="2"} 1
# TYPE flayer_rate_send_bytes_per_second gauge
flayer_rate_send_bytes_per_second{role="exit",service_id="7"} 65536
```

## 端点会话密钥

格式版本 1 可选的 `session_keys` 对象只包含固定状态名称和数值，不含公钥、私钥或文件路径。
旧快照缺少它仍能解析。对运行中的端点发 `SIGUSR1`，或对已注册服务执行 `flayer service metrics 名称`。

| JSON | 含义 |
| --- | --- |
| `mode`、`state` | `psk` 仅有 `static`。`device` 的状态为等待配对 `pending`、已配对 `active`、轮换中 `rotating` 或已撤销 `revoked`。线路是否可用需单独查看 |
| `generation`、`rotations` | 当前进程安装密钥的次数、同一对端实例下的轮换次数。对端重启可能只增加前者。PSK 均为零 |
| `rekey_seconds` | 等待时为本机配置，配对后取双方较短的周期。PSK 和已撤销状态不输出 |
| `expirations` | 轮换宽限期结束后当前密钥失效的次数 |
| `handshake_retries`、`handshake_failures` | 重新发送整组握手记录的次数、超时或握手失败次数。未按路径副本数重复计算 |
| `paths[].tx_handshake_bytes`、`paths[].rx_handshake_bytes` | 每条线路的握手收发字节，含重试和封装，已计入对应收发总量 |

Prometheus 的 `flayer_session_keys_device` 在设备模式为 1，预共享模式为 0。
`flayer_session_keys_state` 用 0、1、2、3、4 分别表示 static、pending、active、rotating、revoked。
代数和周期为当前值。计数器以 `_total` 结尾，进程重启归零，如 `flayer_path_tx_handshake_bytes_total`
和 `flayer_path_rx_handshake_bytes_total`。详见[会话密钥的生命周期](device.zh-CN.md)。

## 托管网络的成员状态

当 `membership.seen` 大于 `membership.revision` 且 `restricted=1` 时，
节点可能已执行撤销，仍在等待其他端口或路由可用。`active=0` 表示已停止业务收发，
此时仍可能显示上一次完整配置的版本。`update_error` 表示本地应用配置时的错误，
控制端连通性需要另查同步进程。Prometheus 使用 `flayer_membership_` 前缀的 gauge，
到期时间为 `flayer_membership_expires_timestamp_seconds`。输出不含设备名、凭据或网络编号。

## 虚拟网络的逐路径快照

0.6 起，原始 `network_peer` 行后面每条配置线路各有一行 `network_path`。请保护原始日志。
JSON 继续使用 `schema_version=1`。有路径记录时输出 `network_paths`，旧版快照可继续读取。
按本次快照的数字 `peer_index` 关联对端，按对端内的 `id` 关联线路。成员改变时序号可能变化。
导出结果省略名称、地址和文件路径。

- 先看 `enabled`、`live`、`standby`，再比较 `tx_payload_bytes` 的增量。健康备用线路可能
  只在传探测包。`paused` 和 `peer_paused` 分别表示本地与远端的额度暂停。`exhausted`
  对应进程发送上限。补额后检查双方。
- `tx_bytes` 和 `rx_bytes` 统计路径流量，另有登记和握手计数。复制与补发会增加线路流量。
  `queued_bytes` 表示当前用户态队列积压字节。运营商计费请单独核对。
- Prometheus 使用 `flayer_network_path_` 前缀，标签为 `peer_index` 和 `path_id`。
  `kind` 的 0、1、2 分别表示普通直连或固定链、punch、via。`transport` 的 0、1 分别表示
  UDP、TCP。JSON 的 `capacity_kbps` 乘 1000 后输出为 `capacity_bits_per_second`。

## 核对虚拟网络丢包

网络快照的 `summary` 把 `dropped` 分成三项。

- `invalid_ip` 包括不支持的 IP 格式、源地址或目标地址不符合当前路由的包。
  Linux 双栈接口启动时，内核可能发出本机 IPv6 组播成员报告（MLDv2）。
  虚拟网络只承载授权的单播，过滤这些报告也会增加计数。
- `unavailable` 包括本机租约失效、暂时无可用路径或隧道拒绝发送。
- `tun_errors` 表示向本机虚拟接口写入未成功。

先在无应用流量时记录启动基线，再比较同一进程前后两次快照的增量。
用应用层序号、收发字节和回显检查实际交付。请勿把启动时的计数直接扣除为固定值。

## 输入和错误处理

- 每份报告以 `snapshot version=1 role=…` 开始，以带换行符的 `summary` 行结束。
  旧日志缺少起始标记，需要用支持此格式的程序重新采集。请勿混用多个进程的日志。
- 遇到未写完的报告，仍可读取前一份完整报告。新的 `ready` 或 `cipher=` 启动行
  会清除之前的结果。最新一份写完的报告若有重复的线路或限速编号、健康度与流量行不匹配、
  后端槽位缺失、数值越界等格式错误，导出会失败。
- 普通文件最多扫描末尾 16 MiB。标准输入上限为 16 MiB。单行含换行符最多 16 KiB。
- 退出码 0 表示成功，1 表示输入或读写错误，2 表示参数错误。错误提示省略输入
  原文和文件名。仅导出已知的数值字段，两种格式都不包含会话编号、地址、凭据、
  文件路径或用户自定义名称。
