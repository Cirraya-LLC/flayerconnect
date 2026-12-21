# 双方主动建立直连和备用中继

当两端都能主动访问一台自管的 UDP 服务器时，可以用它登记各自的来源地址，两端再同时发出加密探测。
看到 `path-up id=1` 表示对端已使用业务密钥回答探测。只看到 `punch-peer` 时仍处在候选地址阶段。

## 先在本机试

在同一个私有目录里准备两个独立密钥。以下示例假设 `flayer` 已经在命令搜索路径里。

```sh
umask 077
flayer keygen service.key
flayer keygen register.key
```

每一对端点使用专属的登记实例和登记密钥。只把 `register.key` 提供给登记服务。
`service.key` 只保存在入口和出口。两端检查这两个文件的实际密钥是否不同。

`register.conf`

```text
role rendezvous
protocol udp
listen 127.0.0.1:26000
key-file register.key
relay-paths 2
relay-limit 10485760
```

`exit.conf`

```text
role exit
protocol tcp
transport udp
service 127.0.0.1:8080
key-file service.key
path 1 direct 127.0.0.1:26011 127.0.0.1:26000
punch 1 register.key 127.0.0.1/32
path 2 backup 127.0.0.1:26012 127.0.0.1:26000
via 2 register.key
standby 2
```

`entry.conf`

```text
role entry
protocol tcp
transport udp
service 127.0.0.1:18080
key-file service.key
rule 127.0.0.1/32 best all
path 1 direct 127.0.0.1:26021 127.0.0.1:26000
punch 1 register.key 127.0.0.1/32
path 2 backup 127.0.0.1:26022 127.0.0.1:26000
via 2 register.key
standby 2
```

将三个配置和密钥放在同一目录。各开一个终端运行 `flayer run register.conf`、
`flayer run exit.conf`、`flayer run entry.conf`。启动目标 TCP 服务后，客户端访问本机 18080。
把两端的 `protocol tcp` 都换成 `protocol udp` 即可转发 UDP。两个端点各有自己的线路额度。
需要优先保护 UDP 时，可以在入口用 `duplicate`，并在两端移除 `standby 2`，代价是中继也会承载业务副本。

## 部署在不同网络

- `service` 是应用监听地址或固定目标。`protocol` 是应用协议。`transport` 是两端之间承载帧的协议，默认跟随 `protocol`。
  UDP 承载 TCP 时把有序数据切成最多 1100 字节的块，用序号、确认、重发和[自适应窗口](transport.zh-CN.md)保序。
  UDP 应用在两端升级后每个报文最多 1500 字节，旧端仍限单片。使用 TCP 承载 UDP 可以保留报文边界，但有队头阻塞。
  这个原型没有实现面向公网拥塞的完整自适应传输控制。
- 使用 `punch` 或 `via` 时，`path` 的最后一个地址改填各自登记服务器的可达地址。前一个地址是本端实际可绑定的 UDP 地址，
  其端口必须非零。服务端的 `listen` 监听这台机器上的 UDP 地址。入口应用的来源仍由 `rule` 单独限制。
- `punch ID KEYFILE PEER_CIDR [REFRESH_MS]` 只接受落在指定网段中的对端映射。两端分别填写对面可能使用的公网网段，
  尽量缩小到已知范围。IPv6 使用方括号包裹地址，网段写成 `::1/128` 这样的形式。
- `via ID KEYFILE [REFRESH_MS]` 让双方都从各自的数据端口主动登记，转发目标固定为同一路径 ID 的另一侧。
  登记器必须同时声明 `relay-paths` 和 `relay-limit` 才转发相应 ID。其他 ID 只能用于地址交换。
  中继核对来源地址、临时会话认证码和单调序号，拒绝重复包。单路登记有 90 秒有效期。
- 默认刷新间隔 10000 毫秒，可配置为 250 到 30000 毫秒。刷新检查按 `probe-ms` 节拍进行，
  `idle-probe-ms` 降低探测频率时仍会维护登记。实际刷新要考虑定时器精度和映射寿命。每次成功登记有两发两收，每个控制报文 98 字节。
  注册报文使用独立密钥加密。服务端只向已收到的报文来源应答，先通过随机挑战确认该地址能回包。
- 端点的 `limit` 计入登记发送、探测、业务和 `via` 每帧额外的 26 字节。`SIGUSR1` 输出
  `tx_punch_bytes` 和 `rx_punch_bytes`。`relay-limit` 只统计该登记进程实际转发的所有方向及所有中继 ID 的总发送字节，
  含探测和封装，不含登记控制报文、IP 或 UDP 头。下一帧装不下时停止中继，地址登记仍可继续。进程重启会重置这些计数。
- `transport`、`punch`、`via` 只适用于手工路径。登记配置、密钥和登记器地址变更需要重启。
  动态地址与固定资源签名许可不混用。登记服务器能看到来源映射和报文大小，必须信任登记密钥持有者对候选地址的选择。

## 故障边界

直连建立后，登记服务中断时，两端仍可以通过持续认证的直连收发，依赖该机器的备用中继会掉线。
如果两侧地址同时变化，需要能访问登记服务才能重新发现。UDP 被完全封锁时，这里的两条线路都不可用。
某些 NAT 会按目的地址或目的端口分配不同映射，直连可能始终无法建立，详见 [RFC 5128 的 UDP 打洞限制](https://www.rfc-editor.org/rfc/rfc5128.html#section-5.2)。
此时 `via` 只要双方都能访问登记服务，就可以继续承载业务。
采用 `best` 加备用时，故障检测期间无人收到的 UDP 报文会丢失，TCP 可以在保留窗口内补发。

用 `ctest --test-dir build -R 'punch|via' --output-on-failure` 运行回环测试，覆盖双边过滤、故障切换、端口变化、
旧应答、错误密钥、跨网段拒绝、IPv6 登记、已认证转发的重复检查和额度。测试在本机执行，不需要公共打洞服务器。

## 内核地址转换实验

在一台没有外部网卡的 Debian 13 arm64 虚拟机中，两端各处于独立 Linux 网络命名空间，经各自的
nftables 源地址转换网关访问同一登记服务。两个应用都只连接各自命名空间内的回环端口。
这组试验独立于 CTest 的用户态 NAT 仿真。

首次试验中，一侧先收到对端探测，内核为该报文建立连接跟踪记录，后续发往对端的数据使用了与登记时
不同的来源端口。双方均能通过备用中继探测，未能直连。调整后，登记器会短暂保留先到的应答，
若另一侧及时完成挑战，就连续向双方应答。端点发现候选地址后立即发送首个认证探测。

- 普通 `masquerade` 的复测中，先使用直连，临时丢弃网关之间的转发流量后改走中继，允许转发后恢复直连，
  再停止登记服务。TCP 各阶段双向交换 50000 字节，UDP 每阶段往返 12 个 1100 字节数据报。
  TCP 只接受一次连接，UDP 目标看到同一个源端口。
- 另一轮故意让发往对端和发往登记器的报文使用不同外部端口。两个协议都没有启用直连，
  四轮业务经过备用中继，保持同一会话。

实验在确认路径状态后才发送各阶段的数据，未测公网路由器兼容率、广域网丢包或故障瞬间的 UDP 交付率。
