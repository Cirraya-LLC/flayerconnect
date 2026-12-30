# 子网、出口节点和内部 DNS

[English](gateways.md) · [离线建网](overlay.zh-CN.md) · [托管授权与升级](control-routes.zh-CN.md) · [中继计划](relay-plan.zh-CN.md)

先让两台设备的虚拟地址互通，再按需开放资源。以下沿用离线示例中的 `hosts/east` 和
`hosts/west`。east 的虚拟地址为 `100.80.0.1` 和 `fd42:1234::1`，west 的尾号为 2。
托管节点换用自己的目录。每台主机只保留本机目录和凭据。

## 从一个子网开始

假设 west 已经能访问 `10.27.8.0/24`，east 希望访问其中的 `10.27.8.10`。
先确认两端虚拟地址池、底层链路、实际 LAN 和管理网不会互相覆盖。
在 west 所在网络准备双向的回程路由或受限 NAT，按业务需要配置系统转发和防火墙。
例如，保留原地址时，LAN 侧应知道经 west 返回 east 的虚拟地址。
Flayer 不会代改这些开关。网关可以代表整个已授权网段发送包，必须信任该网关并在主机上限制访问。

以下命令适用于首次创建，已有文件时先备份并合并所需行。两端的配置方向相反。

在 east 上运行

```sh
(
set -eC
umask 077
cat > hosts/east/network.local.conf <<'EOF'
route west 10.27.8.0/24
dns 127.0.0.1:15353
EOF
flayer check hosts/east
flayer network show hosts/east --json
flayer network route hosts/east 10.27.8.10
)
```

在 west 上运行

```sh
(
set -eC
umask 077
cat > hosts/west/network.local.conf <<'EOF'
export east 10.27.8.0/24
EOF
flayer check hosts/west
flayer network show hosts/west --json
)
```

托管网络还需要所有者[签发匹配的授权](control-routes.zh-CN.md)，两端同步后再查表。
两端应当都显示 `requested`、`granted` 和 `effective` 为真。它们依次表示本机选择、
资源授权和叠加对端权限后的静态结果。east 查表应显示 `peer=west`。这组命令不探测链路。

部署前分别运行 `flayer doctor hosts/west` 和 `flayer doctor hosts/east`。
按[接口权限要求](overlay.zh-CN.md)在网关启动 `flayer run hosts/west`，再启动
`flayer run hosts/east`。托管网络还要运行同步进程。等双方出现 `path-up` 后，
在 east 用 `ip route get 10.27.8.10` 检查 Linux 内核选择，再连接一项已获准的 LAN 服务。

## 站点互联和出口

按需在上面的文件中追加对应的行。每组设置都需要在两端核对。

| 目标 | east | west |
| --- | --- | --- |
| west 也能访问 east 的 LAN | `export west 10.31.9.0/24` | `route east 10.31.9.0/24` |
| east 可达 west 的 IPv6 LAN | `route west fd27:8::/64` | `export east fd27:8::/64` |
| west 可达 east 的 IPv6 LAN | `export west fd31:9::/64` | `route east fd31:9::/64` |
| east 通过 west 访问外网 | `exit west both` | `serve-exit east both` |

- 两端相互导入对方的 LAN 后，可在这些网段之间转发。在两侧准备前往对面 LAN 的路由。
  授权按地址和对端检查，允许双向包。若只允许某些端口或已建立连接的回包，请配置有状态防火墙。
- `route` 和 `export` 只接受对齐的规范 CIDR，范围限 RFC 1918、`100.64.0.0/10` 和 IPv6 ULA。
  IPv4 排除网段首尾地址，`/31` 和 `/32` 例外。导入不能相互重叠，也不能与导出、虚拟主机或
  底层地址冲突。网关可向不同对端共享同一 LAN。每个节点本机计划最多 128 条，双栈出口占两条。
  托管网络的所有者另有全网合计 128 条签名授权的上限。
- 出口单独选择 `ipv4`、`ipv6` 或 `both`。同一地址族只选一个出口，不能同时提供该族的出口。
  出口只服务对端的虚拟主机地址，私网仍需单独授权。IPv6 目的范围为 `2000::/3`。
  IPv4 排除私网、共享地址、`0/8`、回环、链路本地和 `224.0.0.0/3`。符合范围不保证实际可达。
- **Linux 自动出口只匹配本机虚拟源地址。** 使用独立路由表和优先级 32000、协议 241 的策略规则。
  主路由表的默认路由保持原样。应用需绑定虚拟地址。用 `ip rule show`、
  `ip route get 192.0.2.80 from 100.80.0.1` 和 `ip -6 route get 2001:db8::80 from fd42:1234::1`
  查看选择。示例文档地址仅用于查表。若遇到现有策略冲突，检查策略顺序和路由归属，保留其他服务的规则。
- 需要自管策略时，单独写一行 `external-routes`。仍配置虚拟主机路由，导入的子网和出口路由
  由管理员安装和回收。需要全机分流时要先为底层链路、控制端和管理连接保留独立通路。
  macOS 出口客户端必须使用该选项。macOS 原生 utun 的特权部署仍需实机验证。

## 按设备名解析

`dns 127.0.0.1:15353` 在同一个回环端口上提供 UDP 和 TCP 服务。也可用
`dns [::1]:15353 lab.internal` 指定其他内部区域。默认区域为 `flayer.internal`。
区域名最多 212 字符，标签最多 63 字符。只给需要解析的本机配置这一行。

```sh
dig @127.0.0.1 -p 15353 west.flayer.internal A +short
dig @127.0.0.1 -p 15353 west.flayer.internal AAAA +tcp +short
dig @127.0.0.1 -p 15353 -x 100.80.0.2 +short
```

预期分别为 `100.80.0.2`、`fd42:1234::2` 和 `west.flayer.internal.`。
支持 A、AAAA、PTR 和 ANY，回答 TTL 为 0。只解析本机和仍获准通信的虚拟主机。
不能据此判断链路健康。区域内不可见名称返回 NXDOMAIN，未知反查和外部区域返回 REFUSED，
本机租约失效时负责的查询返回 SERVFAIL。每次查询都核对权限。查询上限为 4096 字节，
同时最多 32 个 TCP 客户端，每帧时限 5 秒。每个本地用户都可能查询回环端口。
请只把所需的内部区域交给这个监听器。它不递归，不修改系统解析器，也不发布 LAN 内的主机。

## 降低空闲开销

两端可各写一行 `idle-probe-ms 1000`，对本机所有对端生效，包括以后批准的成员。
托管节点的正常探测间隔是 250 毫秒。空闲间隔不能小于正常间隔，上限为 60000 毫秒。
离线节点也能在本机覆盖建网计划中的空闲间隔。未设置时沿用原配置。
无业务时，完成预热的已配对线路可降频。要在保留会话时降频，使用 `economy`、`auto`、
`game` 或 `cost`，待业务和反馈都安静后检查 `probe-mode idle`。业务恢复后检查
`probe-mode active`。NAT 登记与租约仍按各自时限维护。

空闲间隔越长，从静默断线到第一次探测的等待可能越长。在线路径的探测超过按 RTT 估计的
等待时间后，节点按正常节拍重试该路径，收到新应答或判断路径离线后停止加快探测。
其他健康路径保持原节拍。重试仍消耗发送额度。上线前用 `ctest --test-dir build -R '^overlay_idle$'`
检查漏答一次、持续中断、备用接管和主线恢复。另用自己的业务测量实际恢复时间。

## 调整链路

这些行只影响本机发往指定对端的已有线路。编号必须存在。先用
[中继计划](relay-plan.zh-CN.md)生成成对的传输配置和独立的登记密钥。

| 指令 | 作用 |
| --- | --- |
| `relay PEER ID ENDPOINT` | 使用固定中继，支持一到六跳。TCP 接受端填相邻中继的来源地址和端口 0 |
| `punch PEER ID SERVER KEYFILE SCOPE [MS]` | UDP 登记并尝试限定网段内的直连 |
| `via PEER ID SERVER KEYFILE [MS]` | UDP 两端主动连接受限中继。两种登记的刷新间隔为 250–30000 毫秒 |
| `standby PEER ID`、`domain PEER ID NAME` | 备用线路和故障域 |
| `cost PEER ID N`、`weight PEER ID N` | 相对成本 0–1000000，权重 1–1000。实际使用取决于所选调度模式 |
| `capacity PEER ID N` | 估计容量 1–1000000000 kbit/s |
| `limit PEER ID N` | 该进程该路径的累计发送字节上限 |
| `quota PEER IDS FILE` | 将逗号分隔的线路编号或 `all` 关联到已有[流量包](traffic.zh-CN.md) |

登记密钥和流量包文件用节点目录内的文件名。单条路径只选一种连接方式。
已由路径许可固定的端点不能重定向。三层模式支持固定链，动态 `mesh-file` 仍仅用于服务转发。

## 更新、排查和退回

1. 本机文件用节点所有者的私有普通文件，建议权限 `0600`，不接受符号链接或多个硬链接。
   最大 256 KiB，每行最多 4096 字节，`#` 开始注释。备份到受保护目录，原子替换后运行 `check`。
   修改本机计划后重启节点。常规托管同步继续使用启动时读取的本机计划。
2. 先核对两端的签名版本和到期时间，再看 `network show`。只有 `requested` 时检查授权，
   只有 `granted` 时检查本机选择。用 `SIGUSR1` 取[运行快照](metrics.zh-CN.md)，检查
   `live`、`paused`、`peer_paused`、`exhausted` 和 `tx_payload_bytes`，区分线路失效、
   额度暂停及路由问题。若网关收到包但应用无响应，再检查防火墙、回程和 NAT。
3. 托管撤权随各端接受新版配置生效。离线端最迟在租约到期时停转。
   进程保留申请的路由并丢弃失去授权的流量。已交给内核或发出的数据无法追回。
   要立即隔离，请在受控边界同时阻断。停止进程后由系统原有路由决定流向，不能依赖进程退出实现断网保护。
4. 退回时先撤销额外授权，核对同步，停止节点，恢复之前的本机文件，再检查和启动。
   检查系统规则，撤下由管理员添加且已不需要的转发、DNS 和路由。不要删除签名版本记录。
   Linux 强制终止后核对残留规则，使用同一配置重启时会检查符合预期的既有规则。
