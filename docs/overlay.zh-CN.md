# 用虚拟地址连接主机

[English](overlay.md) · [中文首页](../README.zh-CN.md) · [设备密钥](device.zh-CN.md) · [协议](protocol.zh-CN.md)

本页说明离线配对。逐台加入、分组授权和到期撤权请看[自托管设备网络](control.zh-CN.md)。

0.4 引入的 `role network` 把两台到 32 台受信设备接到一个三层网络。每台主机使用一个
Linux TUN 或 macOS utun 接口。应用直接连接对端的虚拟 IP，支持 TCP、UDP、
ICMP 和 ICMPv6。既有的端口映射和加密隧道仍可单独运行。

**先决定授权范围。** 每个对端都可以访问本机虚拟地址上由防火墙放行的服务，
包括监听所有地址的程序。需要逐个限制端口或来源时，请用主机防火墙或
[编号服务](ports.zh-CN.md)。自动生成的网络中，每两台主机都相互授权。
本例只设置主机路由。扩展到子网、出口节点和内部 DNS 请看[网关指南](gateways.zh-CN.md)。
使用 UDP 登记和多跳请看[中继计划](relay-plan.zh-CN.md)。三层接口不承载二层广播。

## 先在离线环境分配地址

两端用 `flayer version --json` 确认 `network` 和 `device_tls` 均为 `true`。
在受信的配置机上执行以下命令。示例使用文档专用的底层地址，可直接生成和检查配置。
实际运行前，将它们替换为两端已有且可互通的本地网卡地址，选用与现有网络不冲突的虚拟地址池。
请在空的私有目录中执行。示例在子 Shell 中运行，遇到已有的 `hosts.plan` 会停止。

```sh
(
set -eC
umask 077
cat > hosts.plan <<'EOF'
ipv4 100.80.0.0/24
ipv6 fd42:1234::/64
mtu 1280
transport udp
path-mtu 1280
mode best
node east 192.0.2.1:21000 1
node west 192.0.2.2:22000 2
EOF
flayer network init hosts.plan hosts
flayer check hosts/east
flayer check hosts/west
flayer network show hosts/east
flayer network show hosts/west --json
flayer network route hosts/east 100.80.0.2
flayer network route hosts/west fd42:1234::1
)
```

| 主机 | 虚拟 IPv4 | 虚拟 IPv6 | 实际 UDP 监听端口 |
| --- | --- | --- | --- |
| east | `100.80.0.1` | `fd42:1234::1` | 21001 |
| west | `100.80.0.2` | `fd42:1234::2` | 22000 |

`init` 生成新的随机网络 ID 和每对节点各自的两把独立设备私钥，完成检查后才发布整个目录。
它不会覆盖已有文件或目录。每次重新生成都会更换信任关系。保存原目录以维持身份。
只把 `hosts/east` 安全交给 east，`hosts/west` 交给 west。保护配置机上的全部副本。
目录权限为 0700，文件为 0600。每个节点目录都有独立的 `.gitignore`，用于减少误提交。
不要将计划、节点目录、许可状态或日志放进公开仓库。

在 east 的目录中，`flayer.local.conf` 指定本机地址和对端列表。`west.conf` 描述到 west
的路径和固定公钥，`west.key` 是 **east 自己** 针对这组配对的私钥。在两端分别运行
`flayer device-id hosts/east/west.conf` 和 `flayer device-id hosts/west/east.conf`，
通过可信渠道核对相同的配对 ID。对端文件可用于检查、查询和签发许可，启动时应指定整个节点。

## 启动和停止

在对应主机上先运行 `flayer doctor hosts/east` 或 `flayer doctor hosts/west`。
它离线检查配置、设备密钥和底层网卡，不试占端口，也不创建路由。
确认防火墙只对预期来源放行实际承载端口，并限制虚拟接口上的服务。

- Linux 需要 `/dev/net/tun`、内核 TUN 驱动和目标网络命名空间的 `CAP_NET_ADMIN`。
  默认选择可用的 `flayerN` 接口，也可在主配置指定 `interface flayer7`。
- macOS 使用系统 utun 控制套接字，需要创建接口、配置地址和路由的权限。
  默认为 `auto`，可指定未使用的 `utunN`。本版本的 macOS 验证覆盖编译及无特权适配器，
  还没有在特权环境实际创建 utun 的测试结果。
- 用受信的已安装可执行文件和受保护的配置目录运行。普通用户控制台和用户级服务管理器
  不会授予这些权限。不要给图形控制台、Python 或通用解释器增加网络管理权限。

在已获得相应权限的环境中，两台主机分别执行 `flayer run hosts/east`、`flayer run hosts/west`。
`ready` 表示本地启动完毕。两端完成配对并出现 `path-up` 后，从 east 运行
`ping 100.80.0.2` 或在 Linux 上运行 `ping -6 fd42:1234::2`。应用可直接连接这些地址。
使用 Ctrl+C 或 SIGTERM 停止。进程关闭非持久化接口后，由内核回收依附于它的地址和路由。

程序默认只为配置中的主机申请 IPv4 `/32` 和 IPv6 `/128`，遇到同名接口、已有地址或冲突的主机路由会报错。
更具体的主机路由仍会优先于已有的宽网段路由，请主动避开与其他 VPN、局域网和运营商共享地址的重叠。
不会改动系统默认路由、DNS、IP 转发开关或防火墙。撤销对端后保留其主机路由并丢弃对应流量，
防止误走默认网关。停止进程后，原有系统路由恢复决定这些地址的去向。

## 地址、承载和选路

| 指令 | 约定 |
| --- | --- |
| `ipv4 CIDR`、`ipv6 CIDR` | 至少一项。使用对齐的 RFC 1918 私网、`100.64.0.0/10` 或 IPv6 ULA。IPv4 至多 /30，IPv6 至多 /126。地址池只用于分配。 |
| `node NAME IP:BASE [SLOT]` | 主路径 ID 为 1。名字限 1–40 位 ASCII 字母、数字、下划线或连字符，忽略大小写也须唯一。IPv6 写成 `[IP]:BASE`。 |
| `link NAME ID IP:BASE` | 附加路径 ID 为 2–32。各节点须有相同的路径 ID，同编号两端地址族相同。 |
| `transport udp\|tcp` | 默认 UDP。每条路径的本机监听端口为基准端口加对端槽号减一。TCP 由名字按 ASCII 排在前面的主机拨号，使用临时源端口。 |
| `mtu N`、`path-mtu N` | 虚拟 IP 包长 1280–1500，默认 1280。UDP 外层另有封装预算，默认 1280，最小 576。改为 TCP 时删除 `path-mtu`。较大的内层包通过[传输分片](transport.zh-CN.md)发送。 |
| `mode MODE` | 默认 `best`。支持原有十种选路策略，按每对主机、每个方向独立决策。`auto` 观察这个方向的合计流量。 |
| 其他可选设置 | `standby`、`weight`、`capacity`、`cost`、`limit`、`probe-ms`、`idle-probe-ms`、`rekey-seconds` 和加密 `cipher` 沿用端点语义。`limit` 按每个对端的每条路径分别计数。 |

槽号为 1–254 的十进制整数，必须放得下并避开 IPv4 广播地址。两族使用相同的偏移量。
先预留显式槽号，再按名字的 ASCII 顺序填补空位。重排计划行不会改变分配。
要在扩缩容时保留已有地址，应事先固定槽号。重新初始化相同的槽号仍会换掉密钥与网络 ID。

第二条链路可在初次生成前为两端分别加 `link east 2 198.51.100.1:23000` 和
`link west 2 198.51.100.2:24000`，同时把 `mode best` 改为 `mode duplicate`。
这样会增加发包量。两个方向各有独立的去重窗口。路径全部不可用时直接丢弃新包，
不保证切换零丢包。两端和应用保持运行时，已有 TCP 连接有机会在超时前经剩余路径继续。

## 授权、变更和状态

- 握手绑定网络 ID、两端的虚拟地址和 MTU。仅配置主机路由时，每端检查发出的包来自本机、目标为已配置对端。
  收包时再核对解密包的来源与已认证设备绑定，目标必须是本机。使用网关时按两侧资源授权核对源和目标。
  仅支持普通 IPv4 首部和
  IPv6 基本首部或直接指向 TCP、UDP、ICMPv6 的分片首部。IPv4 选项和 IPv6 路由首部等会被拒绝。
- `network show` 和 `network route` 读取磁盘配置。`allowed` 是获准路径的位掩码，
  例如数值 3 表示 1、2 号路径。运行时还需路径健康且有可用额度。两端策略可不同，
  只有共同允许的线路能传输。每个对端配置还可使用本地 `quota` 和[签名许可](device.zh-CN.md)。
- 原子替换对端配置后向运行进程发送 `SIGUSR2`。把 `peer-key` 改成 `revoked` 即可本地撤销，
  也可更换经过核实的公钥，或把 `ip-policy best all` 换成 `ip-policy adaptive 1,2`。
  程序先检查所有对端并预留所需许可锁，新身份需重新握手。网络 ID、节点集合、地址、MTU、
  本地密钥、路径地址和承载方式的改变需要重启。撤销丢失设备时，要在所有信任它的节点上操作。
- `SIGHUP` 按对端独立重读签名许可。未改的有效许可保持原状，某个对端的失败不会阻止
  其他对端接受撤销。检查每条 `network-permit` 的结果。已接受的防回退版本按设备对持久保存，
  多份状态文件没有跨文件事务，磁盘写入出错后应逐一核对。
- `SIGUSR1` 输出每个对端的 `live`、`enabled` 掩码和换钥状态。`summary` 中 `tx_packets`
  统计所有分片均已交给承载层的虚拟包，`rx_packets` 统计成功写回虚拟网卡的包。两者均不含
  外层副本。`dropped` 记录地址或协议拒绝、无可用路径、写网卡失败，不含驱动层丢包和线路损失。
  可用 [metrics](metrics.zh-CN.md) 导出不含主机名和地址的结果。

## 无特权验证

双版本吞吐、每包 CPU 和内存开销的复测步骤见[虚拟网络性能](overlay-performance.zh-CN.md)。

`flayer run NODE --tun-fd N` 只接受从父进程继承的匿名、已连接的 `AF_UNIX SOCK_DGRAM`
套接字对端点，描述符至少为 3。每条消息一个原始 IP 包，没有地址族前缀。该模式不打开系统接口，
不安装路由，适合在受控进程中测试。下列命令在本机回环运行。

```sh
ctest --test-dir build -R '^(tun_io|overlay_)' --output-on-failure
python3 tests/overlay_scale.py build/flayer --nodes 32 --transport udp
python3 tests/overlay_scale.py build/flayer --nodes 32 --transport tcp
```

规模测试加 `--gateways` 后，每台节点都导入其他站点并向每个对端导出自己的双栈 LAN，
通过回环核对 A 和 AAAA。32 节点时每台有 124 条资源设置。加 `--idle-seconds 10`
可在业务安静后测量全部节点合计 CPU 时间，并检查业务能否恢复。分别加 `--idle-probe-ms 75`
和 `--idle-probe-ms 1000` 运行，可对比正常探测间隔相同的两种 `economy` 设置。
CPU 占用按所有进程累计、一个逻辑核为 100% 计算，峰值 RSS 按各进程整个生命周期统计。
这些测试使用套接字对，不创建系统网卡。

基础 Linux 用例 `overlay_linux` 只修改新建的两个网络命名空间，需要 Python 3.12+、iproute2、
iputils-ping、TUN、veth 和相应权限。普通环境缺少条件时该项跳过。要在一次性 Linux 虚拟机中
要求它实际执行，用 `FLAYER_TEST_REQUIRE_TUN=1 ctest --test-dir build -R '^overlay_linux$' --no-tests=error --output-on-failure`。

在同样的一次性 Linux 虚拟机中，还可以运行下面的持续传输实验。每轮新建一对网络命名空间，
交替中断、恢复两条线路，合计 6 次。在自动换钥期间，原 TCP 连接双向各校验 32 MiB，
另一地址族同时发送 1200 字节的 UDP 数据包，分别统计应用层丢失和重复。结果只适用于该环境。

```sh
python3 tests/overlay_transfer.py build/flayer --transport udp
python3 tests/overlay_transfer.py build/flayer --transport tcp
```

还可以在同一台一次性 Linux 虚拟机中开启内核网桥支持，测试多台虚拟主机的真实 TUN。
每个节点独占一个网络命名空间，两座虚拟交换机位于另一个命名空间。
每对节点按两个方向、两个地址族分别校验 1500 字节的内层 IP 包。
双路正常后先测一轮，关闭一座交换机后再测，恢复双路后做最后一轮。

```sh
python3 tests/overlay_scale_linux.py build/flayer --nodes 4 --transport udp
python3 tests/overlay_scale_linux.py build/flayer --nodes 4 --transport tcp
```

节点数为 2–32。单个内核承载全部节点时，双路拓扑可能需要 `2 × N × (N − 1)` 条 IPv4 邻居记录。
32 个节点需要 1984 条。如果客体内核报告 ARP 邻居表溢出，请减少节点数或选用容量足够的测试虚拟机。
脚本不会更改系统上限。每轮都在路径状态收敛后发送，不能据此推断切换瞬间的丢包率。
