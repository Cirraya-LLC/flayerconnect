# Linux 内核观测与固定中继加速

先执行以下命令，不需要启动转发。

```sh
flayer hardware
flayer kernel
flayer net
```

`built=1` 表示构建包含 eBPF，`cgroup2=1` 表示能看到 cgroup v2 控制文件。实际运行还取决于权限、内核和网卡驱动。Linux 默认不挂载内核程序。macOS 和普通构建可以使用应用层选路、[本机网卡统计](diagnostics.zh-CN.md)、[省流补发](economy.zh-CN.md)和订阅。

## 编译

在已有编译环境上准备 libbpf 1.1 或更高版本以及支持 BPF 目标的 Clang。Debian 13 可用 `libbpf-dev`、`clang` 和对应的 Linux 用户空间头文件。构建过程将两个内核程序编入可执行文件。

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DFLAYER_BPF=ON
cmake --build build
./build/flayer kernel
```

缺少依赖时会构建普通版本。显式设 `-DFLAYER_BPF=OFF` 可以跳过。图形控制台的「硬件信息」和终端主菜单 `p → 8` 可以查看支持情况。无需为了启动浏览器或终端菜单授予管理员权限。

## 观察本进程的隧道与端口

在本机进程配置加一行 `kernel auto`。按启动时输出和「流量统计」确认是否真正启用。

| 配置 | 启动效果 |
| --- | --- |
| `kernel off` 或省略 | 使用普通网络栈与应用统计 |
| `kernel auto` | 尝试建立专用 cgroup 和内核链接，失败时记录 `kernel-fallback` 并继续使用普通统计 |
| `kernel required` | 建立失败则拒绝启动，适合依赖内核计量的配置 |

该功能需要 cgroup v2、当前进程所在组可创建子组及迁入、加载程序和建立内核链接的权限。程序只迁移自己，不接管其他进程。关闭链接时内核程序会解绑。强制终止可能留下空的子组目录。更换挂载模式须重启相应进程。

- [SockOps](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_SOCK_OPS/) 提供相邻 TCP 连接的 RTT、重传和超时信息。隧道外层为 TCP 时，新的重传或超时会让该线路在两秒内分别增加 25 或 100 毫秒的评分代价。仍保留端到端探测。UDP 承载没有相邻 TCP 样本。
- [cgroup skb](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_CGROUP_SKB/) 提供可见的三层收发计数。给本机进程发 `SIGUSR1`，看 `kernel active=1`、`kernel-meter` 和各线路 `traffic`。快照按线路、网卡、本地端口和地址族分组，用 `ip1` 等代号显示本机地址。未绑定到具体隧道路径的记录可能显示线路 0。明细表最多 1024 项，`full=1` 时可能缺少新组合。进程重启会清空内核观测。
- 只想看整机流量时用 `flayer net`。按接口计费的流量包使用系统接口计数，无需开启 eBPF。

### 把可见包头计入流量包

在已配置 1、2 号路径的常驻入口或出口上，先按[流量包说明](traffic.zh-CN.md)创建 `line.quota`，用路径计量。然后在同一机器的端点配置中加入以下各行。已有关联时只保留一条 `quota`。

```text
kernel required
quota 1,2 line.quota
kernel-headers 1,2
```

应用帧仍按原有规则计费，另外按所选线路内核可见的网络和传输层包头增量计入。方向沿用流量包的设置。不要把整个三层计数再加一遍。网卡卸载、聚合、重传、采样时间和运营商计费口径都会造成差异。建议保留余量，不能把它用作账单保证。

## 可选的 XDP 固定 UDP 中继

仅适用于专用、受信网络中的 `role relay`，固定的 IPv4 单播监听与两个 UDP 对端。真实客户端、TCP 中继、IPv6、登记器和动态多跳节点不使用这个快速路径。下面是示例网段，需要把设备名、监听和对端换成专用网络的实际值。

```text
role relay
protocol udp
listen 192.0.2.10:42000
left 192.0.2.11:42001
right 192.0.2.12:42002
xdp auto relay0
```

- `xdp auto DEVICE` 尝试原生驱动模式，无法挂载时保留普通套接字。`xdp native DEVICE` 要求挂载成功。程序不替换该网卡已挂载的其他程序，不修改转发设置。移除这一行即可使用常规中继。
- [XDP 在接收早期处理报文](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_XDP/)。**只在允许指定两端直接通信的专用接口启用**。通过 `XDP_TX` 发回网卡的包可能不经过原有主机防火墙、套接字统计或整形。依赖这些控制时请使用普通中继。固定来源检查不能证明发送方的身份，业务的认证和加密仍由两端负责。
- 快速路径检查地址、端口、长度和校验和。必须已有可用的 [FIB 路由和邻居信息](https://docs.ebpf.io/linux/helper-function/bpf_fib_lookup/)，接口已允许内核转发，出口为同一网卡。只有符合条件的 94–1194 字节 UDP 载荷可直接返回。其他报文交还协议栈，由常规规则处理。挂载成功也可能没有命中。
- 进程每半秒续一次两秒租约，租约失效后回到普通网络栈。启用本机流量包会让 `xdp auto` 使用普通套接字。`xdp native` 拒绝与流量包同时使用。
- 快照中的 `xdp active` 是挂载状态，`packets`、`bytes` 是快速路径命中包和载荷字节。另看 `route_miss`、`forwarding_off`、`checksum_miss`。这些数字与应用和 cgroup 统计的范围不同。

## 隔离验证

常规 `ctest` 包含配置和回退检查。需要真正挂载的实验只应在自己控制的可丢弃 Linux 测试环境执行。测试创建私有网络命名空间、虚拟接口和临时 cgroup，要求支持 veth、原生 XDP、BPF 链接及测试所需权限，另需 `ip` 和带 BPF 后端的 Clang。逐段延迟实验还需要 `tc` 和 netem 等模块。

```sh
FLAYER_TEST_REQUIRE_BPF=1 FLAYER_TEST_REQUIRE_XDP=1 \
  ctest --test-dir build --output-on-failure -R '^(kernel|xdp)$'
FLAYER_TEST_REQUIRE_VETH=1 FLAYER_TEST_REQUIRE_NETEM=1 \
  ctest --test-dir build --output-on-failure -R '^(ip_network|client_network|segment_network)$'
```

检查输出确认对应场景实际执行。虚拟接口上的耗时只反映该环境下的单包路径，无法代表公网延迟、带宽或某款物理网卡的性能。
