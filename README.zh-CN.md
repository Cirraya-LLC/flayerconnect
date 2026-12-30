<img src="assets/icon.svg" width="48" height="48" alt="">

# FlayerConnect

[English](README.md) · 简体中文 · [Apache-2.0](LICENSE)

FlayerConnect 是面向 Linux 和 macOS 的自托管组网与转发工具。可以用虚拟 IP 连接受信主机，也可以只转发指定的 TCP、UDP 端口。两端独立测量和选择线路，切换中继时可以保留原有的应用连接。

- **[按流自动选路](docs/automatic.zh-CN.md)**。同一端口上的交互连接优先低延迟，持续传输优先带宽。
- **[免安装接入](docs/edge.zh-CN.md)**。客户使用原来的应用，服务方可用[智能 DNS](docs/dns.zh-CN.md)选择健康入口。
- **控制流量开销**。可按需补发，服务器的流量包接近上限时自动换路。
- **多端口共用隧道**。为每个端口分别设置允许来源、线路、限速和备用目标。
- **在线更新节点池**。发布带签名的入口、中转和出口池变更，客户端继续使用原来的端口。

**0.6.0 新增** · [子网互联、出口节点和内部 DNS](docs/gateways.zh-CN.md)。两端分别启用，托管网络还需[所有者授权](docs/control-routes.zh-CN.md)。Linux 自动出口只匹配虚拟源地址。系统转发、回程路由、NAT 和防火墙由管理员配置。可用[中继计划](docs/relay-plan.zh-CN.md)部署 UDP 登记直连、备用中继或最多六跳的固定链。

[自托管设备网络](docs/control.zh-CN.md)。逐台邀请、核对公钥、审批入网，按设备组预览和发布权限。新建网络默认隔离。运行中的节点同步签名配置后即可增员或撤销，控制端离线时可在授权有效期内继续转发。

[离线分配虚拟 IP 并连接主机](docs/overlay.zh-CN.md)。用 `flayer network init` 一次生成节点目录，每台主机使用一个虚拟接口和精确的双栈主机路由，按对端独立核实身份与选路。创建原生接口需要系统网络管理权限。Linux 已在隔离环境验证真实 TUN，macOS 尚未实测特权 utun。

[设备配对、自动换钥与本地撤销](docs/device.zh-CN.md)。在配对清单、网关保护清单或签名节点池配置中指定 `auth device`，两端各用独立私钥。已有隧道继续使用预共享密钥。

[TCP 自适应窗口与 UDP 分片](docs/transport.zh-CN.md)。两端升级后可转发最长 1500 字节的 UDP 载荷，支持 QUIC 应用。可在本机[复跑吞吐对照](docs/transport-bench.zh-CN.md)。

## 编译

需要 CMake 3.22+、Ninja、支持 C11 和 C++23 的编译器、独立版 Asio、pkg-config、libsodium 1.0.18+ 和 OpenSSL 3.0+。控制台、辅助命令和测试还需要 Python 3.10+。

- **Debian 13** 执行 `sudo apt install g++ cmake ninja-build pkg-config libasio-dev libsodium-dev libssl-dev libcurl4-openssl-dev python3`。
- **macOS** 安装 Xcode 命令行工具后执行 `brew install cmake ninja pkgconf asio libsodium openssl@3 python`。
  在同一个终端执行 `export OPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"`，再运行 CMake。

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build -L smoke --output-on-failure
```

只需要预共享密钥隧道时，可在配置命令中加入 `-DFLAYER_DEVICE_TLS=OFF`。独立选路库无需 OpenSSL。

<details>
<summary>没有 Python 时，只编译原生命令</summary>

安装上述依赖时可以省略 Python，再关闭测试和独立选路库。原生转发、配置检查和 `doctor` 均可直接运行。交互控制台、`service`、`metrics`、`lab`、`dns health` 和[设备管理命令](docs/control.zh-CN.md)仍需 Python。原生 `run` 可独立使用有效期内的签名缓存。

```sh
cmake -S . -B out/native -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF -DFLAYER_BUILD_SDK=OFF
cmake --build out/native --parallel 2
./out/native/flayer doctor
```

示例中的 `./build/flayer` 相应改用 `./out/native/flayer`。

</details>

## 在本机体验故障切换

```sh
./build/flayer gui --demo
```

右上角可切换简体中文和 English。演示会启动两条本机回环线路和一条持续收发的 TCP 连接。点击「停用入口 A」，通过拓扑图和流量计数观察另一条线路接手。在终端按 Ctrl+C 结束。

只用原生命令和 shell 也能[建立第一条加密隧道](docs/quickstart.zh-CN.md)，无需 Python 或图形界面。

| 用途 | 命令 |
| --- | --- |
| 新建加密隧道 | `./build/flayer gui` |
| 打开纯终端菜单 | `./build/flayer menu` |
| [注册设备和预览权限](docs/control.zh-CN.md) | `./build/flayer control --help` |
| 对比省流补发与持续双发 | `./build/flayer lab tcp` |
| 检查本机能力 | `./build/flayer doctor --json` |
| 在本机直接转发连续端口，不附加加密 | `./build/flayer forward both 127.0.0.1:18080-18082 127.0.0.1:8080-8082` |
| 安装到当前账户 | `cmake --install build --prefix "$HOME/.local"` |

## 部署边界

当前版本是面向可信端点的研究原型。隧道默认使用 XChaCha20-Poly1305 加密入口到出口的流量，应用到入口、出口到目标的两段需另行保护。端点退出或所有路径同时失效仍可能中断会话。DNS 只影响新的解析，不能迁移已有 TCP 连接。

## 使用指南

- **项目全貌**　[功能清单与使用边界](docs/features.zh-CN.md) · [维护与交接](docs/maintaining.zh-CN.md)
- **检查与集成**　[启动前检查](docs/doctor.zh-CN.md) · [JSON 和 Prometheus](docs/metrics.zh-CN.md) · [独立 C 选路库](docs/route-api.zh-CN.md) · [隧道协议](docs/protocol.zh-CN.md)
- **参与项目**　[贡献指南](CONTRIBUTING.md) · [安全反馈](SECURITY.md) · [变更记录](CHANGELOG.md) · [路线图](docs/roadmap.md) · [源码发布](docs/releasing.md)
- **开始使用**　[图形控制台](docs/panel.zh-CN.md) · [纯终端](docs/terminal.zh-CN.md) · [配置与运行](docs/guide.zh-CN.md)
- **部署服务**　[多端口和反向线路](docs/ports.zh-CN.md) · [业务限速](docs/rates.zh-CN.md) · [TCP 后端](docs/backend.zh-CN.md) · [UDP 后端](docs/udp-backend.zh-CN.md) · [后台运行](docs/service.zh-CN.md)
- **管理线路**　[节点池订阅与逐段选路](docs/pool.zh-CN.md) · [多 IP 自动选路](docs/ip-pool.zh-CN.md) · [服务器流量包](docs/traffic.zh-CN.md)
- **组网与容错**　[多跳组网](docs/mesh.zh-CN.md) · [NAT 与中继](docs/nat.zh-CN.md) · [网关故障保护](docs/protect.zh-CN.md) · [省流与恢复](docs/economy.zh-CN.md)
- **诊断与性能**　[虚拟网络吞吐、CPU 和内存](docs/overlay-performance.zh-CN.md) · [本机网络与故障预演](docs/diagnostics.zh-CN.md) · [硬件优化](docs/hardware.zh-CN.md) · [Linux eBPF 与 XDP](docs/kernel.zh-CN.md) · [中继耐久测试](docs/soak.zh-CN.md) · [中继故障实验记录（英文）](docs/relay-test.md)
