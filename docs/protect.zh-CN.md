# 入口或出口网关故障时保留会话

客户端和业务服务各使用一个常驻进程，分别叫 `access` 和 `origin`。它们持有应用套接字、会话序号、待确认数据和去重窗口。
每条线路经过一组独立的入口与出口网关。两个网关也是正常的 `role entry` 和 `role exit` 进程。

```text
                     in-1 ─────── out-1
                    /                  \
客户端 ─── access                          origin ─── 业务服务
                    \                  /
                     in-2 ─────── out-2
```

两侧常驻进程负责最内层加密，每组网关另有自己的传输密钥。双发时任意一条独立线路仍在，内层会话就可以继续。
在不同故障域上部署两组网关，才能避免同机断电或同一上联故障同时影响两路。

**故障边界**　失去网关和失去持有应用套接字的进程有不同后果。`access`、`origin` 必须留在客户端侧和业务服务侧。
两者之一退出、所在机器断电或应用自身重启时，原来的 TCP 连接仍会中断。没有把一个失效内核里的任意 TCP 套接字搬到另一台机器。
在现有的两端模式前后增加常驻进程，需要客户端先通过新的 `access` 接入。已经建立的外部连接无法事后接管。

## 生成六份独立配置

将下面的清单保存为 `protect.local.conf`，这是单机回环的示例。目标应用监听 `127.0.0.1:8080`。

```text
access-ip 127.0.0.1
origin-ip 127.0.0.1
protocol tcp
service 7 127.0.0.1:18080 127.0.0.1:8080
rule 7 127.0.0.1/32 duplicate all
gateway 1 west 127.0.0.1:24101 127.0.0.1:24201 24301
gateway 2 east 127.0.0.1:24102 127.0.0.1:24202 24302 30
probe-ms 150
```

```sh
./build/flayer protect protect.local.conf deployment
./build/flayer check deployment/access/flayer.local.conf
```

输出目录必须尚不存在。每次生成新密钥，目录权限为 0700，文件权限为 0600。
每台机器只需要自己的子目录和 `flayer`。把对应目录放到指定机器后，在目录内执行 `flayer run flayer.local.conf`。
单机试验可以用[图形控制台](panel.zh-CN.md)一次启动整个目录，也可以在六个终端中分别运行以下命令。

```sh
./build/flayer run deployment/origin/flayer.local.conf
./build/flayer run deployment/out-1/flayer.local.conf
./build/flayer run deployment/out-2/flayer.local.conf
./build/flayer run deployment/in-1/flayer.local.conf
./build/flayer run deployment/in-2/flayer.local.conf
./build/flayer run deployment/access/flayer.local.conf
```

等 `access` 和 `origin` 都显示两条线路上线后，从客户端访问 `127.0.0.1:18080`。
可以中断 `in-1`，在原连接上继续请求，恢复它并确认两端的 1 号线路已上线，然后中断 `out-2`。

## 每层独立换钥

在保护清单中增加 `auth device`，可选 `rekey-seconds 3600`。`access` 与 `origin` 配成一对，每组 `in-N` 与 `out-N` 各配成一对。两条网关线路合计需要六把独立的设备私钥。每个子目录只交给对应进程所在主机。用 `flayer device-id 子目录` 分别核对同一对的 ID。常驻端和各组网关各自换钥，不要求同时轮换。撤销内层对端或丢失常驻进程会中断业务。详见[配对与撤销](device.zh-CN.md)。

## 配置含义

| 清单 | 作用 |
| --- | --- |
| `access-ip IP` | 常驻接入进程连接两个入口网关时绑定的本机地址。入口网关只允许这个来源 |
| `origin-ip IP` | 业务侧常驻进程接收两组出口网关连接的本机地址 |
| `protocol tcp` 或 `protocol udp` | 应用协议。内层帧经两路独立的 TCP 连接传输，UDP 仍保留报文边界 |
| `service [ID] LISTEN TARGET` | 客户端侧的应用监听地址和业务侧的主目标，支持同协议多个[编号服务和端口段](ports.zh-CN.md) |
| `backend [ID] TARGET` | 在业务侧常驻端 `origin` 设置 [TCP 备用目标](backend.zh-CN.md)，只在建连阶段尝试 |
| `udp-pool [ID] FILE PRIMARY [NAME=TARGET ...]` | `origin` 根据[本机健康文件](udp-backend.zh-CN.md)选择 UDP 目标。相对路径以 `origin` 配置所在目录为准 |
| `rate [ID] UP DOWN`、`source-rate [ID] UP` | 两侧常驻端按服务执行[业务限速](rates.zh-CN.md)，单位 KiB/s。来源 IP 限速仅在 `access` 生效 |
| `rule [ID] CIDR MODE PATHS` | 限制接入来源和允许的线路。多条规则沿用普通入口的匹配顺序 |
| `gateway ID DOMAIN FRONT BACK PORT [PENALTY]` | 入口网关应用监听、出口网关隧道监听、`origin-ip` 上的接收端口和可选毫秒惩罚 |
| `probe-ms`、`idle-probe-ms` | 同时影响内外层的探测间隔 |
| `standby`、`weight`、`limit` | 应用于两端常驻进程的内层线路。外层开销、TCP 重传和系统包头需另计 |

`gateway` 至少两组，需有不同故障域。确保各方向之间 TCP 可达。清单假设两段网关之间没有改写源地址的 NAT，
出口用 `target-source` 绑定 `BACK` 的 IP 连接业务侧常驻进程。使用多网卡或地址转换时，应按实际可见的地址核对各跳配置及访问限制。
单独配置 `role exit` 时也可以使用 `target-source IP`，必须与所有目标的地址族相同。

## 更换网关和实际代价

- 先确认另一条路已上线，并且该来源及对应服务的规则允许它承载数据。
- 只更换一组网关。保持内层密钥、路径 ID、`origin` 的监听端口和应用配置不变。调整相邻节点的连接目标及允许的源地址，
  对保留的进程使用 `SIGUSR2` 重读配置。若更换该组外层密钥，同时更新这一组的两个网关。
- 两个常驻进程确认新线路已经上线后再处理下一组。把完整的新部署目录覆盖到在线节点会换掉内层密钥，导致原会话中断。
- `duplicate` 会同时占用两路流量。[`economy`](economy.zh-CN.md)、`best`、`adaptive`、`stripe`、备用策略或预算限制可能使途中只有一份数据。
  全部网关短暂离线时，TCP 允许等待和补发，持续约 30 秒没有进展会终止。UDP 不会缓存等待所有路径恢复。
  双层封装额外消耗 CPU 和内存，TCP 排队也会增加 UDP 延迟。

运行 `ctest --test-dir build -R protect --output-on-failure` 可验证进程故障、地址更新、连接计数、数据完整性和半关闭。
长测试用 `python3 tests/protect.py build/flayer tcp --large`。它用同一对应用连接双向各传 9 组 8 MiB 数据，
逐组核对 SHA-256，交替强制停止入口和出口进程，再让两组入口同时停转，恢复其中一组并检查等待中的数据。
这些是本机故障注入实验，没有模拟两台物理网关的实际断电。
