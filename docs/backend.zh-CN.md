# TCP 业务后端切换

[English](backend.md) · [运行指南](guide.zh-CN.md) · [第一条加密隧道](quickstart.zh-CN.md)

一个 TCP 服务可指定**最多 8 个不同目标，含主目标**。每次建立新连接时，程序按顺序尝试。请先确认这些后端能服务同一批客户，业务所需的状态也能在各台机器上取得。不同监听端口或服务编号分别记录故障，即使它们共用同一后端地址。

**TCP 一旦连上后端，整条连接就固定到该后端。** 后续遇到连接重置、TLS 握手失败或应用报错，交给客户端处理。程序不会向另一台服务器重放数据。以支付为例，连接中断前原服务器可能已经完成扣款。

## 一台机器直接转发

将下面的内容保存为 `ports.local.conf`。每行 `backend 监听地址 备用目标` 给对应 TCP 映射添加一个备用地址。监听地址要精确到端口。即使原始 `map` 写了连续端口，也要按单个监听端口指定备用目标。

```text
role forward
map tcp 127.0.0.1:18080 127.0.0.1:8080 127.0.0.1/32
backend 127.0.0.1:18080 127.0.0.1:8081
connect-ms 2000
backend-cooldown-ms 5000
```

```sh
./build/flayer check ports.local.conf
./build/flayer run ports.local.conf
```

先检查来源和全进程并发上限，再尝试连接后端。`map both` 中的 `backend` 只作用于 TCP。UDP 默认发往主目标，可单独设置 [`udp-pool`](udp-backend.zh-CN.md)。只有 UDP 的映射会拒绝 `backend`。单机转发不附加加密。

## 使用加密隧道

新建隧道时，可把下面的 [pair 清单](quickstart.zh-CN.md) 保存为 `pair.conf`。

```text
protocol tcp
service 7 127.0.0.1:18080 127.0.0.1:8080
backend 7 127.0.0.1:8081
rule 7 127.0.0.1/32 best 1
path 1 local 127.0.0.1:0 127.0.0.1:24001
connect-ms 2000
backend-cooldown-ms 5000
```

在私有目录运行 `./build/flayer pair pair.conf my-tunnel`，妥善保管生成的密钥。先启动 `./build/flayer run my-tunnel/exit`，再到另一个终端运行 `./build/flayer run my-tunnel/entry`。如果刚才试过单机示例，请先停止占用同一监听端口的进程。

已有隧道只需修改出口。给 7 号服务加一行 `backend 7 127.0.0.1:8081`。未编号的服务用 `backend 127.0.0.1:8081`。多个备用目标依次写多行。使用 [`protect`](protect.zh-CN.md) 时，最终业务目标由生成的 `origin` 负责连接。

`pair`、`protect` 和 `pool init` 的清单还可写 `backend 7 127.0.0.1:8081-8083`，给 7、8、9 号服务各增加一个对应的备用端口。单节点配置文件仍然逐条填写。

所有目标必须使用数字单播 IP 和非零端口，例如 `[::1]:8081`。若出口设置了 `target-source`，所有目标都必须与它使用同一地址族。指定的源地址无法绑定时，本次连接失败。程序只检查当前配置中能看到的映射和端口，跨进程、跨机器部署还需自行排除环路。

## 故障时会发生什么

1. 将剩余的 `connect-ms` 时间按尚未尝试且可用的目标数均分。按示例设置，主目标没有响应时给它 1 秒。若主目标立即拒绝连接，备用目标可用的时间接近 2 秒。每个目标在同一次新连接中最多尝试一次。客户端发来的首批数据会等到后端连上再转发。
2. TCP 建连失败的目标进入冷却期。没有可尝试的目标时，本次连接关闭。冷却结束后，允许一个新连接先试这个目标，同期其他新连接暂时跳过它。连通后恢复原优先级。
3. 健康记录来自真实 TCP 握手。空闲时不探测后端，也不发送模拟业务请求。能完成 TCP 握手的服务器仍可能返回应用错误。隧道的路径探测只反映节点间的线路。即使承载协议选 UDP，TCP 业务也按上述规则处理。

| 参数 | 毫秒范围 | 默认值 |
| --- | --- | --- |
| 单机 `forward` 的 `connect-ms` | 50–60000 | 10000 |
| TCP 出口的 `connect-ms` | 50–30000 | 配有任一备用目标时 10000，否则 30000 |
| `backend-cooldown-ms` | 50–600000 | 5000，需要至少一个备用目标 |

上述参数作用于当前进程。单目标服务每次新连接都会尝试，失败后不进入冷却。建连预算只覆盖本机连接后端的阶段，实际配置要为隧道握手和应用超时预留时间。

## 观察、重载与回退

向单机转发进程或出口进程发送 `SIGUSR1`。有备用目标的服务会输出 `backend` 行，写出监听地址或服务号，未编号服务记为 `0`。`slot` 按当前配置从 1 开始编号，1 为主目标。示例如下。

```text
backend service=7 slot=1 state=cooldown cooldown_ms=4200 pending=0 active=0 connected=0 failures=1 timeouts=1 skipped=2
```

- `unknown` 表示尚无握手结果，`ready` 表示最近一次握手成功。`cooldown`、`retry`、`probing` 依次表示冷却中、允许重试、正在验证恢复。`cooldown_ms` 是剩余冷却时间。
- `pending` 统计正在建连的数量，`active` 统计已连通且仍在使用的连接。`connected`、`failures`、`timeouts` 和 `skipped` 分别累计成功、失败、超时与跳过次数，超时已包含在失败里。重载时按同一服务中保留的地址延续计数，进程重启清零。原来的 `map target` 字段仍表示主目标。

保留旧文件，用 `flayer check` 核对新版，原子替换后向对应进程发送 `SIGUSR2`。单机 `forward` 也接受 `SIGHUP`。检查日志里的 `reloaded` 或 `reload-rejected`。目标列表变化会取消该服务尚未完成的拨号。已建立的连接保留原套接字，即使原后端已从列表移除。删除服务或撤销访问权限会关闭受影响的连接。

需要回退时恢复旧文件并再次重载。如需换回旧程序，先移除新增指令以及出口的 `connect-ms`。可运行 `python3 tests/backend_pool.py build/flayer` 在本机回环验证恢复、数据交付、权限、拨号取消和连接重置。
