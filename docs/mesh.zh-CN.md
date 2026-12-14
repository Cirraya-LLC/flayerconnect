# 组网与多跳转发

入口和出口各自根据网络所有者提供的拓扑计算候选。中继只转发固定相邻节点之间的密文。已运行的端点用端到端探测决定哪条路可用，转发过程不依赖在线控制器。

要让安装好的客户端自己取得新版入口、中转与出口，按[客户订阅与逐段选路](pool.zh-CN.md)配置签名清单。下文的 `edge` 写法适合自定义有向图。也可以改用 `layers` 和 `member` 预留固定位置，两种拓扑写法不能混用。

## 用本机进程试一次

以下配置均放在仓库以外同一个私有目录。例子需要一个已经在 `127.0.0.1:8080` 上接受 TCP 的服务。确保列出的端口空闲。先按[编译说明](../README.zh-CN.md#编译)生成可执行文件。

先写 `routes.mesh`，四个节点都需要这一份文件。

```text
entry 127.0.0.1:30000
exit 127.0.0.1:30100
slots 6
max-relays 3
node west 127.0.0.1:30200 line-a
node east 127.0.0.1:30300 line-b
edge entry west 1
edge west east 1
edge east exit 1
edge west exit 30
edge entry exit 100
```

在入口 `entry.conf` 允许本机用户双发。

```text
role entry
protocol tcp
mesh-file routes.mesh
key-file service.key
service 127.0.0.1:18080
rule 127.0.0.1/32 duplicate all
```

在出口 `exit.conf` 指定最终目标。

```text
role exit
protocol tcp
mesh-file routes.mesh
key-file service.key
service 127.0.0.1:8080
```

用下列内容生成 `west.conf`，再把最后一行改为 `self east` 保存成 `east.conf`。中继无需服务密钥。

```text
role transit
protocol tcp
mesh-file routes.mesh
self west
```

在仓库根目录执行下列命令，替换配置目录。跨机器部署时服务密钥只分发给本对入口和出口，每对端点用单独的密钥。

```sh
F="$PWD/build/flayer"
cd "$HOME/flayer-mesh"
"$F" keygen service.key
"$F" plan routes.mesh
"$F" run west.conf >west.log 2>&1 & WEST=$!
"$F" run east.conf >east.log 2>&1 & EAST=$!
"$F" run exit.conf >exit.log 2>&1 & OUT=$!
"$F" run entry.conf >entry.log 2>&1 & IN=$!
```

入口和出口的日志都出现三条 `path-up` 后，访问 `127.0.0.1:18080`。`plan` 只计算配置中的候选，实际选择见 `kill -USR1 "$IN" "$OUT"` 的快照。结束时在同一终端执行 `kill -TERM "$IN" "$OUT" "$WEST" "$EAST"`。切换成 UDP 时四个进程都使用 `protocol udp` 并换用独立密钥和 UDP 目标。

| 编号 | 经过的节点 | 配置惩罚 |
| --- | --- | --- |
| 1 | 入口 → west → east → 出口 | 3 ms |
| 2 | 入口 → west → 出口 | 31 ms |
| 3 | 入口 → 出口 | 100 ms |

本机条件下通常会选 1 和 3 双发。2 与 1 都经过 west，不能互为冗余。停掉 east 时，2 和 3 仍可工作。标签应反映真实的共同故障来源。程序无法从标签证明物理网络独立。

## 规划规则与在线扩容

- `entry` 和 `exit` 各一行。`node NAME IP:BASE DOMAIN [standby]` 增加一个固定中继。全网最多 64 个节点，使用相同地址族。每个进程保留一个 UDP 基础端口用于节点发现。数据端口为基础端口加路径编号。TCP 入口拨出时使用临时端口。为每个节点预留从基础端口到基础端口加 `slots` 的连续范围，避免相互重叠。
- `edge A B N` 允许从 A 到 B 建立链路，回复沿反方向返回。N 为 0–60000 的毫秒惩罚值。存在任何一行 `edge` 时只考虑明确声明的边。不写 `edge` 时在具备固定邻居的节点间自动生成每边成本 1 的完整候选图。
- `slots` 默认 8，范围 1–32。`max-relays` 默认 3，范围 0–6。按累计惩罚值、节点数和节点名字典序选择前 K 条无环路径，候选不超过槽位数。累计惩罚为静态偏好，端点对入选路径再用真实 RTT、丢包和惩罚值打分。过大搜索会被拒绝。若遗漏了重要的低价或备用路径，可增加槽位或限制候选边。
- `rule` 的 `all` 包含预留槽位。`weight ID N`、`standby IDS` 和 `limit ID BYTES` 作用于编号。`standby` 中继会让经过它的路径只用于备用。即使拓扑变化，累计预算也保留在原编号。需要固定资源授权时使用[手动路径与签名许可](guide.zh-CN.md)，自动编号与离线路径许可不能混用。
- 拓扑采用本机可信文件。向所有相关节点安装内容一致的新文件，建议原子替换。进程每秒检查文件修改时间。合法更新记录 `mesh-updated`，无效更新记录 `mesh-rejected` 并保留旧拓扑。修改单独的服务文件仍需发 `SIGUSR2`。在线更新不能改变自己的基础绑定、身份、协议和槽位数。
- 拓扑变更可能使编号换成另一条路径，且多台机器的生效时间可能不同。更新前在各机器用 `plan` 检查，并保留其他已验证的路径。直接使用未签名的本地拓扑时，由所有者保护和分发文件。配置 `pool-trust` 后只接受签名清单，并按版本和到期时间校验。

## 动态发现一个会换地址的节点

有固定邻居、能被邻居直接访问的中继可以在允许的网段内更换地址。只在该中继上执行 `flayer signer mobile.key` 生成身份密钥，将打印的公钥交给网络所有者。将以下内容加入各节点的 `routes.mesh`，替换公钥占位符。

```text
discover mobile 127.0.0.1/32 access PUBLIC_KEY
edge entry mobile 100
edge mobile exit 100
```

新节点运行下列配置。停止后换个空闲基础端口再次运行即可测试重新发现。

```text
role transit
protocol tcp
mesh-file routes.mesh
self mobile
listen 127.0.0.1:30400
identity-file mobile.key
```

固定邻居核对配置的来源范围、网络摘要和 Ed25519 公钥，发出随机挑战，并要求在同一来源地址和端口回答。只有通过证明的相邻地址可用。随后端点仍须验证整条加密路径。`node-up` 表示邻居身份和地址已确认，`path-up` 表示业务路径已通过探测。

`discovery-ms` 取值 250–60000，默认 2000。四个周期没有刷新会撤回已学习地址。两个动态节点不能直接相邻。一次成功续租包含三份 151 字节控制报文，按固定邻居分别交换，另计 UDP/IP 开销。`control_tx_bytes` 和 `control_rx_bytes` 单独统计，不受各数据槽位发送上限约束。禁用数据槽位也不会关闭节点发现。控制消息不承载业务数据。

运行 `ctest --test-dir build -R '^mesh_' -V` 可自动验证上述故障、错误拓扑回滚、错误密钥拒绝、节点过期和变更地址后的重新接入。
