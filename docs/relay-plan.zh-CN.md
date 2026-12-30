# 为一对虚拟网络节点部署中继

[English](relay-plan.md) · [离线组网](overlay.zh-CN.md) · [受管设备](control.zh-CN.md) · [UDP 登记原理](nat.zh-CN.md)

在可信的配置机上执行 `flayer network relay-plan PLAN DIRECTORY`。
每份计划对应网络中已有的一对节点。相邻主机地址稳定时可用固定中继链。
一端或两端需要发现 NAT 映射地址时，可用 UDP 登记和备用中继。

命令在新建的私有目录生成文件，拒绝覆盖已有路径，并离线检查各服务端配置。
生成时不读取节点目录，不启动服务，也不增加授权或分配线路。
安装前请核对实际网络的节点名、承载协议和路径编号。被资源许可固定的线路不能重定向。

## 确认节点和端口

首次试用时把下面的内容保存为 `hosts.plan`，在空的私有目录执行一次
`flayer network init hosts.plan hosts`。已有网络请保留原目录和身份密钥。
以下地址仅用于文档示例，部署前请换成实际地址。

```text
ipv4 100.80.0.0/24
ipv6 fd42:1234::/64
transport udp
mode best
node a 192.0.2.11:21000 1
node b 192.0.2.12:22000 2
link a 2 192.0.2.11:23000
link b 2 192.0.2.12:24000
```

`pair` 填写两端在这条线路上为对方绑定的实际底层地址，可从离线节点目录中以对端命名的
`.conf` 文件核对。监听端口等于本端基准端口加对端地址槽位再减一。
本例中 `a` 为 `b` 监听 21001，`b` 为 `a` 监听 22000。路径 2 的端口分别为
23001 和 24000。两个节点名按 ASCII 升序排列。每份计划使用同一地址族，
IPv6 端点写作 `[2001:db8::1]:21001`。

## 固定多跳

把下面的内容保存为 `fixed.plan`。沿 `a` 到 `b` 的方向依次列出 1 至 6 条
`relay`，各监听端点必须不同。这里只调整路径 1，路径 2 仍可参与直连选路。
若路径 2 只用作备用，可在生成后给节点 a 的本地片段加一行 `standby b 2`，给节点 b
的片段加 `standby a 2`。这两行写到节点的本地片段中，计划文件无需改动。

```text
transport udp
pair a 192.0.2.11:21001 b 192.0.2.12:22000
path 1
relay 198.51.100.21:31000
relay 198.51.100.22:31000
```

```sh
flayer network relay-plan fixed.plan fixed
flayer check fixed/relay-1.conf
flayer check fixed/relay-2.conf
```

只向各中继主机分发各自编号的配置文件。先在第二台执行 `flayer run relay-2.conf`，
再在第一台执行 `flayer run relay-1.conf`。每一跳 UDP 中继都核对两侧邻居的来源
IP 和端口，双向通信时都要保持这些绑定。防火墙只向相邻端点放行。

TCP 网络把两份计划都设为 `transport tcp`，并改用
`pair a 192.0.2.11:0 b 192.0.2.12:22000`。第一端从临时端口拨出。
各中继按前一跳的 IP 接收，用自己的监听 IP 作为 `target-source` 连接下一跳。
末端按最后一跳的来源 IP 匹配，端口写零。中继机无需设备密钥。

## UDP 登记和备用中继

也可以改用下列 `nat.plan`。两个现有 UDP 路径都要与登记服务器地址族一致。
`path 1` 尝试直接通信，`fallback` 指定备用路径 2 和服务进程允许转发的正整数字节数。
登记服务器填写实际监听端口，不加对端槽位偏移。

```text
transport udp
pair a 192.0.2.11:21001 b 192.0.2.12:22000
path 1
rendezvous 203.0.113.20:25000
fallback 2 10485760
scope a 203.0.113.12/32
scope b 203.0.113.11/32
```

```sh
flayer network relay-plan nat.plan nat
flayer check nat/server/register.conf
```

`scope a` 限定 `a` 允许探测的**对端映射地址**。示例中，`a` 看到的 `b`
地址为 `203.0.113.12`。请使用规范的 CIDR 网络地址，尽量收窄范围。
该限制针对直连候选地址。候选地址不符合时，已认证的备用中继仍可能可用。

只向这对节点专用的登记主机分发 `nat/server/`，在该主机执行
`flayer run server/register.conf`。两端和登记器共用本次生成的 32 字节登记密钥，
与设备身份密钥分开保管。登记器能看到映射地址及报文大小。每对节点都要使用独立的
登记实例和监听端点，妥善保管密钥。

示例中的 10 MiB 限制该服务进程双向转发的总字节数，计入探测和封装，
不含登记报文及外层 IP/UDP 头。服务进程重启会重置计数。转发额度耗尽后仍可登记。
如果 UDP 完全不通，两条路径都可能失效。

## 安装和验收

全新的**离线**节点尚无本地配置时，可用 `sh` 执行下列脚本。登记示例将
`plan=fixed` 改为 `plan=nat`。两种计划只选一种。脚本遇到已有文件会停止，
分发前请确认两个目录都已检查通过。

```sh
(
set -eC
umask 077
plan=fixed
for node in a b
do
    src="$plan/nodes/$node"
    if [ "$plan" = nat ]
    then
        for key in "$src"/rv-*.key
        do
            cat "$key" > "hosts/$node/$(basename "$key")"
        done
    fi
    cat "$src/network.local.conf" > "hosts/$node/network.local.conf"
    flayer check "hosts/$node"
done
)
```

已有配置或受管节点只通过可信渠道接收自己的 `nodes/NAME/` 内的文件。
保持目录权限 0700，文件权限 0600。按原文件名将 `rv-*.key` 和
`network.local.conf` 放在同一目录。先在安全目录备份原配置和密钥，再将片段合并到原文件。
每个对端的同一路径只保留一种 `relay`、`punch` 或 `via` 设置。保留其他路由、
DNS 和流量额度。执行 `flayer check NODE`，再在目标主机执行 `flayer doctor NODE`。

离线节点用 `flayer run NODE`，受管节点按[受管启动流程](control.zh-CN.md)
启动或重启。两个方向都通过虚拟 IP 收发流量，在收发前后分别给节点发 `SIGUSR1`，
查看 `network_path` 记录中的路径编号、`kind`、`standby` 以及 `tx_payload_bytes`
的增量。备用路径即使没有承载应用流量也会探测。

在隔离网络中停掉中间一跳，确认其他线路继续承载新流量，然后恢复中继。
已建立的 UDP 直连在登记器中断后仍可能继续工作，映射变化时可能需要重新登记。
该登记器的备用中继会同时失效。回滚时恢复两端备份，重新检查并重启。
轮换登记密钥时重新生成计划，协调三台主机一起换用新文件。所有生成物都应放在版本库外。

回环回归命令 `ctest --test-dir build -R '^overlay_relays$' --output-on-failure`
覆盖 IPv4/IPv6 报文、TCP/UDP 中继中断、登记、备用及受管授权变更。
测试使用继承的报文描述符，无需特权修改网卡。
