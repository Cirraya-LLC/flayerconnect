# 设备身份与会话密钥

[English](device.md) · 简体中文 · [隧道协议](protocol.zh-CN.md) · [监控指标](metrics.zh-CN.md)

入口和出口分别持有自己的设备私钥，固定对方的公钥。双方自动协商和轮换业务密钥。
一对身份可共用多条线路和多个编号服务。独立隧道应分别生成密钥。设备身份只认证
隧道两端，应用仍需鉴别用户并控制各项业务的访问权限。

[自托管设备网络](control.zh-CN.md)在每个网络中为每台主机独立生成一份身份，
由签名成员表分发各对端公钥。每对设备分别协商会话密钥。本页说明独立隧道的配对操作。

**两端都需要启用设备模式的 0.3 或更新版本。** 用 `flayer version --json` 核对
`device_tls` 为 `true`。默认的命令行构建需要 OpenSSL 3.0 或更高版本。
`-DFLAYER_DEVICE_TLS=OFF` 可保留预共享密钥（PSK）转发及离线设备密钥生成，
会拒绝启动设备模式配置。独立 C 选路库无需链接 OpenSSL。

## 在本机试用

在 `127.0.0.1:8080` 准备一个 TCP 服务。将 `flayer` 放入 PATH，在私有工作目录中执行以下命令。
程序会新建 `nodes`，同名目录已存在时会拒绝覆盖。

```sh
umask 077
cat > pair.conf <<'EOF'
protocol tcp
auth device
rekey-seconds 30
service 1 127.0.0.1:18080 127.0.0.1:8080
rule 1 127.0.0.1/32 best all
path 1 local 127.0.0.1:0 127.0.0.1:24001
EOF
flayer pair pair.conf nodes
flayer check nodes/entry
flayer check nodes/exit
flayer device-id nodes/entry
flayer device-id nodes/exit
```

最后两行输出的配对 ID 应一致。两个终端分别运行 `flayer run nodes/exit` 和
`flayer run nodes/entry`。等两端都显示 `path-up id=1`，访问 `127.0.0.1:18080`。
保持一条连接跨过第 30 秒。向任一端点进程发送 `SIGUSR1`，查看 `session_keys` 行是否从
`generation=1 rotations=0` 变成 `generation=2 rotations=1`。端点进程重启后，应用需要重新建立连接。

也可运行 `flayer gui`，在「密钥管理」选择「设备身份 · TLS 1.3」。在 `flayer menu` 中，
主菜单按 `8`，再选 `3` 在本机试用或 `4` 分两台机器部署。两种界面共用保存目录。
按默认选项仍会创建 PSK 隧道。

## 分开部署

`pair` 在一台受信任的机器上生成两份独立私钥。通过保密且能验证来源的渠道，
**每台主机只接收对应的子目录**，其中包含 `flayer.local.conf` 与本端的 `device.key`。
目录使用 0700，文件使用 0600。中继不需要任一端的私钥。

如果私钥不应离开各自的机器，先准备两份其余参数已经匹配的端点配置，然后在
**每台主机自己的私有配置目录**里执行以下命令。

```sh
umask 077
flayer device-keygen device.key
flayer device-public device.key
```

第一条命令只新建文件。两条命令都打印本机公钥，由 64 位小写十六进制字符组成。
通过可信的独立渠道核对完整公钥。在两侧配置里删除 `key-file`，加入下面三行，
将 `PEER_PUBLIC_KEY` 换成**对端**的公钥。

```text
device-key device.key
peer-key PEER_PUBLIC_KEY
rekey-seconds 3600
```

相对路径按配置所在目录解析。分别运行 `flayer check`，再核对两端 `device-id` 相同。
签发路径许可时，将这个 ID 作为 `flayer grant` 的服务参数。它是对 ASCII 字节
`FLPAIR01`、入口公钥原始字节、出口公钥原始字节依次拼接后计算的 BLAKE2b-128
摘要，按小写十六进制显示。重启和会话换钥不改变 ID。换成另一对设备时，为新配对单独签发许可。
设备模式在配置文件名后附加 `.permit-state.配对ID`，按配对独立记录已接受版本。保留原有记录，
即使换回原设备也不能退回旧许可。预共享模式继续使用原来的 `.permit-state`。

## 首次签发路径许可

`flayer pair` 默认不配置路径许可。要在上面的本机示例中启用许可，先停止两端，
在原来的私有工作目录中执行一次以下命令。第 1 版许可只允许路径 1，有效期一小时。

```sh
(
  set -e
  umask 077
  issuer=$(flayer signer issuer.key)
  pair_id=$(flayer device-id nodes/entry)
  test "$pair_id" = "$(flayer device-id nodes/exit)"
  expires=$(($(date +%s) + 3600))
  flayer grant issuer.key "$pair_id" 1 "$expires" 1 > path.permit
  for node in nodes/entry nodes/exit; do
    cp path.permit "$node/path.permit"
    printf '\npermit %s path.permit\n' "$issuer" >> "$node/flayer.local.conf"
    flayer check "$node"
  done
)
```

新增 `permit` 行后需要重新启动两端。分机部署时，将 `issuer.key` 保留在受信的签发机上。
每个端点只需拿到核对过的签发者公钥和该配对的签名许可。在各自的配置中加入
`permit 签发者公钥 path.permit`，通过 `flayer check` 检查后再启动。

- 只修改原配对的可用路径时，将两侧的许可文件分别原子替换为更高版本的签名许可。
  独立进程用 `SIGHUP`，后台服务用
  [`flayer service reload-permit 名称`](service.zh-CN.md)。核对回执中的版本和掩码。
- 同一签发者下更换对端公钥时，先从候选配置计算 `device-id`，为新配对签发并放好许可，
  再按下文的方法重载配置。配对未变时，普通配置重载保留原有许可。
- 已加入许可或撤销对端的配置请用命名节点或后台服务管理。控制台的已保存隧道编辑器
  要求两端配对一致，且目录中只保留当前模式使用的密钥文件。

## 用于保护网关和签名节点池

还可以把 `auth device` 和可选的 `rekey-seconds` 写入以下两类清单。已部署的 PSK 配置不会自动切换。

- [`flayer protect`](protect.zh-CN.md) 将两个常驻进程配成一对，每组网关再独立配对。双网关方案共三对、六把不同的私钥。每对核对各自的配对 ID，各层独立轮换。
- [`flayer pool init`](pool.zh-CN.md) 在发布者私有目录中保管两把设备私钥，按端各写一把。换池和续期保留原有身份。只通过可信渠道交付客户自己的入口包。不同客户使用独立部署。对外只发布 `public/latest.pool`。签名验证的是拓扑更新，初始配置包来源和设备信任仍由管理员核实。

## 撤销和更换对端

1. 在仍然受控的端点，将同目录私有配置副本中的 `peer-key` 行改为 `peer-key revoked`。
   用 `flayer check` 检查副本。
2. [后台服务](service.zh-CN.md)用 `flayer service reload 名称 --from 副本路径` 应用更改，
   同步更新已保存的配置。执行 `flayer service metrics 名称`，确认 `session_keys.state` 为 `revoked`。
   独立的 `flayer run` 进程则先原子替换正式文件，发 `SIGUSR2` 后确认输出 `reloaded`，
   再发 `SIGUSR1` 核对 `state=revoked`。无法确认撤销时，请先停用该端点。
3. 撤销生效时，本机清除会话密钥、正在进行的握手、连接和映射。
   本机设备文件已经丢失时也能以撤销状态启动。仅刷新路径许可无法恢复已撤销的对端。
4. 恢复时填入核对过的公钥并再次重载。端点会用新的进程标识重新握手。
   设备丢失时应在可信主机上生成新私钥，更新所有受影响对端。
   更换本机私钥、模式、算法或轮换间隔时需要重启。

撤销只在修改配置的端点生效。其他副本以及部署端的备份需要分别处置。节点池订阅
更新线路，不下发设备信任决定。PSK 泄漏时应在两端更换。单独轮换会话密钥无法
解决主机已被控制的问题。

## 轮换时发生什么

- 入口发起全新的 TLS 1.3 双向握手。双方使用预先固定的 Ed25519 公钥和临时 X25519
  密钥，关闭票据、会话恢复和早期数据。通过
  [TLS exporter](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5)
  获得 32 字节业务密钥。TLS 用于握手，业务继续按选定算法和 FlayerConnect 记录格式
  传输。设备模式拒绝 `cipher none`。
- `rekey-seconds` 取两侧设置中较短的一个，范围为 5 到 86400 秒，默认 3600。
  入口成功验证使用新密钥的出口记录后，才确认出口已完成握手。正常轮换保留业务套接字、
  去重窗口、线路状态和额度计数。对于同一个对端进程，接收侧最多再保留上一把密钥 3 秒，
  供在途报文使用。
- 单次握手最长 10 秒，丢失时在获准的线路上退避重试。计划换钥时间到了仍未成功时，
  旧密钥最多再工作 30 秒。到期即停止交付，清理旧流。重新握手成功后可接收新的业务。
  线路中断期间仍可能丢包或断开连接。
- 会话密钥和临时密钥只在进程内存中使用。在临时秘密已清除、端点运行时未失陷的前提下，
  事后单独得到设备签名私钥，不应足以解开历史会话。这一集成尚未经过独立安全审计。
  请保护内存转储、交换空间和备份。网络地址、报文大小、时序和握手元数据仍可观察。
  应用两侧的连接需要应用自身的 TLS 等保护。

## 升级和复测

先保留已有 `key-file`，逐端升级可执行文件。PSK 使用原有数据格式。准备好设备密钥、
配对公钥和新许可后，再安排两端一起切换。设备端不会降级尝试 PSK。回退时先停止两端，
恢复相互匹配的 PSK 配置与许可状态，再启动旧版。

```sh
ctest --test-dir build -R '^(device_.*|session_keys)$' --output-on-failure
python3 -B tests/device_sessions.py build/flayer expiry
python3 -B tests/device_bench.py build/flayer --protocol tcp --rotations 2
python3 -B tests/device_bench.py build/flayer --protocol udp --rotations 2
python3 -B tests/duplex.py build/flayer --mode duplicate --device
```

有 0.2 的可信本机程序时，用 `python3 -B tests/upgrade.py 旧程序 build/flayer --signed-pool --device`
检查混合版本、签名池和旧固定中继。`idle` 在 30 秒空闲探测间隔内验证无人发包时的主动换钥。
`expiry` 会在本机阻断约 35 秒的换钥流量，覆盖 TCP 走 TCP、TCP 走 UDP、UDP 走 UDP，
并检查旧密钥过期后重建 TCP 承载。基准记录从启动进程到两端探测可用的耗时、
轮换期间的业务往返和握手字节数，只反映本机实验条件，不设性能达标线。装有
[可选 HTTP/3 测试依赖](transport.zh-CN.md)时，给 `tests/quic_http3.py` 增加
`--device` 可验证同一条 QUIC 连接跨中继切换和密钥轮换。
