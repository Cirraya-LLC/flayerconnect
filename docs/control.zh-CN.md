# 自托管设备网络

[English](control.md) · [中文首页](../README.zh-CN.md) · [离线主机组网](overlay.zh-CN.md) · [监控指标](metrics.zh-CN.md)

网络所有者可逐台邀请、审批或撤销设备。管理员在控制端本机管理权限，节点定期拉取签名成员表，
在有效期内独立选路和传输。业务报文直接在设备之间传递。已有的 `network init` 离线网络可以继续使用。

**新网络默认拒绝设备互访。** 审批决定谁可以加入，组策略决定哪些设备可以双向通信。
授权粒度是整台主机。先用防火墙保护虚拟地址上的服务，尤其是监听所有地址的服务。
组织名用于区分本地登记簿。单个控制目录管理一个独立网络，管理权属于保管该目录的系统账户。
当前没有用户登录、管理员分权、端口级组策略或跨组织委托。

## 本机试用

安装完整的 `flayer` 和 `share/flayer`，把安装目录的 `bin` 加入 `PATH`。
`flayer version --json` 中的 `control` 和 `device_tls` 都应为 `true`。
管理命令使用 Python 3.10+ 标准库的 `ssl`、`sqlite3` 等模块，要求 TLS 1.3。
`-DFLAYER_HTTPS=OFF` 只关闭签名节点池的 HTTPS 下载，控制端仍要求 HTTPS。
`-DFLAYER_DEVICE_TLS=OFF` 会关闭托管网络。

以下步骤只使用本机回环，无需管理员权限或虚拟网卡。两个终端使用同一个新的私有工作目录，
目录权限设为 0700，放在仓库外。若更换端口，初始化时就写入新的 URL。

### 1. 启动控制端

在第一个终端运行以下命令。看到 `ready` 后保留该进程。

```sh
umask 077
flayer version --json
flayer control init owner --organization studio --url https://127.0.0.1:44443 \
  --ipv4 100.80.0.0/24 --ipv6 fd42:1234::/64 --lease 3600
flayer control serve owner
```

`init` 创建专用签名密钥、独立的 HTTPS 自签证书和 SQLite 登记簿。`serve` 默认只监听回环，
只接受设备的加入和同步请求。审批与策略操作始终通过控制端本地命令完成。

### 2. 邀请并核对身份

在第二个终端中创建一次性邀请。第一台设备需要审批。

```sh
umask 077
flayer control invite owner east 127.0.0.1:21000 east.invite --slot 1
flayer join east.invite east
flayer status east
flayer control show owner east
```

`east` 此时应为 `pending`。比对 `status` 的 `public` 和控制端 `show` 的 `key`。
跨机部署时，请通过独立可信渠道从设备侧取得公钥，确认设备归属后才批准。
下例直接读取同机演示目录。第二台设备使用 `--auto` 预批准，谁先持有并兑换邀请，谁就取得该设备身份。
只在能够安全交付邀请时使用此选项。

```sh
east_key=$(flayer device-public east/device.key)
flayer control approve owner east --key "$east_key"
flayer sync east
flayer control invite owner west 127.0.0.1:22000 west.invite --slot 2 --auto
flayer join - west < west.invite
flayer sync east
flayer control access owner east west
flayer control list owner --json
```

`east` 和 `west` 应当都是 `active`，虚拟 IPv4 分别为 `100.80.0.1` 和 `100.80.0.2`。
`access` 此时应显示 `deny default-deny`。`active` 说明本机持有有效成员表，设备可以处于离线状态。

### 3. 预览并发布组策略

导出当前版本，保留网络编号、组织、格式和版本号。下面只放行运维组和存储组之间的流量。

```sh
flayer control policy owner --json > policy.json
python3 - <<'PY'
import json
from pathlib import Path

path = Path("policy.json")
policy = json.loads(path.read_text())
policy["groups"] = {"operators": ["east"], "storage": ["west"]}
policy["allow"] = [["operators", "storage"]]
path.write_text(json.dumps(policy, indent=2) + "\n")
PY
flayer control policy owner policy.json
flayer control policy owner policy.json --apply
flayer control access owner west east
flayer sync east
flayer sync west
flayer check east
flayer network show east --json
flayer network route east 100.80.0.2
flayer network route west fd42:1234::1
```

预览应只新增 `east west` 一对。确认差异后运行带 `--apply` 的命令，`access` 将显示
`allow group-allow operators storage`。预览和发布读取同一份文件。如果其他操作已更改版本，
请重新导出并复核。文件需为本人所有的 0600 普通文件。`network route` 检查签名缓存中的授权，
实际连通性还取决于接口、握手、可用路径和防火墙。

### 4. 验证紧急阻断和撤销

下面的最后一步会撤销演示用的 `west`。若要先在两台机器上试用，请留待最后执行。

```sh
flayer control block owner east west
flayer control access owner east west
flayer sync east
flayer sync west
flayer control allow owner east west
flayer control mode owner east adaptive
flayer sync east
flayer sync west
flayer control revoke owner west
flayer sync east
flayer sync west
flayer status west --json
flayer control events owner --json
```

第一次 `access` 应显示 `deny blocked`。`allow` 清除本次手工阻断，随后按组策略判断。
最后 `west` 应为 `revoked`，`east` 不再接受它的设备密钥。按 Ctrl+C 停止演示控制端，
妥善处理临时目录和邀请。请勿将真实凭据或日志提交到 Git。

## 在不同主机上运行

1. 初始化时改用所有设备都能到达的 `https://HOST:PORT`。端口必须显式指定。
   在控制机上用 `flayer control serve OWNER --bind IP` 绑定本机的具体单播地址。
   URL 可以使用域名，DNS 和防火墙由部署者配置。请直接连接该控制端，客户端固定证书并拒绝跳转。
2. 邀请时使用设备已有、可相互到达的底层地址。示例中的回环地址仅供单机使用。
   每台设备通过私密且经过认证的渠道单独接收自己的邀请，执行 `flayer join INVITATION NODE`。
   保留控制目录和签名私钥在控制机上。加入时设备私钥在本机创建，控制端只收到公钥和同步凭据。
3. 在控制端审批、配置权限，在各设备上运行 `flayer sync NODE`、`flayer check NODE` 和
   `flayer doctor NODE`。确认虚拟地址不与其他网络重叠、底层端口可用、系统防火墙规则符合预期。
4. 同一账户已具备接口管理权限时可用 `flayer up NODE`。它先同步，再用原生进程启动网络，
   附带一个后台同步进程。停止原生进程后，附带进程也会退出。
   如需分离权限，建议以节点目录所有者执行 `flayer sync NODE --watch`，
   给受信的原生 `flayer run NODE` 所需的网络管理权限。不要用其他账户直接运行 `up`，
   不要给 Python 解释器或图形控制台授予系统网络管理权限。
5. Linux 需要 `/dev/net/tun` 和目标命名空间中的 `CAP_NET_ADMIN`。macOS 提供 utun 实现，
   仍待特权实机验证。[接口与路由说明](overlay.zh-CN.md)列出系统要求。
   `ready` 只表示本机启动。两端出现 `path-up` 后，用实际服务或对端虚拟地址验证双向连通性。

### 参数与限制

| 参数 | 含义 |
| --- | --- |
| `init --organization NAME` | 组织标签默认 `local`。各网络由随机网络编号、签名公钥和独立登记簿隔离。 |
| `--ipv4 CIDR`、`--ipv6 CIDR` | IPv4 私网或共享地址、IPv6 ULA。最长前缀为 /30 和 /126。两项都省略时仅使用 `100.80.0.0/24`。只装 /32 和 /128 主机路由。 |
| `--transport udp\|tcp`、`--mtu N` | 默认 UDP 和 1280。MTU 范围 1280–1500。每个网络共用一套传输和地址设置。 |
| `--access deny\|allow` | 默认 `deny`。显式 `allow` 让所有活跃设备之间默认互通，包括之后加入的设备。 |
| `--mode MODE` | 新设备的默认出站策略为 `best`。单台设备用 `control mode OWNER NAME MODE` 修改。支持 `auto`、`game`、`bandwidth`、`stable`、`cost`、`economy`、`best`、`duplicate`、`adaptive`、`stripe`。 |
| `invite --ttl N` | 邀请有效 1–86400 秒，默认 600。只可兑换一次，过期不影响已兑换的申请。 |
| `--slot N` | 稳定地址偏移量 1–254，受地址池限制。省略时分配首个空槽。最多保留 32 个设备名，包括已发布后撤销的名称。 |
| `--link IP:BASE` | 在主地址后按顺序增加线路，每台共 1–32 条，同一位置的 IP 族一致。IPv6 使用 `[IP]:BASE`。 |
| `init --lease N` | 一份成员授权有效 5–86400 秒，默认 3600。保持控制端和设备时钟准确。 |
| `sync --watch`、`up --interval N` | 有效授权下默认间隔为租期的四分之一，取整并限制在 1–5 秒。等待审批时为 1 秒。`--interval` 可指定固定间隔 1–3600 秒，给租约续期、故障重试留足时间。 |

监听端口等于本机线路的 `BASE + 对端槽号 − 1`。UDP 双方都监听，TCP 按大小写敏感的名字顺序，
较小的一方主动连接。示例使用 UDP 时，east 监听 21001，west 监听 22000。
预留所需端口，限制底层入口来源。默认使用直连。可用[中继计划](relay-plan.zh-CN.md)启用 UDP 登记或固定多跳。
访问子网和使用出口需要同时满足[所有者授权](control-routes.zh-CN.md)和[两端的本机计划](gateways.zh-CN.md)。
内部 DNS 单独在本机启用。

## 权限与运维

- 设备、组和组织名使用 1–40 个 ASCII 字母、数字、下划线或连字符。设备名和组名在各自范围内忽略大小写判重。
  最多 32 个组。成员必须是已发布过的设备名，可以属于多个组。同组互通写成 `[["team","team"]]`。
  规则对称，同一组对不能同时写入 `allow` 和 `deny`。
- 顺序为非活跃设备、手工阻断、组拒绝、组允许、默认规则。`control access OWNER A B` 解释某一对，
  `control show OWNER NAME --json` 给出有效对端、组和手工阻断。策略预览只列出当前活跃设备之间的变化。
  即使权限拒绝，为保留主机路由，其他成员仍能看到已发布设备的名字、地址和底层线路。
- `control revoke OWNER NAME` 也能取消邀请或待审批申请。替换已发布的设备时，先撤销并确认其他节点完成同步，
  再使用原名称、底层地址和槽位重新邀请，设备端选择新目录。替代设备继承该名称的组、阻断和选路设置。
  未发布过的过期或已撤销邀请可由下一次邀请回收。已经发布的槽位保留，避免旧地址被其他设备占用。
- `control events OWNER --json` 保存最近 256 条管理事件。`last_seen` 是抽样同步时间，
  `reported_revision` 是客户端最近上报的缓存版本。两者都不能证明原生进程已应用权限。
  发送 `SIGUSR1` 后用 [`flayer metrics`](metrics.zh-CN.md) 检查实际版本、已见版本、到期时间和更新错误。
- 原生进程每 500 毫秒检查签名成员文件，也可用 `SIGUSR2` 触发。新增设备的端口或路由冲突时，
  已核实的撤销先执行，未受影响的设备对保留原租约并自动重试。Linux 会撤回本次已确认添加的路由。
  macOS 若在路由写入中途出现并发冲突，可能需要按诊断提示重启节点。
- 在线撤销在各端收到并核实更新后生效。断联时可使用本机有效缓存，到期后停发并丢弃收到的业务流量，
  保留已安装的主机路由。重新获取有效租约可恢复传输。进程退出后系统原有路由重新决定流量去向。
  立即隔离丢失的设备时，还应在可控主机或防火墙上执行阻断。
- 保护 `device.key`、`trust.local.conf`、`client.json`、`membership.signed` 和 `.membership-state`。
  两份签名记录不一致会阻止新进程启动，保留目录并先尝试 `sync`。入网响应丢失时也先用原目录同步。
  恢复过时备份或同时删除两份状态会破坏防回退保证。不要复制设备目录给另一台设备。
- 控制端需要在线持有签名密钥。HTTPS 证书有效期约两年，暂不支持自动换证、签名根轮换或多控制端高可用。
  停服后整体备份控制目录，保持数据库、密钥和证书一致。在证书到期前安排重新部署与入网。
  现有离线网络保持原配置。迁入托管网络需要独立注册，新旧网络使用互不重叠的地址和端口。
