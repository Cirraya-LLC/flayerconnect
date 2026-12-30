# 托管网络的子网与出口授权

[English](control-routes.md) · [设备入网与组策略](control.zh-CN.md) · [网关部署](gateways.zh-CN.md)

0.6 托管网络需要同时满足三项条件，**设备允许互访、所有者批准该条路由、两端都在本机启用**。
网关还要能访问目标，并有可用的回程路径。控制端不会替主机配置系统转发、NAT 或防火墙。

下例接着[控制端教程](control.zh-CN.md)第 3 步操作。`owner` 是控制目录，
`west` 是网关，`east` 是客户端。请在对应机器上进入各自私有目录的上一级，再运行命令。
实际部署时替换设备名、地址和获准访问的局域网。沿用教程的回环环境时，
可以在不开启 TUN 的情况下完成配置检查和撤回演练。

## 1. 从 0.5 升级

1. 先检查两端成员表的剩余有效期，留出足够的升级时间。停止旧控制服务，暂停管理操作，
   完整备份私有目录，包括 SQLite 数据库、签名密钥、TLS 密钥和证书。
   备份保存在仓库外。在控制机上执行以下命令。

   ```sh
   umask 077
   backup=$(mktemp -d ./owner-0.5.XXXXXXXX) && cp -Rp owner "$backup/owner"
   ```

2. 在控制机和设备上安装 0.6 可执行文件及配套的 `share/flayer`。
   检查 `flayer version --json` 中的 `control` 和 `device_tls` 都为 `true`。
   保留已有控制目录和设备目录，无需重新运行 `init` 或 `join`。
3. 沿用原监听地址重启控制服务。回环示例在单独终端运行 `flayer control serve owner`，
   等待 `ready`。首次成功提交写事务时自动原地升级，同步请求也会触发。
   只读查询不会修改旧库，升级也不会自动新增路由授权。
4. 首次授权前先升级并重启涉及的两台设备及同步进程。0.5 客户端仍可读取没有路由条目的成员表。
   遇到新增的 `route`、`export` 条目会拒绝更新，原缓存到期后停止转发。
   同一时间只运行一个版本的控制服务。恢复旧数据库可能使版本号低于设备已接受的版本。

## 2. 在控制机上授权一个子网

```sh
flayer control list owner --json
flayer control access owner west east
flayer control routes owner --json
```

确认两台设备都为 `active` 且允许互访。如果拒绝互访，请先复核[组策略](control.zh-CN.md)。
控制端可以记录当前被策略阻止的授权。以后策略放行时，保留的授权也会生效。
单独批准路由不会放开主机互访权限。

参数顺序为 `control route OWNER GATEWAY CLIENT CIDR`，网关在前，客户端在后。
只授权业务所需的最小网段。下例的局域网可从 west 访问。

```sh
flayer control route owner west east 10.27.8.0/24 --json
flayer control routes owner
flayer control events owner --json
```

沿用教程的组策略时，应看到 `west east 10.27.8.0/24 allow group-allow`。
每次成功增删都会推进共享版本号，写入 `route` 或 `unroute` 审计事件。
之前导出的组策略草稿需重新导出并复核。控制端给 east 签发 `route west 10.27.8.0/24`，
给 west 签发 `export east 10.27.8.0/24`。其他设备收不到这两行。

- 使用边界对齐的 RFC 1918 私网、`100.64.0.0/10` 共享地址段或 IPv6 ULA 子网。
  可以只授权一台主机，使用 `/32` 或 `/128`。网络需要有同地址族的虚拟地址池。
  避开虚拟地址池、底层链路端点和控制端地址。若控制服务使用域名，需检查所有解析结果并跟踪变化。
- 每个网络最多有 128 条授权。客户端导入的子网不能互相重叠，也不能与自己导出的子网重叠。
  同一网关可以向多个客户端分别授权同一局域网。

## 3. 在两端明确启用

下面的命令只适合首次创建 `network.local.conf`。如果文件已经存在，
请合并对应配置行并保留其他设置。使用设备账户所有、权限为 0600 的普通文件，
不要使用符号链接或硬链接。CIDR 按 `control routes` 显示的规范形式填写。保留原签名文件。

在 west 上向 east 导出子网。

```sh
flayer sync west
(
  umask 077
  set -C
  printf '%s\n' 'export east 10.27.8.0/24' > west/network.local.conf
)
flayer check west
flayer status west --json
flayer network show west --json
```

在 east 上通过 west 导入子网。

```sh
flayer sync east
(
  umask 077
  set -C
  printf '%s\n' 'route west 10.27.8.0/24' > east/network.local.conf
)
flayer check east
flayer status east --json
flayer network show east --json
flayer network route east 10.27.8.10
```

检查两端缓存都在有效期内，且版本号至少达到本次授权版本。
在两端 `network show` 的 `routes` 中找出对应条目。
west 应显示 `export=true`，east 应显示 `export=false`。下表三项在两端都应为真。

| 字段 | 为真时的含义 |
| --- | --- |
| `requested` | 当前节点已在本机配置文件中启用。 |
| `granted` | 签名缓存已授权对应的设备、方向和前缀。 |
| `effective` | 前两项已满足，且本机策略允许使用通往该设备的路径。 |

查表应显示 `peer=west`。这些检查只读取本地文件，不发送测试包，也不读取运行中进程的状态。

### 可选的公网出口

启用出口后，私网子网仍要单独授权。客户端每个地址族只能使用一个出口，
也不能同时为别人提供同一地址族的出口。使用双栈出口时，在控制机上分别授权两个地址族。

```sh
flayer control route owner west east 0.0.0.0/0
flayer control route owner west east ::/0
```

按实际授权范围只选下表中的一行，将两端对应的指令分别加入本机配置。

| 所有者授权 | `east/network.local.conf` | `west/network.local.conf` |
| --- | --- | --- |
| `0.0.0.0/0` | `exit west ipv4` | `serve-exit east ipv4` |
| `::/0` | `exit west ipv6` | `serve-exit east ipv6` |
| 双栈 | `exit west both` | `serve-exit east both` |

两端重新执行 `sync` 和 `check`。Linux 自动出口按客户端虚拟源地址选路，保留系统原有的默认路由。
macOS 客户端需要配置 `external-routes`，由管理员维护相关系统路由。
启用该选项后，导入的子网路由也由管理员维护。启动前请阅读[网关部署](gateways.zh-CN.md)。

## 4. 启动并验证转发

跨机部署时，先在 west 上准备系统转发、回程路由或 NAT，并用防火墙限制访问范围。
修改本机配置后需要重启对应节点。设备账户有接口管理权限时，
在网关运行 `flayer up west`，在客户端运行 `flayer up east`。
分离权限时，由设备目录所有者运行 `flayer sync NODE --watch`，
另由具备网络权限的账户运行原生进程 `flayer run NODE`。

等待两端出现 `path-up`。在 Linux 客户端查询内核路由，查询本身不向目标发包。
把下面的源地址换成 east 实际分配到的虚拟地址。

```sh
ip route get 10.27.8.10 from 100.80.0.1
```

确认选中了预期的 TUN 接口，再访问获准使用的局域网服务。验证公网出口时，
将测试程序绑定到虚拟源地址，在自己管理的目标端核对实际来源。仅凭查表成功无法确认连通性。

## 5. 撤回并确认

在控制机上按原参数精确撤回。下面两条注释中的出口撤回命令，仅对已授权的地址族执行。

```sh
flayer control route owner west east 10.27.8.0/24 --remove
# flayer control route owner west east 0.0.0.0/0 --remove
# flayer control route owner west east ::/0 --remove
flayer control routes owner --json
flayer control events owner --json
```

在两台设备上分别运行 `flayer sync west` 和 `flayer sync east`。
用 `flayer status NODE --json` 确认已同步新版本。若仍保留本机配置行，
`flayer network show NODE --json` 中该前缀应显示 `requested=true`、`granted=false`、
`effective=false`。此时 `flayer network route east 10.27.8.10`
应当失败。向两端原生进程发送 `SIGUSR1`，通过[监控指标](metrics.zh-CN.md)检查实际应用版本。
离线设备可能继续使用尚未到期的旧成员表。需要立即阻断时，同时在可控主机上设置防火墙规则。

撤回后，客户端可以继续保留本机请求的系统路由并丢弃不再获准的流量。
如需彻底移除，在两端删掉对应的本机配置行并重启，复核由外部维护的路由。
先确认路由消失后系统会把流量发往哪里。

## 故障排查

| 现象 | 处理方法 |
| --- | --- |
| `deny blocked` 或 `deny group-deny` | 检查 `control access owner west east`。手工阻断或命中拒绝组会暂停授权。`control allow owner west east` 只解除手工阻断。恢复前检查仍保留的路由授权。 |
| 更换设备后授权消失 | 撤销任意一端的设备身份会删除相关授权。即使复用设备名，也须先验证新身份再重新授权。 |
| 已批准但查不到路由 | 核对两端名称、方向、规范 CIDR、地址族及本机配置，检查签名版本、有效期、时钟和同步错误。 |
| 查表成功但业务不通 | 检查原生进程版本、路径健康、接口及路由冲突、源地址选择、系统转发、防火墙和回程。修改本机配置后重启。 |
| 旧客户端拒绝签名更新 | 同时升级可执行文件及配套资源，再同步。保留 `membership.signed` 和 `.membership-state`，维持防回退保护。 |
