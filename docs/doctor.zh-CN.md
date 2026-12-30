# 启动前检查运行环境

[English](doctor.md) · 简体中文

请用将来运行服务的账号执行 `doctor`，并使用相同的网络命名空间和文件描述符
上限。命令内置在原生程序中，无需 Python。

```sh
flayer doctor
flayer doctor entry.conf
flayer doctor --json ./client-bundle
```

不指定配置时，命令检查本机地址、打开文件数上限、AES-256-GCM 可用性，
以及构建时是否启用了 BPF 和 HTTPS。指定配置文件或含有 `flayer.local.conf`
的目录后，命令会检查具体角色，只报告与这份配置有关的可选功能。

[虚拟网络](overlay.zh-CN.md)传入整个节点目录。程序校验所有生效的对端密钥和许可，检查
底层绑定地址，并提示本机已经分配的虚拟地址。`tun_interface` 表示接口名不适用当前平台。
`fd_network` 表示现有文件描述符上限无法容纳 TUN 与监听套接字。`fd_network_capacity`
提示同时建立所有已配置的 TCP 连接会超出上限。两项估算仅为下界。
`tun_permissions` 提醒用户，接口创建、
路由冲突和运行权限要在启动时验证。预检不创建测试接口。

[网关](gateways.zh-CN.md)出现 `route_inactive` 时，对比两端的 `network show NODE --json`，
检查本机申请是否获得有效授权。`gateway_forwarding` 提醒检查转发和回程，`external_routes`
提醒检查自管路由。`exit_source` 提醒 Linux 应用使用虚拟源地址，`exit_platform` 表示当前平台
的出口客户端需要自管路由。`network_dns` 只确认配置，启动后还要验证两种协议。估算文件描述符时
会计入两个监听套接字和最多 32 个 TCP 客户端。

## 看懂结果

退出码 **0** 表示没有发现错误，允许存在警告。**1** 表示检查失败。
**2** 表示命令参数有误。JSON 输出包含 `schema_version`（当前为 1）、
`ok`、`role`、`fd_limit` 和 `checks`。尚未加载配置时，角色为 null。
打开文件数软上限为无限制或无法读取时，`fd_limit` 为 null。

每项检查都包含固定的 `code`、级别 `level`（`ok`、`warning` 或 `error`）
和简短说明 `message`。自动化脚本应判断代码和级别。下面这条警告表示
仍有可用的本地候选线路，部分备用能力可能受影响。

```json
{"level":"warning","code":"partial_paths","message":"Some eligible local addresses or devices are absent. Check flayer ips and fallback coverage."}
```

| 代码 | 排查方法 |
| --- | --- |
| `config_file`、`config_invalid` | 检查配置文件或目录。如果需要详细的解析错误，请在私密终端运行 `flayer check CONFIG`。 |
| `endpoint_credentials` | 检查预共享密钥或本机设备私钥及对端公钥，核对文件权限、许可 ID、到期时间和已接受版本。 |
| `peer_revoked` | 配置主动撤销了对端。此状态可以通过 `check`，`doctor` 会报告当前无法转发。恢复可信公钥后需重新握手。 |
| `no_eligible_paths` | 检查地址池、固定线路、签名许可、规划出的路径和入口各条规则允许的线路。有效的全部撤销许可可通过 `flayer check`，同时禁止所有线路转发。 |
| `local_address_missing`、`no_local_paths` | 用 `flayer ips` 核对本地监听地址、连接目标时的源地址和各线路的绑定地址。中继对端和出口目标无需配置到本机。 |
| `partial_paths`、`rule_paths_unavailable` | 部分候选线路缺少本地地址或设备，或某些入口规则没有可用的本地候选线路，其他规则仍有候选线路。 |
| `fd_listeners`、`fd_capacity` | 缩小映射端口范围、调低 `max-flows`，或提高服务的文件描述符软上限。 |
| `direct_plaintext`、`authenticated_plaintext` | 固定转发不额外加密。隧道使用 `cipher none` 时仍会认证，载荷可读。请确认应用层的保护措施。 |
| `aes256gcm_unavailable`、`bpf_unavailable`、`xdp_address` | 检查加密算法、构建选项和 XDP 网卡。缺少必需的能力会报错，允许自动回退时会警告。 |
| `pool_expired`、`pool_https_unavailable`、`pool_ca_missing` | 更新已过期的签名线路池，或检查后续 HTTPS 更新所需的构建选项和本地 CA 文件。 |

## 检查边界

- 使用可信的本地配置及其引用的文件。两种输出都省略主机名、接口名、
  地址、文件路径、密钥材料和原始异常内容。命令只读取本地状态，不安装
  许可、不更新签名线路池、不改变流量包计数。与 `flayer check` 一样，
  校验已有流量包文件需要读写权限。
- 命令不会绑定端口、解析域名、连接对端、下载更新、执行外部命令或挂载
  内核程序。它无法确认端口是否空闲、运行权限是否充足、驱动是否支持、
  TLS 证书是否可信或端到端线路是否可达。
- 地址检查依据当前已启用的网卡及其地址。通配地址无需精确匹配。
  部分系统允许绑定未在清单中列出的本地别名。带作用域的 IPv6 地址和
  IPv6 链路本地地址需另行核实。线路检查只评估本地候选范围，实际选路
  还受运营商策略、来源匹配、节点发现、流量额度和实时探测影响。
- 固定转发中，每条展开后的 TCP 或 UDP 映射需要一个监听套接字。每个活动
  TCP 流另需两个套接字，每个 UDP 会话另需一个。只要有 TCP 映射，峰值
  估算就按全是 TCP 流计算。此下限不包含继承的描述符、事件循环和重载
  期间的临时套接字，请额外预留空间。
