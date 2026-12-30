# 单节点后台运行

[English](service.md) · 简体中文 · [离线预检](doctor.zh-CN.md) · [运行指南](guide.zh-CN.md)

`flayer service` 把一份配置注册到当前用户的系统服务管理器。管理器直接运行安装好的
`flayer run CONFIG`。可以关闭启动时的终端，换一个终端用同一账号继续管理。
管理命令需要 Python 3.10 或更新版本。图形控制台和终端菜单仍各自只管理自己启动的进程。

此命令管理单个配置文件。虚拟网络使用节点目录，请按[节点启动流程](overlay.zh-CN.md)
分配接口权限。托管网络另需[同步进程](control.zh-CN.md)。使用子网或出口前请检查
[网关权限与退回步骤](gateways.zh-CN.md)。用户服务不会授予额外的网络权限。

## 注册并启动

选用路径固定的程序和可信配置文件。也可以传入含 `flayer.local.conf` 的单个节点目录。
如果手里有一整对端点或一组网关，只选准备在本机运行的那个目录。先停掉占用相同端口的
前台实例。下面的 `office` 是本机注册名。

```sh
node="$HOME/Flayer nodes/entry"
flayer service check "$node"
flayer service install office "$node"
flayer service start office
flayer service status office --json
flayer service enable office
```

- 名称长 1–48 个字符，限小写英文字母、数字、下划线和短横线，以字母或数字开头。
  避免在名称里写入敏感信息。
- 配置用当前账号拥有的普通文件，权限设为 600，最大 1 MiB，不用链接。建议把它放进
  权限为 700 的私有目录。[服务记录目录](#系统条件与文件位置)及其子目录专门存放各个
  注册项的日志和副本，请将节点配置放在该目录以外。引用的文件也需保护。
  程序和上级目录应归当前账号或 root 所有，
  不允许同组或其他用户写入。确保 PATH 和 HOME 可信，无需 sudo。
- `check` 调用原生配置检查，不访问服务管理器，不验证端口能否绑定或对端能否访问。
  更详细的本机检查可用 `flayer doctor "$node"`。
- `install` 注册后保持停止。加 `--autostart` 同时开启下次用户会话自启，
  加 `--no-restart` 关闭异常退出后的自动重试。重复相同的安装命令不影响运行中的节点。
  同名配置或选项冲突时拒绝覆盖。更改程序路径、配置路径或重试策略时，先注销，再注册并启动。
- `start` 新建进程时等到程序输出新的 `ready`。还要用实际业务验证可用性，
  进程运行中仍可能没有可用线路。

## 在线更改配置

建议先在**原配置旁边单独准备候选文件**，归属和权限保持一致。正式配置的路径保持固定，
相对密钥路径和已保存的许可版本才能继续对应原来的文件。

```sh
flayer service reload office --from "$node/next.conf"
flayer service status office
```

程序先检查候选文件，原子替换正式配置后，在正式路径上再检查一次。随后由管理器向
这项服务发送 SIGUSR2，等待 `reloaded` 或 `reload-rejected`，并核对进程号。
即使检查通过，端口也可能被占用。明确拒绝后恢复上次接受的配置，候选文件原样保留。
如果替换前正式文件和上次保存的不一致，`--from` 会拒绝覆盖。

已直接编辑正式文件时用 `flayer service reload office`。直接编辑的内容被拒绝时，
先在私有服务目录另存为 `office.rejected-*`，再恢复上次接受的文件。恢复前会比较内容，
发现期间有其他编辑就停止覆盖。每份配置只安排一个写入方。其他编辑器、额外信号、
自动重启、管理命令中断或磁盘错误仍可能造成进程和磁盘状态不一致。
注册时保存初始配置。此命令收到启动、重启或重载的成功回执后，会再次读取正式文件，
确认与检查时的内容一致才更新副本。若内容已改变，命令会报错，同时保留新编辑和之前的副本。
运行中的进程可能已经采用新编辑，请先核对正式文件和进程状态，再重试。这里只处理这份配置。
密钥、许可、版本记录、流量包、远端节点和已有连接需要分别处理。

回执最多等 5 秒，最多读取 1 MiB 新日志。发送信号超时、未收到回执或无法核对进程号时，
节点可能已经采用候选配置。自动重启的进程在信号发出前就可能读到新文件。
命令会报错，正式文件和上次确认的副本都留在原处。
检查状态、私有日志和正式文件，再实测一次业务请求。若要确认当前正式文件，核对后执行
`flayer service reload office`，不带 `--from`。若要退回副本，先停机再
[恢复配置](#停机后恢复配置)。停机会断开原连接。

## 更新签名路径许可

新配对的设备请先[签发并安装首份许可](device.zh-CN.md#首次签发路径许可)，再启动两端。

对已配置 `permit` 且正在运行的 `entry` 或 `exit` 分别执行以下操作。保持节点配置不变，
将引用的许可文件原子替换为该端点的新签名许可。新许可必须仍在有效期内，且**版本号更高**。

```sh
flayer service reload-permit office
```

回执 `permit revision=42 mask=0` 表示端点已接受第 42 版许可，撤回全部路径。
非零的 `mask` 指定允许使用的路径，实际转发还受本机规则、流量额度和路径健康状况限制。
恢复访问时，再发布更高版本的授权并执行同一命令。运行中的节点会拒绝重复版本。

普通的 `service reload` 更新节点配置，成功后原许可仍可能生效。
修改 `peer-key revoked` 仍用这个配置重载命令。新许可不能恢复已撤销的对端。
更新许可前，先处理尚未应用的配置改动。

`reload-permit` 核对已接受的配置，并通过 SIGUSR1 获取新快照，确认运行中节点的角色，
随后由管理器发送 SIGHUP。命令核对进程号，并将新回执与签名文件和节点保存的版本记录比对。
每次等待回执最多 5 秒，最多读取 1 MiB 新日志。命令不会回退许可。若等待超时或进程已更换，
许可可能已经生效。请先查看 `service status` 和私有日志，实测业务收发，再决定是否发布下一版。

## 停机后恢复配置

正式文件损坏或丢失时，先停掉服务，恢复上次通过管理命令接受的配置。检查后再启动。

```sh
flayer service stop office
flayer service restore office
flayer service check "$node"
flayer service start office
```

`restore` 在节点目录中验证备份，原文件有差异时先将其保留为私有的 `office.rejected-*`，
恢复后再次检查正式路径。服务正在运行或切换状态、文件为链接、权限或大小不合要求时拒绝恢复。
该命令不会启动进程或修改登录自启设置。密钥、许可、流量包等外部文件需要单独核对。

如果注册或注销中途被打断，`status` 可能显示 `unregistered`，
但[服务记录目录](#系统条件与文件位置)中仍留有 `office.accepted`，同名注册会被拒绝。
请先确认服务已经停止，系统单元和登录项都已移除，再将副本移到其他私有目录妥善保留。
需要恢复时，另复制一份到节点配置旁，检查后再注册，保留原始副本。

## 停止与注销

| 命令 | 效果 |
| --- | --- |
| `flayer service stop office` | 立即停止，保留注册和登录自启设置 |
| `flayer service start office` | 立即启动，已运行时保留原进程 |
| `flayer service restart office` | 先检查正式文件，再停止并重新启动。用于需要重启才能生效的改动 |
| `flayer service disable office` | 关闭登录自启，当前进程继续运行 |
| `flayer service enable office` | 打开以后的登录自启，本次会话需要单独启动 |
| `flayer service uninstall office` | 停止、关闭自启并注销，保留原节点文件、日志和被拒的编辑副本 |

`status NAME --json` 输出版本 1 的报告，包含管理器、是否已注册、状态、进程号或 null、
配置的自启和异常重试策略。未注册时为 `unregistered`。成功查询返回 0，包括已停止和
运行失败的状态。操作出错返回 1，参数有误返回 2。报告省略路径、原始配置和管理器原始输出。

## 本机排障

```sh
flayer service logs office --lines 20
flayer service metrics office
flayer service metrics office --format prometheus
```

`logs` 只供服务所属账号排障，可能含地址、路径和解析错误，输出应留在私有环境。
节点停止后只要尚未注销也能查看。只读最后 64 KiB，跳过窗口两端不完整的行。
每个完整行输出为一个转义过的 JSON 字符串，默认 30 行，可选 1–200 行。
单行超过 1024 字节时截短并附加 `...`。

`metrics` 通过管理器向正在运行的服务发送 SIGUSR1，核对进程号，只读回执窗口内
新写入的快照，交给 [flayer metrics](metrics.zh-CN.md) 导出，默认输出 JSON。
请求失败时报告错误，不沿用旧快照。两个命令都不开放网络监听，也不安排定时轮询。

## 系统条件与文件位置

- **Linux** 需要已运行的 [systemd 用户管理器](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
  和支持 `--kill-whom=main` 的 systemd 252 或更新版本。
  路径可以包含空格。为兼容 [systemd 252](https://github.com/systemd/systemd/blob/v252/src/core/load-fragment.c#L862-L881)，
  可执行程序的路径不要包含引号或反斜杠。
  单元文件位于 `$XDG_CONFIG_HOME/systemd/user/flayer-office.service`，
  私有文件位于 `$XDG_CONFIG_HOME/flayer/services/`。配置根目录默认为
  `~/.config`，需与用户管理器一致。异常退出后等 15 秒再试，两分钟内最多启动四次。
  触发频率限制时，先纠正故障，等窗口过去再试。退出登录后是否继续运行、开机时有无用户管理器
  由主机决定。命令不变更这项系统策略。
- **macOS** 需要图形登录会话，使用 `gui/UID` 下的
  [用户级 LaunchAgent](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html)。
  手动启动的 plist 和私有记录在 `~/Library/Application Support/FlayerConnect/services/`。
  启用自启会在 `~/Library/LaunchAgents/org.flayerconnect.office.plist` 创建相同内容的登录项。
  异常重试间隔受 30 秒节流限制，可能一直重试到手动停止。系统的登录限制仍然生效。
  如果无法识别任务来源或 `launchctl print` 的输出格式，命令会拒绝操作。

两边的标准输出和错误都追加到私有服务目录的 `office.log`。日志可能含本机地址、
路径和错误详情。保护好整个目录。**当前没有自动轮转日志。** 需监控剩余空间并安排留存。
手动轮转时，先停服务，把日志移入私有存储再启动。定期复核并清理已经无用的被拒配置副本。
不要直接改生成的服务文件和登录项。

[本机测试](../tests/service_ops.py) 使用模拟管理器、私有文件和真实回环转发进程。
上线前还需在目标机器验证实际登录、退出登录、异常重启和业务收发。
