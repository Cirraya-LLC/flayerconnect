# 本机控制台维护指南

[终端使用](../docs/terminal.zh-CN.md) · [图形界面使用](../docs/panel.zh-CN.md) · [项目交接](../docs/maintaining.zh-CN.md)

终端和网页共用 [`Console`](control.py)。改一项操作时，先在 `Console.state` 查看界面能读到的字段，再到
`Console.action` 确认哪些输入会生效。两种界面都要遵守的限制放在共享模块里，界面只负责采集输入、提示和展示结果。

## 从入口找到代码

[`launch_console`](../src/cli/console.cpp) 按可执行文件的位置查找 `share/flayer`，并把本次运行的
`flayer` 路径传给 Python。终端直接调用本地对象。网页通过回环 HTTP 调用同一组操作。

| 要维护的行为 | 先看这里 |
| --- | --- |
| `flayer menu` 首页、进入和退出工作区 | [terminal.py](terminal.py)、[control.py](control.py) 中的 `options` 与 `workspace` |
| 输入、管道预读、取消、信号中断 | [prompts.py](terminal_ui/prompts.py) 中唯一的 `terminal_input`。观察模式也从这里读取回车 |
| 运行中的进程菜单、可用按键及分派 | [operations.py](terminal_ui/operations.py) 中的 `manage`、`available_actions` 与 `_perform_action` |
| 拓扑、线路状态、报表和诊断 | [topology.py](terminal_ui/topology.py)、[reports.py](terminal_ui/reports.py) 显示数据，[diagnostics.py](diagnostics.py) 解释事件和趋势 |
| 端口映射、隧道向导与已保存会话 | [mappings.py](terminal_ui/mappings.py)、[tunnel_wizard.py](terminal_ui/tunnel_wizard.py) 调用共享的 [sessions.py](sessions.py) 和 [tunnels.py](tunnels.py) |
| 服务端口、线路、流量包 | [services.py](terminal_ui/services.py)、[paths.py](terminal_ui/paths.py)、[quota.py](terminal_ui/quota.py)。共享校验见 [service_rows.py](service_rows.py)、[node_config.py](node_config.py)、[budget.py](budget.py) |
| 节点池、配置检查与离线预演 | [subscriptions.py](terminal_ui/subscriptions.py)、[tools.py](terminal_ui/tools.py) |
| `flayer gui` 请求、资源和语言 | [run.py](run.py) 校验请求并分派操作。[app.js](app.js) 负责页面交互，[i18n.js](i18n.js) 与 [translations.py](translations.py) 维护译文 |
| 本机网卡、故障演示、`flayer lab` | [network.py](network.py)、[demo.py](demo.py)、[experiment.py](experiment.py) |

## 跟踪一次在线改线

1. [monitor.py](monitor.py) 中的 `Node` 启停原生进程、接收状态和重载结果。`Console.state` 汇总节点列表和当前节点的详细快照。
2. 终端的 `change_path` 或网页表单提交线路编号、设置及读取时的 `revision`。同时修改本机配对端时也要提交对端版本。
3. `Console.change_path` 先让各节点执行 `prepare_change`。输入边界和用户可见错误由 [validation.py](validation.py) 提供。
   [node_config.py](node_config.py) 只解析控制台需要的字段，完整配置由原生 `flayer check` 校验。
4. `Console.commit_changes` 逐个提交。`atomic_write` 在同目录准备草稿，复核原文件后替换，随后 `Node` 请求重载。
   单个文件可原子替换。多个进程依次生效，后续步骤失败时会尝试按相反顺序回滚。

## 现场排查

- **已保存的会话不见了**　先核对启动用户和 `--sessions`。默认目录为 `$XDG_CONFIG_HOME/flayerconnect`，未设置时使用
  `~/.config/flayerconnect`。普通映射保存在 `port-sessions.json`，配对端点在 `tunnels/` 下。关闭工作区会停止它启动的进程。
- **修改被拒绝或只更新了一端**　检查命名配置或部署目录是否启用 `--edit`，再核对文件所有者、写权限、版本和事件。
  外部修改后先重载再编辑。提示部分更新时分别检查两端磁盘文件、`flayer check` 结果和运行快照，确认一致后再继续。
- **终端正常但网页请求失败**　检查 [run.py](run.py) 的 Host、Origin、认证和请求大小限制。请使用本次启动生成的本机链接。
  排障记录只保留动作、状态码和脱敏错误，不附完整链接、认证头、密钥或原始配置。
- **源码可运行但安装后导入失败**　新增 Python 或网页资源需要同步更新 CMake 资源清单并保留子目录。
  `terminal_ui` 内部采用相对导入，共享模块从入口脚本所在的 `panel/` 导入，避免依赖启动目录。

## 回归检查

在仓库根目录使用启用测试的构建。修改脚本后先构建，确认测试用的是最新资源。

```sh
cmake --build build
ctest --test-dir build --output-on-failure --no-tests=error \
  -R '^(menu|panel|tunnels|device_tunnels|tunnel_services_(tcp|udp|shared)|subscriptions|local_net|drill|loopback_lab)$'
```

[`menu`](../tests/menu.py) 覆盖管道、伪终端、取消和信号退出。[`panel`](../tests/panel.py) 检查本机 API 与配置编辑。
调整资源清单后，再用 [installed.py](../tests/installed.py) 对临时安装目录检查资源完整性和入口。

```sh
(
  set -eu
  prefix="$(mktemp -d)"
  trap 'rm -rf "$prefix"' EXIT
  cmake --install build --prefix "$prefix"
  python3 tests/installed.py "$prefix"
)
```
