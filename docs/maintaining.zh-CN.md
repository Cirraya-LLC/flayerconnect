# 维护与交接

[功能清单](features.zh-CN.md) · [贡献指南](../CONTRIBUTING.md) · [协议](protocol.zh-CN.md) · [发布复核](releasing.md)

新人可以先跟一个请求从入口走到目标，找出谁持有连接、谁决定发送、谁负责回收。排障时先辨认进程角色，再跟踪同一项业务的服务编号、流和路径编号。这三种编号含义不同。

## 先跑一个最小场景

从仓库根目录按[编译说明](../README.zh-CN.md#编译)构建后，依次运行下列命令。示例只使用本机或模拟输入。

```sh
./build/flayer doctor
./build/flayer_route_example
ctest --test-dir build -L smoke --output-on-failure --no-tests=error
```

默认启用测试和 SDK 的构建才有这个 C 示例。它先选路径 1，持续传输时选路径 2，再撤下路径 2。若想观察真实套接字，按[第一条加密隧道](quickstart.zh-CN.md)启动两端。回环成功只能证明这组输入和本机路径可用。

## 从调用路径找代码

1. **程序从哪里启动**　[main.cpp](../src/main.cpp) 解析命令，读取配置，按角色创建服务并派发信号。[config.hpp](../src/config/config.hpp) 定义配置，[loader.cpp](../src/config/loader.cpp) 加载文件，[directives.cpp](../src/config/directives.cpp) 解析指令，[validation.cpp](../src/config/validation.cpp) 检查跨字段约束。`forward` 在一台机器上映射端口，`entry`、`exit` 持有应用连接，`relay` 连接固定对端，`transit` 按拓扑中继，`rendezvous` 负责登记及可选的受限转发。
2. **谁拥有应用会话**　单机看 [direct.cpp](../src/transport/direct.cpp) 的 `Connection` 与 `Association`。隧道看 [tcp.cpp](../src/transport/tcp.cpp) 的 `Stream` 或 [udp.cpp](../src/transport/udp.cpp) 的 `DatagramFlow`。入口和出口的会话持续存在才有可能跨中继换路。
3. **谁准许流量走某条路**　从 `Config::policy_for` 追踪来源和服务匹配，再看 [carrier.cpp](../src/routing/carrier.cpp)、[permit.cpp](../src/security/permit.cpp)、[quota.cpp](../src/routing/quota.cpp) 与 [selection.cpp](../src/transport/selection.cpp) 中 `Forwarder::select`。从可用候选中挑选，发送前仍须处理额度拒绝或路径失效。
4. **谁决定发送一份还是两份**　[demand.cpp](../src/routing/demand.cpp) 根据流量判断需求，[routing.cpp](../src/routing/routing.cpp) 的 `RouteTable::rank` 排序、`Selector::select` 产生选择，`Selector::stripe` 分配分流帧。备用候选不等于实际副本。命令行与 [C 接口](../src/routing/route_api.cpp) 共用这些实现。
5. **实际如何收发**　[`Forwarder::try_send`](../src/transport/selection.cpp) 与 [`transmit`](../src/transport/accounting.cpp) 协调发送，[wire.cpp](../src/security/wire.cpp) 负责帧格式和认证，[transport.cpp](../src/transport/transport.cpp) 负责底层链路。回程从 [`Forwarder::incoming`](../src/transport/health.cpp) 看起，按协议追到确认、去重、补发及本地写入。
6. **操作如何到达进程**　[图形界面](../panel/app.js) 经[本机 HTTP 入口](../panel/run.py)，[终端](../panel/terminal.py) 直接调用共享的 [Console](../panel/control.py)。[monitor.py](../panel/monitor.py) 管理节点、快照和重载。向导负责输入及解释，最终生效以原生程序的校验和重载结果为准。

两个控制台共用 [service_rows.py](../panel/service_rows.py) 管理服务行。脚本部署由 [DeploymentServices](../src/topology/protect.cpp) 展开同一组服务编号。跟踪一个端口时，先核对编号、协议和两侧规则，再检查主备目标。UDP 出口的暂存和去重在 [udp.cpp](../src/transport/udp.cpp) 中，候选目标和健康记录由 [udp_backend.cpp](../src/transport/udp_backend.cpp) 管理。签名节点池的公开清单只发布拓扑，私有的目标和来源规则不会随它分发。

## 按改动选择回归用例

下表最后一列可直接替换 `ctest --test-dir build -R '表达式' --output-on-failure --no-tests=error` 中的表达式。与时间有关的场景串行执行，避免同时压测。

| 改动 | 先看哪里 | 要验证的失败情形 | CTest 表达式 |
| --- | --- | --- | --- |
| 新增端口或地址字段 | [单机映射](../panel/sessions.py)、[隧道向导](../panel/tunnels.py)、[配置生成](../src/topology/protect.cpp) | 新端口被占用，原映射仍可收发。旧会话能重开，来源限制不放宽 | `^(direct\|services_.*\|service_ranges\|reconfigure_.*\|tunnel_services_.*\|tunnels\|menu\|panel)$` |
| 调整反向拨号与编号清单 | [生成清单](../src/topology/protect.cpp)、[链路](../src/transport/transport.cpp)、[部署](../src/topology/pool_deploy.cpp) | 出口只能主动连接、来源地址不匹配、切换拨号方向被拒、业务字段外泄 | `^(reverse_path\|service_ranges\|publisher\|pool_https\|subscriptions)$` |
| 修改业务后端 | [TCP 建连](../src/transport/backend.cpp)、[UDP 目标](../src/transport/udp_backend.cpp)、[健康状态](../src/transport/health_snapshot.cpp) | 建连超时与取消、健康撤下和续期、启动时换目标、迟到副本、同机多服务回路 | `^(backend_pool\|udp_backend\|udp_startup\|publisher\|edge_health\|dns\|metrics)$` |
| 修改限速 | [额度](../src/routing/rate.cpp)、[等待与唤醒](../src/transport/tcp.cpp)、[数据报](../src/transport/udp.cpp) | 多来源共享、等待中降速、来源表已满、受限首包建立映射、重载清空有效暂存 | `^(core\|service_rates\|udp_startup\|tunnel_services_.*\|flow_limits\|metrics)$` |
| 修改后台服务 | [管理器](../tools/service.py)、[命令入口](../src/cli/console.cpp) | 注册冲突、外部编辑、进程重启、回执丢失、拒绝重载、停机恢复 | `^service_ops_.*$` |
| 新增选路策略 | [策略定义](../src/routing/routing.hpp)、[选路](../src/routing/routing.cpp)、[C API](../include/flayer/route.h) | 唯一健康路径未授权、两路共故障域、额度耗尽、运行中权重变更 | `^(core\|demand\|route_api\|auto_routing_.*\|stripe_.*\|standby\|policy)$` |
| 改动窗口、MTU 或分片 | [窗口](../src/transport/tcp_window.hpp)、[重组](../src/transport/udp.cpp)、[协议](protocol.zh-CN.md) | 单片和整批丢失、慢副路积压、配额恢复、旧端回退和交接分片乱序。可选 HTTP/3 需单独启用 | `^(window_unit\|tcp_window\|udp_fragments\|transport_limits\|wire_vectors\|quic_http3\|transport_bench)$` |
| 调整恢复逻辑 | [反馈等待](../src/transport/delivery.hpp)、[TCP](../src/transport/tcp.cpp)、[UDP](../src/transport/udp.cpp) | 只丢最后一包、回执延迟、单向中断、旧实例数据迟到。记录停顿和额外字节 | `^(recovery\|quiet\|path_cost\|restart_.*\|udp_startup\|protect_.*)$` |
| 变更密文或许可 | [帧格式](../src/security/wire.cpp)、[许可](../src/security/permit.cpp)、[协议向量](../tests/wire_vectors.cpp) | 错方向、篡改、重放、过期和明文降级均不能导致误投 | `^(wire_vectors\|ciphers_.*\|permit\|expiry)$` |
| 调整节点发现和发布 | [拓扑](../src/topology/mesh.cpp)、[运行中更新](../src/topology/mesh_service.cpp)、[签名池](../src/topology/pool.cpp) | 地址变化、坏签名、版本倒退、站点失联、有效期结束 | `^(mesh_.*\|layers_.*\|pool_.*\|publisher\|subscriptions)$` |
| 改动 IP、上行或 NAT | [地址](../src/platform/addresses.cpp)、[登记](../src/transport/rendezvous.cpp) | 重绑冲突、直连失败、映射变化、备用路径权限不足 | `^(ip_pool_.*\|ip_quality\|punch_.*\|via)$` |
| 修改额度或入口健康 | [流量包](../src/routing/quota.cpp)、[健康检查](../tools/edge_health.py)、[DNS](../src/cli/dns.cpp) | 共用套餐耗尽、计数源消失、健康信息过期、恢复及重启 | `^(quota\|quotas\|dns\|edge_health)$` |
| 修改诊断、控制台或脚本 | [诊断](../panel/diagnostics.py)、[指标](../tools/metrics.py)、[预检](../src/cli/doctor.cpp) | 快照不完整、外部编辑冲突、安装后资源丢失或意外输出私密信息 | `^(doctor\|metrics\|drill\|panel\|menu\|tunnels\|quickstart)$` |

`flow_limits` 会使用本机回环，在两个服务上开满 128 条 TCP 连接和 512 个 UDP 映射，检查额外请求被拒、中继故障后的原会话、删除一个服务后空位可用。进程的文件描述符软上限低于 600 时跳过这项测试。

`service_ops_linux` 和 `service_ops_darwin` 分别使用临时目录、模拟管理器和真实转发进程，不会在宿主注册服务。真实的系统服务、登录自启与机器重启需单独验证。运行[中继耐久测试](soak.zh-CN.md)时，避开对整个回环接口计量的测试。

## 写代码时怎样取舍

- **让规则有明确归属。** 修改端口语法时，原生解析器决定合法输入。两种向导复用同一个校验入口，界面只做即时提示。跨语言无法直接共享时，拿同一组有效、边界和拒绝样例核对行为。
- **让状态有明确寿命。** 指出谁拥有套接字、计时器、缓冲区、密钥和额度。写出创建、取消、重载、退出时的释放路径。说明断线时哪些状态保留，哪些必须清空。
- **让接口小且稳定。** 优先给已有入口增加一种可验证的行为。确有多个调用方或需要隔离协议边界时再拆接口。避免为单一实现增加工厂、注册表或大批透传参数。
- **让失败可以恢复。** 区分预检、试绑定、生效、拒绝与回退。配置按进程生效，另一台机器可能仍运行旧版。写出两端部署顺序、版本不一致的行为和可执行的回滚方法。
- **让代价可以衡量。** 队列、重试、缓存和探测都应有上限。对额外副本、补发、空闲探测和故障接管分别计量。日志和报错要能定位原因，示例、指标和公开报告避免敏感信息。

## 当前值得留意的维护风险

| 观察 | 影响 | 下次触及该处时的最小改进 |
| --- | --- | --- |
| 单机端口段与编号服务的解析和展开各有约束 | 一个界面接受的输入可能无法在另一个入口重开 | 用同一份业务样例核对生成、保存、重开、重载和拒绝结果 |
| `Forwarder` 同时协调链路、重载、探测、额度和收发 | 修复一条故障路径可能改变另一条路径的状态 | 先写失败用例，再把明确独立的状态转换和判定抽成可单测的小函数 |
| 终端与网页分别展示策略、错误和状态 | 新增配置时可能漏掉另一种操作方式或译文 | 从共享控制逻辑核对选项和错误码，同时检查两种入口与界面语言 |
| 脚本和控制台依赖原生输出 | 快照字段改名或中途截断可能误导操作者 | 同步检查输出方、解析方和样例，明确旧数据与未知版本如何处理 |

## 如何判断生产可用性

对每个准备支持的部署组合记录具体版本、平台、拓扑、负载、时长、资源峰值、故障注入和恢复结果。区分已执行、跳过和缺少条件的验证。尤其关注以下证据。

- **正确性**　分别记录目标收到的条数、客户端回显、重复、乱序和应用连接数。探测成功不代表应用请求完成。
- **容量与稳定性**　在目标并发、慢消费者、持续负载和反复重连下观察内存、描述符、队列和延迟。写清到达上限时的行为。
- **升级与恢复**　用干净安装和[不同构建交叉测试](releasing.md#check-upgrades-and-rollback)验证新增、撤回与回退。另查签名状态、私有文件和账期能否保留。
- **可维护性**　由未参与该改动的人按照文档在干净环境复现一条成功路径和一条失败路径，能从日志或指标找到原因，并能退回上一个可用状态。

当前版本仍处于开发期。缺少目标环境的长期运行和故障恢复证据时，明确保留限制。
