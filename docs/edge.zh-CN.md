# 手机和电脑免安装接入

客户在原有应用里填写一个地址，例如 `play.edge.example:443`。如果你运营这个应用，把这个地址写进应用配置即可。手机保留原来的 DNS 设置。服务方部署入口、出口和选用的中继，并为自己控制的域名配置权威 DNS。客户设备无需安装 FlayerConnect。

![手机通过 DNS 查到入口 A，直连入口后，交互和下载可经不同中继到达同一出口。中继可切换，入口宕机时原 TCP 需重连。](architecture.zh-CN.svg)

[放大原理图](architecture.zh-CN.svg) · [离线交互演示](paths.zh-CN.html)（下载后用浏览器打开，无需联网）。依次选择「DNS 撤下 A」「入口 A 宕机」「重新连接 B」，观察 DNS 返回的地址和手机实际连接的区别。

同一个域名的候选入口要提供同一业务端口和协议。普通 A、AAAA 记录只选 IP，不传端口。入口到出口默认加密，客户到入口仍需由原应用提供 TLS 等保护。若应用验证证书或服务器名，应在业务侧正确配置对应域名。接入来源限制、身份认证和限流需要由各服务执行。DNS 来源仅供选路。

## 每一段能优化到什么程度

| 位置 | 当前能做的事 | 需要注意 |
| --- | --- | --- |
| 客户到入口 | DNS 按来源网段的历史延迟提示、可用容量、成本和健康选址。可分游戏、下载域名，也可共用一个。 | 没有 ECS 时通常只看到递归解析器。DNS 看不到正在打开的游戏或视频，也不能指挥手机走哪家运营商。 |
| 入口到出口 | 按连接与方向自动选路。可以热替换中继、补发、去重或分流。 | 端点需存活且有可用的授权路径。入口 A 退出时，已建立的普通 TCP 连接需要重新连接。 |
| 出口到业务 | 选择靠近业务的出口部署，或用常驻 `origin` 保留业务套接字，轮换外层网关。 | 已建立连接不能直接换成一个没有该连接状态的业务进程。参见[网关保护](protect.zh-CN.md)。 |

可选的 [EDNS Client Subnet](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/routing-policy-edns0.html) 只提供部分来源网段。入口延迟提示由运营方维护，当前没有自动收集手机跨入口测速数据。解析器与应用都可能缓存地址，且[修改 DNS 不会迁移已建立的会话](https://learn.microsoft.com/en-us/azure/traffic-manager/traffic-manager-faqs)。下线时先在健康快照中撤下入口，保留旧入口处理缓存地址和存量连接，等连接排空再关机。突发故障无法提前排空。

一台路由器可以代替整组家庭设备运行接入端，适合能管理本地网络的情况。离开该网络就不再经过这台路由器。对于无法修改目的地址、也不归你运营的第三方应用，改自己的域名不会使这些应用的全部流量经过你的入口。

## 最小部署

1. 给自己的服务部署至少两个独立入口。每个入口都通过[加密隧道](guide.zh-CN.md)或[网关组](protect.zh-CN.md)指向同一个服务。入口监听实际分配的地址，只允许所需来源。上线前逐个验证服务、端口、证书和回程。
2. 给入口配置同一套服务约定。转发规则通常用 [`auto`](automatic.zh-CN.md)。若要游戏和下载从解析阶段就倾向不同入口，用 `play` 和 `files` 两个域名。入口策略仍配置在各自的服务规则里，普通 TCP/UDP 建连后不会携带 DNS 策略。
3. 在受信的管理机上生成健康文件。每台权威服务器都要拿到有效快照，可以在各自本机检查。不要把配额文件、业务密钥或检查配置公开作为 DNS 数据。
4. 先运行 `flayer dns check` 和 `lookup`。按[权威 DNS 指南](dns.zh-CN.md)配置 PowerDNS Pipe Backend，验证后再委派你控制的子区。入口只需改内部中继时，更新[签名线路池](pool.zh-CN.md)即可。

以下是配置示例。文档地址不能直接部署，也不需要访问它们。权威配置 `edge.conf` 如下。

```text
zone edge.example
ns ns1.example
ns ns2.example
ttl 30
health ingress.status
endpoint near 192.0.2.10 18 20000 5
endpoint wide 192.0.2.20 60 100000 1
hint 198.51.100.0/24 wide 12
name play.edge.example game near,wide
name files.edge.example bandwidth near,wide
name access.edge.example auto near,wide
```

### 低流量健康检查

在服务方运行 `flayer dns health`，需要 Python 3.10+ 标准库。检查在 DNS 查询之外进行。每行一项，ID 与权威配置一致。实际检查只填写自己管理并允许探测的服务。下面的 `checks.conf` 假定本机两个管理端口分别通向相应入口，第三方用户不应能使用它们。

```text
near tcp 127.0.0.1 18081
wide tcp-echo 127.0.0.1 18082 kbps=85000 load=10
```

- `tcp` 只建连，不发业务数据。它只证明此端口接受连接。即使出口离线，入口也可能接受 TCP，因此建议用独立的端到端回显服务做更严格的检查。
- `tcp-echo` 和 `udp-echo` 每轮各发一次 16 字节随机值，要求原样回显。将专用回显服务设在受控出口后，只允许监测方访问。不要指向普通应用端口。检查不提供对端身份认证。
- `kbps` 为可用速率提示，默认不进一步限制。`load` 为 0–100 的负载百分数，默认 0。两者由管理员或外部监测写入检查文件，探测不跑带宽测试。速率 0、满载或 `budget=0` 时跳过探测并撤下地址。
- 可加 `quota=near.quota` 关联本机已有的[流量包](traffic.zh-CN.md)，相对路径按检查文件目录解析。每轮每个文件读取一次。额度耗尽或无法读取时不再给该入口分配新查询。这里控制的是 DNS 推荐，客户端仍可能直连旧地址。真正限制转发量需要在对应转发进程也配置额度。
- 默认只检查一轮。状态有效 60 秒，私有权限 0600，同目录原子替换。需要同组权威服务器读时，可在受控目录使用 `--group-readable` 写为 0640。每次读取配置后再检查，格式错误会保留旧文件，旧记录仍按原时间过期。检查失败的入口直接标为 `down`。

```sh
./build/flayer dns health checks.conf ingress.status
./build/flayer dns check edge.conf
./build/flayer dns lookup edge.conf play.edge.example A 198.51.100.0/24
./build/flayer dns lookup edge.conf files.edge.example A 203.0.113.8
```

需要持续刷新时可在前台运行以下命令，按 Ctrl+C 结束。默认每个目标超时 1 秒，最多 8 项并发。选用足够长的有效期覆盖刷新间隔和整轮检查用时。配置 20 秒间隔时每个回显目标每小时最多常规 180 次，若都成功，收发应用载荷合计 5760 字节，另有连接、网络头、隧道和探测开销。没有按用户或每次域名查询再额外探测。

```sh
./build/flayer dns health checks.conf ingress.status --interval 20 --valid-for 60
```

### 在本机验证

```sh
ctest --test-dir build -R '^(dns|edge_health)$' --output-on-failure
```

`edge_health` 用普通 TCP 连接穿过本机加密隧道。先中断一台中继，原连接继续收发。再耗尽**仅用于接入选择**的测试额度，确认新查询改选备用地址，原连接继续。备用地址为文档 IP，探测通过本机专用 UDP 回显端口完成，不会连接文档 IP。还验证了错误回显、额度文件丢失、权限和恢复。

在已安装 PowerDNS Authoritative 4.9 及 pipe 模块的隔离环境中，可运行 `python3 tests/dns_server.py ./build/flayer`。测试仅监听本机动态端口，不修改系统 DNS 或现有 PowerDNS 配置。

## 与现有技术的关系

| 可以借鉴的方案 | 适用范围 |
| --- | --- |
| [阿里云智能解析联动全球加速](https://help.aliyun.com/zh/dns/pubz-cloud-resolution-dns-global-acceleration-linkage-to-realize-intelligent-resolution) | 根据解析来源选择入口，针对新连接调整，适合先部署。 |
| [腾讯云全球应用加速](https://cloud.tencent.com/document/product/608/13758) 与 [Cloudflare Spectrum](https://developers.cloudflare.com/spectrum/) | 在边缘代理 TCP、UDP，可以接入没有改造的应用。服务商可用地区、协议、费用需要单独核对。 |
| [Cloudflare Argo](https://developers.cloudflare.com/smart-shield/configuration/argo/) | 用实时网络状况优化边缘到源站的路径。我们的中继层结合本地探测、业务确认和成本判断。 |
| [AWS Global Accelerator](https://docs.aws.amazon.com/global-accelerator/latest/dg/introduction-how-it-works.html) | 固定 Anycast 地址接入，后端异常时调度新连接。可作为有全球地址需求时的上游，尚未集成。 |
| [Google Media CDN](https://docs.cloud.google.com/media-cdn/docs/caching) | 自有视频分片、更新包等可重复内容可按缓存策略减少回源流量。任意加密 TCP/UDP 流无法直接复用这种内容缓存。 |

未来若需要固定入口 IP，优先验证托管 Anycast 和连接保持，再评估自建跨运营商路由。[RFC 4786](https://datatracker.ietf.org/doc/html/rfc4786) 解释了 Anycast 节点选择变化对有状态服务的影响。网关集群还能参考 [Katran 的一致性哈希](https://engineering.fb.com/2018/05/22/open-source/open-sourcing-katran-a-scalable-network-load-balancer/)减少扩缩容时的连接重分配。上述机制都不能单独恢复已丢失的 TCP 套接字。当前实现不包含 BGP 宣告、托管加速 API 或内容缓存。
