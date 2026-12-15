# 用权威 DNS 为新连接选择入口

[免安装接入](edge.zh-CN.md)的多个入口可以共用一个域名。应用仍按原来的 TCP 或 UDP 协议连接，所有入口应提供相同的端口和服务。PowerDNS 收到查询后调用 `flayer dns pipe`，按域名策略、来源前缀和本地健康状态，最多选出一条 A 和一条 AAAA 记录。

**DNS 只能影响后续解析。** 递归服务器、系统和应用可能继续使用旧地址。已有连接不会随 DNS 切换，入口故障后应用可能需要重新解析并重连。每个入口仍需独立验证访问权限和保护业务流量。

## 先离线验证

在项目根目录执行。以下示例使用保留域名和文档地址，既不访问这些地址，也不启动 DNS 服务。

```sh
dir=$(mktemp -d)
cat > "$dir/edge.conf" <<'ZONE'
zone edge.example
ns ns1.example
ns ns2.example
serial 42
ttl 30
health ingress.status

endpoint near  192.0.2.1   10 10000 8
endpoint wide  192.0.2.2   40 90000 1
endpoint wide6 2001:db8::1 20 45000 1
hint 198.51.100.0/24 wide 5

name play.edge.example game all
name files.edge.example bandwidth near,wide
ZONE

expires=$(($(date +%s) + 300))
cat > "$dir/ingress.status" <<EOF_STATUS
near up $expires 10000 1 1
wide up $expires 90000 20 1
wide6 up $expires
EOF_STATUS

./build/flayer dns check "$dir/edge.conf"
./build/flayer dns lookup "$dir/edge.conf" play.edge.example A 203.0.113.8
./build/flayer dns lookup "$dir/edge.conf" play.edge.example A 198.51.100.0/24
./build/flayer dns lookup "$dir/edge.conf" play.edge.example AAAA 203.0.113.8
./build/flayer dns lookup "$dir/edge.conf" files.edge.example A 203.0.113.8
```

`check` 应输出 `zone=edge.example names=2 endpoints=3 health=3`。它只检查文件格式与引用。四次查询应依次选中 `near`、`wide`、`wide6`、`wide`。第二次查询命中 `hint`，把该来源到 `wide` 的预计往返时间从 40 ms 改为 5 ms。

在五分钟有效期内撤下 `wide`，相同来源再次查询应选中 `near`。

```sh
sed 's/^wide up /wide down /' "$dir/ingress.status" > "$dir/ingress.new"
mv "$dir/ingress.new" "$dir/ingress.status"
./build/flayer dns lookup "$dir/edge.conf" play.edge.example A 198.51.100.0/24
```

## 配置和健康状态

- 每个配置管理一个专用的 `zone`。至少写一条 `ns`，使用该区之外能独立解析的权威服务器名。首个 `ns` 同时用作 SOA 主服务器。`serial` 默认 1，修改区域配置时自行递增。`ttl` 默认 30 秒，可设 1–300 秒。
- `endpoint ID IP RTT_MS CAPACITY_KBPS COST` 定义单个地址。ID 和 IP 各自唯一。往返时间为 0–60000 ms，标称速率为 1–1000000000 kbit/s，成本惩罚为 0–1000000，越小越优先。最多 256 个入口。
- `hint CIDR ID RTT_MS` 写在对应入口之后。使用网络地址和非零前缀，按每个入口最长匹配。最多 4096 条。没有匹配时用默认 RTT。
- `name 完整域名 策略 ID列表` 只接受区内精确域名，含区顶点，最多 1024 个。列表用逗号连接，`all` 包含全部入口。IPv4 和 IPv6 分别筛选，故障时也只在列表内选择。

`health` 可以用绝对路径，或相对配置文件的路径。每行格式如下。

```text
ID up|down 到期Unix秒 [可用kbit/s [负载百分比 [预算可用]]]
```

三个可选字段依次默认为不额外限速、0、1。状态缺失、`down`、已到期、可用速率为 0、负载为 100 或预算为 0 的入口都会退出候选集。**按地址返回的 TTL 取配置值与剩余有效秒数中的较小值。** 保持各机时钟同步，并在过期前刷新。有效速率取可用速率和按剩余负载比例折算的标称速率中较小者，后者最低为 1 kbit/s。

| 策略 | 首选条件 |
| --- | --- |
| `game` | 预计 RTT 最低 |
| `bandwidth` | 有效速率最高 |
| `stable` | 当前负载最低 |
| `cost` | 成本惩罚最低 |
| `auto` | RTT、传输 128 KiB 的估算毫秒数、负载百分数、成本惩罚之和最小 |

同分时再按 `auto` 和 ID 字典序排序。这里的 RTT、负载和成本都来自本地输入。DNS 查询不探测线路，也不解析应用流量。

可用[健康检查工具](../tools/edge_health.py)更新状态。默认运行一轮，指定 `--interval` 可持续刷新。检查文件见[接入指南](edge.zh-CN.md)。

```sh
python3 tools/edge_health.py CHECKS_FILE STATUS_FILE [--interval SECONDS]
```

配置和状态文件各不超过 1 MiB，每行最多 4096 字节，可用 `#` 注释。使用可信目录下的普通文件，禁止把文件本身做成符号链接。只授权检查程序更新状态，PowerDNS 运行账户只需执行程序和读取文件。将整份新状态写入同目录临时文件后原子替换。配置和状态独立读取，改变地址时使用新 ID，避免沿用旧地址的健康结论。未知 ID、重复行或错误字段会使整份状态失效，修复后下次查询重新加载。

## 接入 PowerDNS Authoritative

安装含 [Pipe Backend](https://doc.powerdns.com/authoritative/backends/pipe.html) 的 PowerDNS Authoritative。下面是独立回环测试实例的 `pdns.conf` 片段，替换为本机实际的绝对路径。只在隔离测试中置空 `security-poll-suffix` 关闭外部更新查询。

```ini
local-address=127.0.0.1
local-port=15353
security-poll-suffix=
launch=pipe
pipe-abi-version=3
pipe-command=/usr/local/bin/flayer dns pipe /etc/flayer/edge.conf
disable-axfr=yes
zone-cache-refresh-interval=0
cache-ttl=0
query-cache-ttl=0
negquery-cache-ttl=0
```

PowerDNS 4.9 的 pipe 后端需要关闭区域缓存。若配置了多级域名，中间未单独配置的父节点会有一条 TTL 为零的空 TXT。查询它的 A 或 AAAA 会得到成功且无地址的响应，以免错误地否认整个子树。

这里关闭该实例的应答包、正向和负向查询缓存，让新查询及时读取变更。外部递归缓存仍然存在。先用 PowerDNS 运行账户执行 `flayer dns check`，再启动测试实例，用 `dig @127.0.0.1 -p 15353 play.edge.example A +norecurse` 核对结果。正式部署时让各权威服务器都持有对应配置与有效状态，核对每台的 SOA、NS、A、AAAA 后再从父区委派专用子区。本后端不提供区域传送、DNSSEC 签名、动态更新或通配符。

默认按 PowerDNS 提供的来源选址，通常只能看到递归服务器。若确有需要接收 EDNS Client Subnet（ECS），请评估用户网段泄露风险。PowerDNS 5.2 起可用 `edns-subnet-from` 仅接受可信解析器。旧版的 `edns-subnet-processing=yes` 会接受所有来源，仅在已限制访问的环境使用。详见 [PowerDNS 设置](https://doc.powerdns.com/authoritative/settings.html#edns-subnet-from)。来源提示只能辅助选址，不能用作授权依据。

`scope` 表示答案适用的来源前缀长度。相邻网段存在例外时会缩小缓存适用范围。若收到的前缀太短，后端只用已知部分匹配，可能返回更长的 `scope`，参见 [RFC 7871 §7.2.1](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.2.1)。

PowerDNS 常把单一类型的查询转换为后端 `ANY` 查询。只剩一个地址族时仍返回其可用记录。若匹配的业务名已无可用入口且无其他记录，管道返回 `FAIL`，避免继续发布旧地址。未知名称或未配置的类型返回空结果，由 PowerDNS 生成最终 DNS 响应。排障时先检查 `check`，再以相同来源运行 `lookup`，最后对比权威查询和客户端实际缓存。
