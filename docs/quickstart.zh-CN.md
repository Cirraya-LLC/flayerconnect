# 建立第一条加密 TCP 隧道

[English](quickstart.md) · [编译 FlayerConnect](../README.zh-CN.md)

本例使用默认的预共享密钥。两端各用独立私钥并自动轮换会话密钥时，按[设备配对步骤](device.zh-CN.md)操作。

在项目根目录操作，准备好 `./build/flayer` 和 POSIX Shell 即可。运行隧道无需 Python
或图形界面。没有 Python 时可按[原生编译说明](../README.zh-CN.md#编译)跳过测试依赖。三个端口都只使用本机回环地址 `127.0.0.1`。

```text
客户端 → 入口 :18080 → 加密 TCP 线路 → 出口 :24001 → 目标服务 :8080
```

1. 如果本机 `8080` 端口已经有 TCP 服务，直接用它。也可以在第一个终端用
   BSD 或 OpenBSD 版 netcat 临时监听，方便手动收发文字。

   ```sh
   /usr/bin/nc -l 127.0.0.1 8080
   ```

2. 在第二个终端启动隧道。如果已把 `flayer` 加入 PATH，可省略 `FLAYER=./build/flayer`。

   ```sh
   FLAYER=./build/flayer sh examples/quickstart/run.sh
   ```

3. 等待出现 `Tunnel ready`，在应用里填写 **127.0.0.1:18080**。如果第一步使用了
   netcat，在第三个终端执行下方命令，输入一行文字并回车。再从第一个终端回复，
   确认两个方向都能收到。

   ```sh
   /usr/bin/nc 127.0.0.1 18080
   ```

4. 在启动隧道的终端按 Ctrl+C，脚本会停止两端进程并删除临时密钥。
   如有仍在运行的 netcat，手动退出即可。任一端意外退出时，脚本会停止另一端并报错。

[启动脚本](../examples/quickstart/run.sh) 先用 `flayer pair` 生成两个私有目录，
用 `flayer check` 分别检查配置，再用 `flayer run` 启动出口和入口。就绪提示表示
加密线路已连通，首次连接时才会访问目标服务。端口被占用时，可复制一份
[配对清单](../examples/quickstart/pair.conf)，修改端口后将副本路径作为脚本的第一个参数。

## 迁移到自己的两台机器

分别运行 `flayer ips` 查看接口地址。复制清单，按入口、出口的顺序把 `path` 两侧
改为两台机器上能相互通信的接口 IP。TCP 入口源端口保留 `0`，出口的 `24001` 只允许
入口主机访问。保留示例的 `service` 和 `rule`，客户端运行在入口机，目标服务运行在出口机。

在私有目录中**只执行一次** `flayer pair pair.conf my-tunnel`。通过安全渠道将
`entry` 和 `exit` 子目录分别交给对应的主机。先在出口机进入 `exit` 目录执行下面的命令，
再在入口机的 `entry` 目录执行同样的命令。

```sh
flayer check flayer.local.conf
flayer run flayer.local.conf
```

默认的 XChaCha20-Poly1305 保护入口到出口这一段。需要端到端加密时，请保留应用自身
的 TLS。示例只有一条线路。任一端点进程重启，现有 TCP 连接都需要重建。
进一步了解[协议](protocol.zh-CN.md)、[多 IP 选路](ip-pool.zh-CN.md)和[网关保护](protect.zh-CN.md)。
