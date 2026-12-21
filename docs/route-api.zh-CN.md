# 从 C 调用选路库

[English](route-api.md) · 简体中文 · [头文件](../include/flayer/route.h) · [可运行示例](../examples/route/main.c)

已有传输程序可以直接调用 `libflayer_route`，复用 FlayerConnect 的线路排序、流量分类、防抖和加权分流。库不会打开套接字或启动工作线程。调用方负责提供可信测量值、执行权限和额度检查、发送及接收数据。

## 只编译选路库

默认构建已包含选路库。只需要库和测试时，准备 CMake 3.22+、Ninja 以及 C11 和 C++23 编译器即可，无需 Asio、libsodium、Python 或 pkg-config。

```sh
cmake -S . -B out/route -G Ninja -DCMAKE_BUILD_TYPE=Release -DFLAYER_BUILD_CLI=OFF
cmake --build out/route --parallel 2
ctest --test-dir out/route --output-on-failure
cmake --install out/route --prefix "$PWD/out/prefix"
cmake -S examples/route -B out/consumer -G Ninja -DCMAKE_PREFIX_PATH="$PWD/out/prefix"
cmake --build out/consumer
./out/consumer/route_example
```

独立 C 工程使用 `find_package(FlayerRoute 0.2 CONFIG REQUIRED)`，链接 `Flayer::route`。动态库内部使用平台的 C++ 运行库。只构建命令行程序和控制台时可设 `-DFLAYER_BUILD_SDK=OFF`。

## 回放示例

[示例](../examples/route/main.c)提供两条模拟线路。第一帧为 64 字节，接下来每隔 10 毫秒提交一帧 16 KiB 的数据，连续四帧。发送最后一帧之前将 2 号线路标为离线。整个过程没有网络请求。

| 帧号 | 输入 | 预期选择 |
| --- | --- | --- |
| 0 | 小请求 | 1 号线路，往返 12 毫秒 |
| 4 | 持续传输 | 2 号线路，参考带宽 100,000 kbit/s |
| 5 | 仅 1 号线路可用 | 立即切回 1 号 |

## 调用顺序

1. 核对 `flayer_route_abi() == FLAYER_ROUTE_ABI`，当前取值为 1。创建一张线路表，每个发送方向分别创建一条流。检查创建结果是否为空。多条流可以并发读取同一张表，更新和销毁表时须排除读者。同一条流的调用要串行。
2. 调用 `flayer_table_replace` 提交完整快照，最多 32 条路径。库会复制输入。输入无效时保留旧表。更新失败时仍须在允许掩码中移除已撤销的路径。空快照会撤下全部路径。
3. 路径 ID 固定在 1–32。只给可达路径添加 `FLAYER_UP`。同一 `domain` 表示共享故障域，零也视为同组。每条路径只能传一个故障域，多跳时请保守分组。仅当获准的普通线路全部离线或被排除时才启用备用线路。
4. 每帧原始数据调用一次 `flayer_flow_select`。用 `flayer_path_bit(id)` 构建掩码，传入权限与额度允许的交集，零表示全部禁止。超期掩码给支持反馈的策略提供提示。同一条流的时间以毫秒计，包含反馈调用在内都不能倒退。原始载荷长度用于分类，含开销的正数帧长度用于加权分配。
5. 再次确认额度和权限后，只向 `transmit_mask` 指定的线路发送。分流时每帧选择一条，复制时选择两条。`primary` 和 `reserve` 分别表示首选路径和补救候选的 ID。备用候选字段本身不会要求多发一份。
6. 使用 `auto`、`game`、`cost` 或 `economy` 时，缺少回执可调用 `flayer_flow_feedback` 传入正数等待时间，暂时避开一条线路。确认送达后传零。认证、去重、补发、排队和计量由调用方负责。
7. 使用配套的销毁函数释放流和表。变更策略或给无关路径复用同一 ID 时，新建流以清空历史状态。

`FLAYER_NO_ROUTE` 表示当下没有获准且在线的路径，本次观察仍可能推进时间和分类。负值表示输入无效、分配失败或内部错误。返回结果非成功时会清空传入的决策，切勿复用上次的掩码。

参阅[自动选路](automatic.zh-CN.md)、[字段范围](../include/flayer/route.h)和 [C 测试](../tests/route_api.c)。接口仍处于实验阶段，建议固定同一版本的头文件和动态库。
