# kerlico/nitrogen

[English](README.md) · [简体中文](README.zh-CN.md)

`nitrogen` 在 `links.<name>` 下连接 [Kerlico](https://github.com/kerlico/kerlico) 路由器。它通过直连 TCP、已有落地或上游协助的 P2P 打洞传输 IPv4/IPv6 报文和带内 MP-BGP 字节流，不提供代理入站或落地拨号功能。

> **何时使用 Nitrogen 与 WireGuard Fake-TCP：** 常规组网链路优先使用 `wireguard`（`transport: "faketcp"` 或 `"udp"`），避免 TCP-over-TCP 拥塞干扰。`nitrogen` 作为真实 TCP 备用传输，适用于 UDP/Fake-TCP 存在严重乱序、中间盒严格仅放行真实 TCP 或需要低熵伪装的链路；在 WireGuard 与 Nitrogen 混合跳点的中转路由器上，可开启 `bgp.transitTcpPep` 并设置 `onlyOnTransportMismatch: true`。

- 每条 TCP 流都用临时 X25519 密钥完成具备前向保密性的 1-RTT 握手。身份验证可以使用 32 字节预共享密钥、固定的 X25519 静态密钥，也可以两者并用。
- 默认的 `15-to-17` 低熵编码器处理经过认证的批次。每批最多 `32` 条记录，明文上限为 `16,436 B`。默认密码算法为 `AES-256-GCM`，也可选用 `ChaCha20-Poly1305`。
- 一个会话包含一条控制流和最多 `16` 条数据流。可选的 `reliability` 功能结合 Cauchy Reed-Solomon 纠删恢复和报文复制，默认接收窗口为 `5 ms`。

## 构建与测试

需要 CMake 3.22 或更高版本和支持 C++20 的编译器。以下命令从仓库根目录运行，假设 Kerlico 主仓位于 `../kerlico`。要自动拉取 SDK，请使用新的构建目录并省略 `-DKERLICO_SDK_DIR`。可用 `-DKERLICO_SDK_REF` 指定分支或标签，默认为 `main`。

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD/../kerlico"
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error --timeout 180
./build/kerlico-nitrogen-server --version
```

## 配置与运行

独立服务器与 `kerlico-server` 使用相同的配置格式。先修改 [examples/config.json](examples/config.json)，再用 `-t` 检查配置，检查通过后启动服务器。按路由器实际情况修改示例中的地址、`allowFrom`、BGP 邻居和密钥路径。两端的 `linkId`、认证密钥、`cipher` 和 `lowEntropy` 必须匹配。密钥应存放在权限为 `0600` 的普通文件中。独立服务器仅包含 Nitrogen，使用 `via` 落地时，服务器还需要编入对应的落地模块。

```bash
./build/kerlico-nitrogen-server -t -c examples/config.json
./build/kerlico-nitrogen-server -c examples/config.json
```

## 文档

- [协议设计、报文格式、生命周期与配置](docs/zh/design.md)
- [Kerlico 系统架构](https://github.com/kerlico/kerlico/blob/main/docs/zh/architecture.md)

## 许可证

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
