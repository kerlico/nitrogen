# kerlico/nitrogen

[English](README.md) · [简体中文](README.zh-CN.md)

The `nitrogen` protocol connects [Kerlico](https://github.com/kerlico/kerlico) routers under `links.<name>`. It carries IPv4/IPv6 packets and an in-band MP-BGP byte stream over direct TCP, an existing landing or upstream-assisted P2P hole punching. It provides neither a proxy inbound nor a landing dialer.

> **When to use Nitrogen vs WireGuard Fake-TCP:** For standard overlay links, prefer `wireguard` (`transport: "faketcp"` or `"udp"`), which avoids TCP-over-TCP congestion interaction. Retain `nitrogen` as the backup real-TCP transport for paths with severe UDP/Fake-TCP reordering, strict TCP-only middleboxes, or low-entropy DPI links; intermediate routers bridging WireGuard and Nitrogen hops can enable `bgp.transitTcpPep` with `onlyOnTransportMismatch: true`.

- Each TCP stream uses a 1-RTT ephemeral X25519 handshake with forward secrecy. Authenticate with a 32-byte preshared key, pinned static X25519 keys or both.
- The default `15-to-17` low-entropy codec wraps authenticated batches of up to `32` records (`16,436 B` of plaintext). The cipher is `AES-256-GCM` by default or `ChaCha20-Poly1305`.
- A control stream and up to `16` data streams share one session. Optional `reliability` combines Cauchy Reed-Solomon recovery and packet duplication with a default `5 ms` receive window.

## Build and test

Use CMake 3.22 or later and a C++20 compiler. Run these commands from the repository root with a sibling Kerlico checkout at `../kerlico`. To fetch the SDK instead, use a fresh build directory and omit `-DKERLICO_SDK_DIR`. Select a branch or tag with `-DKERLICO_SDK_REF` (default `main`).

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD/../kerlico"
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error --timeout 180
./build/kerlico-nitrogen-server --version
```

## Configure and run

The standalone server reads the same format as `kerlico-server`. Edit [examples/config.json](examples/config.json) before checking the configuration with `-t` and starting the server. Set the sample addresses, `allowFrom`, BGP neighbors and key paths for your routers. Both ends must agree on `linkId`, authentication keys, `cipher` and `lowEntropy`. Use regular secret files with mode `0600`. The standalone binary includes only Nitrogen, so a `via` landing needs a server built with the corresponding landing module.

```bash
./build/kerlico-nitrogen-server -t -c examples/config.json
./build/kerlico-nitrogen-server -c examples/config.json
```

## Documentation

- [Protocol design, wire format, lifecycle and configuration](docs/design.md)
- [Kerlico system architecture](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md)

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
