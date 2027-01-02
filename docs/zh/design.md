# Nitrogen 设计

[English](../design.md) · [简体中文](design.md)

## 1. 适用范围

[Kerlico](https://github.com/kerlico/kerlico/blob/main/docs/zh/architecture.md) 在 `links.<name>` 下通过 `"protocol": "nitrogen"` 注册 `kerlico/nitrogen`。每条经过认证的 TCP 链路通过直连 TCP、已有落地或上游协助的 P2P 传输 IPv4/IPv6 中转报文和带内 MP-BGP 字节流。在混合传输组网中，Nitrogen 用作 UDP/Fake-TCP 存在严重乱序、中间盒严格仅放行真实 TCP 或需要低熵伪装链路时的真实 TCP 备用传输，而常规链路默认使用 `kerlico/wireguard`（`transport: "faketcp"` 或 `"udp"`）。

两端使用固定的 X25519 静态密钥（`privateKeyFile` 和 `peerPublicKey`）、32 字节预共享密钥（`pskFile`）或两者组合进行认证。每条连接都使用新的临时 X25519 密钥实现前向保密。承载层将记录合并为约 `16 KiB` 的帧，使用 `AES-256-GCM`（默认）或 `ChaCha20-Poly1305` 加密。默认开启的 `lowEntropy` 还启用 `15-to-17` 编码、可打印字符前导和后缀，以及握手分段写入。

模块仅为 `PeerLink` 和 `BgpByteChannel` 提供 `validate_link` 和 `make_link`，不提供代理入站 `InboundNode` 或落地拨号器 `Landing`。

以下功能不在协议范围内。

- UDP 传输、TLS/HTTPS 握手、X.509 证书、SNI/Host 域名头或固定明文协议前缀（如 `"IKETCP"`）。
- 明文分帧、自动降级协议或直接在 JSON 中填入密钥值。
- BGP 消息解析和路由选择。Nitrogen 将不作解析的 BGP 字节和已验证的 IPv4/IPv6 报文交给 SDK 的 `BgpEngine` 和 `FibRouter`。

## 2. 互操作性

Nitrogen 是 Kerlico 内部路由器互联协议（`kerlico/nitrogen/v3`）。两端均运行 `kerlico-server` 或 `kerlico-nitrogen-server`，使用相同的 16 字节 `linkId`、相互匹配的认证密钥（`pskFile` 或双方互配的 X25519 `privateKeyFile` 和 `peerPublicKey`，也可并用）、密码算法和 `lowEntropy` 设置。`tests/carrier_and_session.cpp`、`tests/link_e2e.cpp` 和 `tests/reliability.cpp` 覆盖线上统计特征（`popcount`、可打印 ASCII 比例、全部 256 个字节值、不同 PSK 的字母表差异、长度对 `mod 17` 和 `mod 8` 的余数分布、握手分段）、握手认证、对主动探测保持静默、多流 BGP/IP 复用和 `5 ms` 纠删恢复。测试路径包含直连 TCP、`via` 落地和 P2P 打洞 TCP 流。

## 3. 架构

```mermaid
flowchart TB
    MOD["src/module.cpp<br/>kerlico::modules::nitrogen()"]
    SESS["src/session.cpp<br/>NitrogenPeerLink + BgpByteChannel"]
    REL["src/reliability.cpp<br/>GF(2^8) Cauchy FEC + 1+1 PRP +<br/>5 ms 重排窗口"]
    CAR["src/carrier.cpp<br/>1-RTT PFS 握手<br/>16 KiB 批量 AEAD 与防重放缓存"]
    LE["src/low_entropy.cpp<br/>基于链路密钥的 15-to-17<br/>SWAR + AVX2 / NEON 编解码"]
    BSSL["kerlico-crypto (SDK BoringSSL)"]
    OUT["kerlico-outbound (SDK)<br/>直连 TCP、P2P 或落地流"]

    CONF["src/carrier_config.cpp<br/>凭据文件和链路密钥"]
    TCP["src/tcp_stream.cpp<br/>套接字所有权与对端 ACL"]
    FLOW["src/flow.cpp<br/>流亲和性与槽位缓存"]
    IP["src/packet.hpp<br/>记录字段与 IP 报文校验"]
    MOD --> CONF
    MOD --> TCP
    CONF --> BSSL
    CONF --> LE
    SLOT["src/slot_stream.hpp<br/>槽位队列与关闭"]
    CAND["src/candidate_registry.hpp<br/>监听器名额与超时"]
    SESS --> CAND
    SESS --> SLOT
    SLOT --> CAR
    SESS --> TCP
    SESS --> FLOW
    SESS --> IP
    REL --> IP
    MOD --> SESS
    SESS --> REL
    SESS --> CAR
    SESS --> OUT
    CAR --> LE
    CAR --> BSSL
    LE --> BSSL
```

`NitrogenPeerLink` 管理流、排队、存活检测，以及 `64 KiB` BGP 重传环和 `256 KiB` 接收环。`CarrierSession` 和 `LowEntropyTable` 负责每条流的分帧与加密。

| 文件 | 职责 |
|---|---|
| `src/module.cpp` | `kerlico::modules::nitrogen()` 注册 `validate_link` 和 `make_link`。模块先检查链路、承载层和可靠传输的 JSON 配置，再打开密钥文件。 |
| `src/carrier_config.cpp/.hpp` | 加载 `0600` 密钥文件、解码密钥并派生 `K_root` 和链路专用的 `LowEntropyTable` |
| `src/candidate_registry.hpp` | `CandidateRegistry` 以弱引用跟踪候选流，超时为 `10 s`。监听器接纳连接时即由 `CandidateGuard` 持有名额，再将其移交工作线程。启动失败、建连失败或移交槽位时均归还名额。链路在 `mu_` 保护下收集超时的流，解锁后中止其 I/O。 |
| `src/slot_stream.hpp` | 每个 `SlotStream` 独占其承载连接、支持 `9,216 B` 复用的 SFQ 发送队列以及 CoDel 常驻队列 AQM（`250 ms` 驻留 / `300 ms` 周期 / `1.5 MiB` 下限）。写线程在 I/O 前释放 `tx_mu`。替换连接时，只有当前控制槽位能推进链路的 BGP 发送偏移。 |
| `src/tcp_stream.cpp/.hpp` | 直连 TCP 套接字、监听设置、连接取消、映射型 IPv4 地址规范化和 `allowFrom` 检查 |
| `src/packet.hpp` | 会话记录和恢复记录共用的大端序字段读写、IP 报文长度精确检查 |
| `src/flow.cpp/.hpp` | 识别分片的流签名和用于数据槽位选择的定长 `BoundedFlowCache` |
| `src/low_entropy.hpp/.cpp` | `LowEntropyTable::from_psk` 使用确定性的 `HKDF-SHA256` 和无偏 ChaCha20 抽样，为每条链路从 `190` 个候选字节中选取 `94` 个可打印或空白 ASCII 字节及 `34` 个低汉明重量的二进制成帧字节，构成 128 符号字母表（`mean popcount ~ 3.29`，`73.44%` 可打印或空白）。每个会话使用 ChaCha20 Fisher-Yates 置换和 512 项原始字节位置表。64 位 SWAR、x86_64 AVX2 和 ARM64 NEON 的 `vqtbl4q_u8` / `vbslq_u8` 路径提供逐位一致的 `15-to-17` 编解码 |
| `src/carrier.hpp/.cpp` | 处理过滤过的 12 字节可打印 ASCII 前导和每条连接独立的握手编解码。1-RTT 临时 X25519 前向保密握手（`M1 -> M2`）带 `36..99` B 已认证的可打印 ASCII 后缀（可选 `\r\n` 结尾）和初始 TCP 分段写入。还负责三期各 `4,096` 项的单调时钟 `nonce_i` 防重放缓存、随机时限内静默读取探测、ChaCha20 的 24 位报头掩码流、`16,436` B 多记录批量 AEAD（`AES-256-GCM` / `ChaCha20-Poly1305`），并在接收失败后持续拒收 |
| `src/session.hpp/.cpp` | `NitrogenPeerLink` 和 `BgpByteChannel` 执行 TCP 与 P2P 的 `allowFrom` 访问控制（支持双栈 `::ffff:a.b.c.d` 匹配），限制每个 IP 的待处理握手数，管理槽位接入与切换、按额度控制的 `64 KiB` / `256 KiB` BGP 环、最多 `32` 条记录的合并发送、按拥塞程度和承载路径调度、队列迁移、缓冲积压时的存活检测及密钥使用上限 |
| `src/reliability.hpp/.cpp` | 按高低半字节拆分的 SIMD（x86_64 AVX2/SSSE3 与 ARM64 NEON）`GF(2^8)` Cauchy Reed-Solomon 编解码、立即发送系统码原始分片的 `ReliabilitySender`（`adaptive` / `fec` / `duplicate`）、逐位滑动的 `65,536` 位去重位图与 `2^62` / `+65,536` 序号限制、`8,192` 槽重排环、`O(1)` `1,024` 组 FEC 环，以及按 `windowMs`（`1..200 ms`，默认 `5 ms`）限制等待时间的 `ReliabilityReceiver` |

监听器先分配工作线程的链表节点，再创建线程。分配或启动失败时，监听器归还名额并关闭候选流。若槽位已经发布，启动失败会按 I/O 失败流程回收该槽位。等待工作线程退出时不持有 `workers_mu_`。

## 4. 报文格式

### 基于链路密钥的 `15-to-17` 编码（`lowEntropy: true`）

1. 不计后缀，编码使每帧体积增加 `13.33%`。填充位于明文内部，使掩码报头、密文和标签（`3 B + plain_len + 16 B = plain_len + 19`）共占 `15 * G` 字节。编码器输出 `17 * G` 字节。
   - 将字节 `0..13`（`2 x 56` 位）拆成十六个 7 位索引，映射到由链路密钥确定、每个会话用 ChaCha20 置换的 128 符号字母表（`LowEntropyTable::from_psk`）。每个链路密钥从 `190` 个候选字节中确定性地选取 `94` 个可打印或空白 ASCII 字节和 `34` 个低汉明重量二进制成帧字节（`popcount` 之和为 `419..425`，`mean popcount` 在 `[3.27, 3.32]` 内）。不同链路不共用固定的 128 字节子集。
   - 将均匀分布的密文字节 `14` 原样插入位置 `p = raw_pos_at(frame_seq, g) in 0..16`。每个方向的 `raw_pos[512]` 由 ChaCha20 派生，再通过黄金比例乘法与 64 位 `frame_seq` 混合。流中非周期位置会出现全部 `256` 个字节值（`0x00..0xFF`），帧体的 `mean popcount` 目标低于 `3.36`，可打印或空白 ASCII 比例高于 `71%`。
2. 加掩码的 24 位报头同时携带 `plain_len` 和按字节计的 `outer_suffix_len`。后缀长度按整数均匀抽样。握手的 `36..99` B 有 `64` 种取值，默认数据帧的 `0..16` B 或 `0..33` B 分别有 `17` 或 `34` 种取值。后缀从全部 `95` 个可打印 ASCII 字符（`0x20..0x7E`）中均匀选取，末尾可带 `\r\n`。满载 `15-to-17` 帧（帧体 `18,649` B，加 `0..33` B 后缀）的长度对 `mod 17` 余数均匀分布，且覆盖 `mod 8` 的所有余数。

### 握手帧（`M1` 和 `M2`）

| 消息 | 外层报文布局（`lowEntropy: true`） | AEAD 加密前的明文 |
|---|---|---|
| `M1` (拨号端 → 监听端) | `preamble_i[12] (printable ASCII 0x21..0x7E) \|\| 15-to-17(masked_hdr24[3] \|\| AEAD(K_m1, AD=preamble_i\|\|masked_hdr24, plain_1) \|\| tag[16]) \|\| auth_printable_suffix[36..99]` | `nonce_i[16] \|\| E_i[32] \|\| be64(unix_sec)[8] \|\| inner_pad_len[1] \|\| rand_pad[0..89]` |
| `M2` (监听端 → 拨号端) | `preamble_r[12] (printable ASCII 0x21..0x7E) \|\| 15-to-17(masked_hdr24[3] \|\| AEAD(K_m2, AD=preamble_r\|\|masked_hdr24, plain_2) \|\| tag[16]) \|\| auth_printable_suffix[36..99]` | `nonce_r[16] \|\| E_r[32] \|\| ee_confirm[16] \|\| inner_pad_len[1] \|\| rand_pad[0..89]` |

每条连接的 `preamble[12]` 会过滤可能与 HTTP、SSH 或 SIP 解析器前缀冲突的起始标记。它作为 `HKDF-SHA256` 的盐，配合 `K_root` 派生一次性的 `aead_key`、`hdr_mask24` 和 `suffix_key`，并为该连接置换链路专用的 `LowEntropyTable`。开启编码（`lowEntropy: true`）时，`M1` 和 `M2` 分别通过连续 `2` 或 `3` 次 TCP `write()` 发出，中间不休眠。分段长度从 `16..55` B 和 `24..63` B 中均匀抽取，每个区间的取值个数都是 8 的整数倍。

### 握手后的批量传输帧

| 层次 | 布局 |
|---|---|
| 编码前的帧体 (`15 * G` B ，`lowEntropy: true` 时) | `masked_hdr24[3] \|\| ciphertext[plain_len] \|\| tag[16]`，其中 `hdr24 = (0x5 << 21) \| (outer_suffix_len << 15) \| plain_len`  由 `CRYPTO_chacha_20` 密钥流掩码处理，处理后作为 AEAD 关联数据 |
| 线上帧 | `15-to-17(raw_body)[17 * G] \|\| printable_suffix[outer_suffix_len]` （或在 `lowEntropy: false` 时使用 `raw_body \|\| rand_suffix[outer_suffix_len]`） |

### 批次内的逻辑记录

每条记录以 1 字节类型和 2 字节大端序消息体长度（最大 `16,383 B`）开头。`PAD_END` 省略长度字段。

| 类型（十六进制） | 消息体字段（大端序） | 可用槽位和用途 |
|---|---|---|
| `00 PAD_END` | 到帧尾的随机字节 | 结束批次内的记录列表，不带 2 字节长度字段 |
| `01 OPEN` | `count:u8 (0..16), mtu:u16 (1280..9000)[, flags:u8]` | 拨号端发起的 `slot = 0` 初始流，`flags = 0x01` 协商 `reliability` |
| `02 OPEN_OK` | `sid[16], count:u8, mtu:u16[, ackFlags:u8]` | 监听端协商 `min(count)` 和 `min(mtu)` 并回传能力标记 |
| `03 ATTACH` | `sid[16], slot:u8, generation:u64, rxNext:u64` | 专用数据槽位 `1..16`（`rxNext = 0`）或替换 `slot = 0` |
| `04 ATTACH_OK` | `sid[16], slot:u8, generation:u64, rxNext:u64` | 监听端确认槽位代次，并回传自身 `slot = 0` 的 `rxNext` |
| `10 BGP_DATA` | `offset:u64, bytes[1..16375]` | `slot = 0` 上连续的 BGP 字节流 |
| `11 BGP_ACK` | `rxNext:u64` | `slot = 0` 上受流量控制的 BGP 窗口累计确认 |
| `20 PING`, `21 PONG` | `token:u64` | 同一条流的存活检测或 `telemetryRouting` RTT 探测 |
| `22 REPLACE` | 空 | 监听端提示在软换钥时替换流 |
| `40 IPv4`、`60 IPv6` | 经验证的完整 IP 报文，长度 `<= negotiated_mtu` | `count == 0` 时用 `slot = 0`，`count > 0` 时用 `slot = 1..count` |
| `43 REL_DATA` | `seq:u64, group:u32, shard:u8, maxK:u8, parityM:u8, flags:u8, ip_pkt` | 系统码原始数据帧，`1+1` 复制报文使用 `group = 0` |
| `44 REL_PARITY` | `baseSeq:u64, group:u32, parityIdx:u8, actualK:u8, parityM:u8, maxK:u8, coded[10 + maxIpLen]` | 针对虚拟分片 `[be64(seq_i) \|\| be16(len_i) \|\| ip_pkt_i \|\| 0..0]` 的 `GF(2^8)` Cauchy RS 校验分片 |

## 5. 握手与会话生命周期

```mermaid
sequenceDiagram
    participant D as 拨号端
    participant L as 监听端
    D->>L: 分段发送 M1（可打印 preamble_i、基于链路密钥的 15-to-17 帧体、认证后缀）
    Note over L: 用 preamble_i 派生 M1 一次性密钥<br/>验证 AEAD、后缀、±300s 时钟偏差和 3x4096 项 nonce 缓存<br/>任一验证失败时均在随机时限内静默读取，不回复
    L-->>D: 分段发送 M2（可打印 preamble_r、基于链路密钥的 15-to-17 帧体、认证后缀）
    D->>L: 加密的 OPEN(count, mtu[, flags])
    L-->>D: 加密的 OPEN_OK(sid, min_count, min_mtu[, ackFlags])
    opt 专用数据槽位（count 为 1..16）
        D->>L: 新一轮 M1..M2 握手后发送 ATTACH(sid, slot, gen=1, rxNext=0)
        L-->>D: ATTACH_OK(sid, slot, gen=1, rxNext=0)
    end
    D->>L: 在 slot 0 发送 BGP_DATA，并批量发送 IP 报文
    L-->>D: 在 slot 0 返回 BGP_ACK，并发送反向流量
```

当 `count == 0` 时，`OPEN_OK` 立即允许 `slot = 0` 在单条 TCP 连接上同时转发 BGP 和 IP。若 `count > 0`（默认 `4`），收到 `OPEN_OK` 后链路进入 `Binding`，`slot = 1..count` 中任一槽位首次收到 `ATTACH_OK` 后转为 `Ready`。

```mermaid
stateDiagram-v2
    [*] --> Down
    Down --> Binding : 接受 OPEN，启用数据槽位
    Down --> Ready : OPEN_OK (count == 0)
    Binding --> Ready : 首个数据槽位接入
    Binding --> Down : 建立连接超过 10s 或 slot 0 断开
    Ready --> NoData : 最后一个专用数据槽位断开
    NoData --> Ready : 数据槽位重新接入
    NoData --> Down : slot 0 断开
    Ready --> Recovering : slot 0 断开，已启用恢复
    Ready --> Down : slot 0 断开，未启用恢复
    Recovering --> Ready : ATTACH(slot=0) 的偏移仍在环形缓冲区内
    Recovering --> Down : 宽限期结束、偏移无效或已无数据槽位
    Down --> [*] : stop()
```

首次失去 `slot = 0` 时开始计算 `fastFailoverMs` 时限。重试不会延长时限。多流会话需至少保留一个可用的数据槽位才能恢复。

`"both"` 模式下，链路同时运行监听与拨号线程。若双方在尚未建链时并发发起 `OPEN`，配置 X25519 静态密钥时公钥字典序较大的一方胜出，仅使用 PSK 时已认证 `M1` 中 16 字节 `nonce_i` 较大的一方胜出；胜方担任当前会话的拨号端并负责数据槽位接入与软换钥替换，败方中止自身出站尝试并接受对端入站 `OPEN`。会话彻底断开后，双方重新启动拨号。

## 6. 数据面

每个已绑定的 `SlotStream` 有一个接收线程和一个归其所有的发送线程，两者均使用 `1 MiB` 栈的 `CompactThread`，各自独占密码状态。直连 TCP 套接字采用 `tune_tcp_socket`（`TCP_NODELAY`、`SO_NOSIGPIPE` 和可用时的内核 BBR）。`streams == 0` 时，`TCP_NOTSENT_LOWAT` 上限为 `64 KiB`。直连流读取使用配置了 `SO_RCVTIMEO`（`100 ms`）和 `SO_SNDTIMEO`（`250 ms`）的 `::recv()`，关闭时由 `::shutdown(SHUT_RDWR)` 唤醒。

```mermaid
flowchart TB
    BGP["BgpByteChannel::try_write<br/>按额度控制的 64 KiB 发送环"] --> PRI["槽位 0 按严格优先级发送<br/>1. ACK / PING / REPLACE<br/>2. BGP_DATA 分块<br/>3. 合批 IP 报文"]
    FIB["PeerLink::send_ip_packet<br/>精确校验 IPv4 / IPv6 长度"] --> HASH["带密钥的 SipHash-2-4<br/>5 元组或 frag_id，遍历 IPv6 扩展头"]
    HASH --> CACHE["4096 项、4 路组相联流缓存<br/>用 HRW 哈希选择可用槽位"]
    CACHE -->|"count == 0"| PRI
    CACHE -->|"count 为 1..16"| DTX["数据槽位 1..N 的发送队列<br/>最多合并 32 包 / 16 KiB"]
    PRI --> SEAL["掩码 hdr24、AEAD 和 15-to-17 编码<br/>附加 0..33 B 可打印后缀"]
    DTX --> SEAL
```

图中为默认编码路径。队列里只有一个报文时，合批等待时间为 `0 us`。小于 `512 B` 的帧可以添加随机内部填充。若已有多条记录排队，发送线程每次取锁最多弹出 `4` 个帧（总计 `<= 64 KiB`，单帧最多 `32` 条记录或 `16,436 B`），原位完成 AEAD 封装与编码后合并为一次流写入。直连路径的默认后缀范围为 `0..33 B`，共 `34 = 2 * 17` 种选择，可覆盖全部 `17` 个余数。

- `BgpByteChannel` 将重传恢复偏移量（`rx_next_`）和窗口额度（`tx_acked_`，上限为 `rx_read_offset_ + 192 KiB`）分开管理，并在控制队列中为合并的 `BGP_ACK` 预留空间，避免 `slot = 0` 无中断重连时溢出 `256 KiB` 接收环。槽位发送线程实际向套接字写入 `PING` 时才开始计算探测时限。如果上传缓冲区积压，已认证报文的接收时间戳持续前移就能延长存活时限。
- `streams: 1..16` 时，未分片的 TCP/UDP/SCTP 报文按 `(src, dst, proto, sport, dport)` 散列，分片的 IPv4/IPv6 报文按 `(src, dst, proto, frag_id)` 散列。处于写背压（单次写入持续 `>= 25 ms` 或排队字节达到 `>= 512 KiB`，单槽位 SFQ 预算上限 `3,072` 包 / `4 MiB`）的槽位排序在未拥塞槽位之后，缓存的流在空闲间隔达到 `250 ms`（Flowlet 边界）时重新平衡到未拥塞槽位，`PeerLinkTxWave` 在 `tx_mu` 锁外准备报文拷贝并按波次一次性入队唤醒。槽位关闭后，尚未发出的记录转移到可用的承载连接。`stripeLandings` 将槽位分散到不同的 `via` 落地端点。
- 在自适应模式下启用 `reliability` 后，系统码原始帧 `REL_DATA` 立即发送，同时计算 `1..4` 个 `GF(2^8)` Cauchy Reed-Solomon 校验分片（`REL_PARITY`）。长度 `<= smallPacketBytes` 的报文采用 `1+1` 复制。接收端使用覆盖 `65,536` 个报文的逐位滑动去重位图和默认窗口为 `5 ms` 的按序交付环形缓冲区。

## 7. 配置

SDK 将 `links.<name>` 传给 `nitrogen`。将 `protocol` 设为 `"nitrogen"`。`settings.allowFrom` 和 `settings.reliability` 是对应顶层字段的别名，同一字段的两种写法不能同时使用。

| 字段 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `mode` | 字符串 | 未启用 `p2p` 时可省略推断 | `"both"`、`"dial"` 或 `"listen"`。非 P2P 链路省略时，同时设置 `listen` 与 `address` 推断为 `"both"`，仅设 `address` 推断为 `"dial"`，仅设 `listen` 推断为 `"listen"`。启用 `p2p` 时必须显式指定 `"dial"` 或 `"listen"` |
| `address` / `listen` | 字符串 | 按模式必填（启用 `p2p` 时除外） | 拨号目标主机名或 IP（`"dial"` 与 `"both"`）及监听端 IP 字面量（`"listen"` 与 `"both"`） |
| `port` | 数值 | 未启用 `p2p` 时必填 | `1..65535`，启用 `p2p` 时可以为 `0` 或省略。在 `"dial"` 与 `"both"` 中为对端目标端口，在 `"listen"` 中为本机监听端口 |
| `listenPort` | 数值 | `port` | 可选的 `1..65535` 本机监听端口，用于 `"both"`（省略时默认等于 `port`）或 `"listen"`（与 `port` 同设时须一致），`"dial"` 模式禁止设置 |
| `allowFrom` | 字符串数组 | — | 可选的源地址允许列表，支持 IPv4、IPv6、映射为 IPv6 的 IPv4 地址（`::ffff:a.b.c.d`）字面量及 CIDR。适用于 `"listen"` 和 `"both"` 模式，在直连 TCP 和 `p2p` 入站监听创建握手线程前检查 |
| `via` | 字符串 | — | `"landing"` 或 `"landing:<name>"`，用于 `"dial"` 和 `"both"` 的出站拨号，不能与 `p2p` 并用 |
| `p2p` | 对象 | — | 可选的上游辅助双栈 IPv6 / NAT1 / DDNS P2P 打洞配置 |
| `streams` | 数值 | `4` | `0` 表示共用一条 TCP 流（`keepaliveSec = 60, holdTimeSec = 180`），`1..16` 表示开设 `slot = 0` 和 `streams` 个数据槽位（`keepaliveSec = 30, holdTimeSec = 90`） |
| `mtu` | 数值 | `1360` | 内层 IP MTU 范围为 `1280..9000`，协商结果为 `min(dialer, listener)` |
| `probeIntervalMs` | 数值 | 活跃时 `1000`，空闲时 `10000..30000` | 收到入站流量时抑制探测，有出站流量等待对端响应时按 `1000 ms ± 25%` 探测。若未显式指定 `probeIntervalMs`，空闲静默期间在 `10..30 s` 内均匀随机选取间隔 |
| `probeTimeoutMs` | 数值 | `3000` | 必须严格大于 `probeIntervalMs` |
| `fastFailoverMs` | 数值 | `1500` | `slot = 0` 控制流恢复宽限期（`>= 0`） |
| `reliability` | 对象 | 关闭 | 可选的 Cauchy RS FEC 和 `1+1` 复制，接收窗口默认为 `5 ms` |

`src/module.cpp` 检查 `links.<name>.settings`，拒绝未知字段。验证配置时检查密钥路径字符串，创建链路时才打开文件。

| 字段 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `linkId` | 字符串 | 必填 | 恰好 32 位十六进制数（16 字节），绑定到 `K_root` |
| `pskFile` | 字符串 | 未设置静态密钥时必填 | 权限为 `0600` 的普通文件，保存用 44 个字符的规范 Base64 表示的 32 字节共享密钥。可单独使用或配合 X25519 静态密钥使用 |
| `privateKeyFile` | 字符串 | 可选，须与 `peerPublicKey` 成对 | 权限为 `0600` 的普通文件，保存用 44 个字符的规范 Base64 表示的 32 字节 X25519 静态私钥 |
| `peerPublicKey` | 字符串 | 可选，须与 `privateKeyFile` 成对 | 固定的对端 X25519 静态公钥，32 字节，用 44 个字符的规范 Base64 表示 |
| `cipher` | 字符串 | `"aes-256-gcm"` | `"aes-256-gcm"` 或 `"chacha20-poly1305"` |
| `lowEntropy` | 布尔值 | `true` | 启用基于链路密钥的 `15-to-17` 编码、可打印前导与后缀及握手分段写入。两端可以同时设为 `false`，例如嵌套在加密的 `via` 落地中时 |
| `paddingMax` | 整数 | 直连 `64`，`via` 为 `16` | `0..255`。限制 `< 512 B` 帧的随机内部填充，并将数据后缀限制在 `0..33 B` 内 |
| `rekeySeconds` | 整数 | `3600` | `1..604800`。达到时间预算的 `81%..99%` 或 `2^23` 帧时开始替换流。硬上限为 `2^24` 帧 |

可选对象 `reliability` 支持以下字段。

| 字段 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `enabled` | 布尔值 | 提供对象时为 `true` | 省略对象即关闭恢复。`mode: "off"` 不能与 `enabled: true` 并用 |
| `mode` | 字符串 | `"adaptive"` | `"adaptive"`、`"fec"`、`"duplicate"` 或 `"off"` |
| `windowMs` | 整数 | `5` | 接收和重排窗口为 `1..200` ms |
| `flushMs` | 整数 | `min(2, windowMs)` | 发送未满组的校验分片前最多等待 `1..50` ms，不能超过 `windowMs` |
| `jitterBufferMs` | 整数 | `0` | 交付延迟为 `0..20` ms，不能超过 `windowMs` |
| `dataShards` | 整数 | `4` | `2..16` 个数据分片 |
| `parityShards` | 整数 | `1` | `1..4` 个校验分片 |
| `smallPacketBytes` | 整数 | `256` | `0..1500` 字节，自适应模式下的复制阈值，含等于阈值的报文 |
| `stripeLandings` | 布尔值 | `true` | 将槽位分散到多个 `via` 端点，并为 `slot = 0` 提供故障切换 |

## 8. 安全注意事项

启用编码时，`carrier_server_handshake` 验证可打印前导。握手过程派生一次性密钥，验证 AEAD 消息体（`AD = preamble || masked_hdr24`）和后缀（`suffix_key`）。在 `CarrierReplayCache::mu_` 保护下，检查无符号 `unix_sec` 是否处于单调不回退时钟的 `±300 s` 内，并在三个轮换的 `300 s` 时间桶中检查 `nonce_i[16]`。每个桶有 `4,096` 个名额，覆盖整个 `600 s` 有效期。

不完整的探测（`< 160 B`）、认证失败和重放输入（测试中为 `>= 160 B`）共用随机静默读取时限 `[probe_tarpit_ms, 2 * probe_tarpit_ms]`（默认 `3000..6000 ms`），响应均为 `0` 字节。监听端允许每个源 IP 最多 `8` 个待处理握手，总数不超过 `32` 个。

每条 TCP 流都执行新的临时 X25519 交换，将结果 `ee` 和 `K_root`、`nonce_i`、`nonce_r` 一起送入 `HKDF-SHA256`。遇到分帧或 AEAD 错误后，`CarrierSession` 永久置位 `rx_failed_`。`ReliabilityReceiver` 拒绝 `seq >= 2^62` 或跳幅 `> +65,536` 的序号，并在重置前隔离会话代次。密钥必须是规范 Base64 编码的非零值，存放在权限为 `0600` 的普通文件中。用 `OPENSSL_cleanse` 清除临时密钥、线程 CSPRNG 池、查找表和临时缓冲区。错误、API 响应和日志均不得包含密钥值或文件路径。

## 9. 测试

| 测试 | 覆盖范围 |
|---|---|
| `nitrogen_carrier_and_session` | 交替模拟内存分配失败和线程创建失败，连续 32 次后检查每条失败的流仅中止一次，下一条流能启动工作线程。 |
| `nitrogen_carrier_and_session` | 候选流超时与移交、每个源地址及整个监听器的名额上限、无对端地址的流归还名额 |
| `nitrogen_carrier_and_session` | 队列所有权与优先级、BGP 环形缓冲区回绕、槽位退出与队列迁移 |
| `nitrogen_carrier_and_session` | 统计 `1.1 MiB` 的传输样本。每字节平均置位数在 `[3.15, 3.38)` 内，可打印 ASCII 占比超过 `70%`，香农熵不高于 `7.30`，所有字节值 `0x00` 至 `0xFF` 均出现。 |
| `nitrogen_carrier_and_session` | 握手、小 ACK 和 `16 KiB` 大批次的长度对 `17` 和 `8` 取模后分布均匀。连续可打印字符至少达到 `36 B`。另检查握手分两段或三段写入的分布。 |
| `nitrogen_carrier_and_session` | `LowEntropyTable::from_psk` 按 PSK 区分字母表，AVX2、NEON 与标量编解码逐位一致，拥塞优先槽位选择与 `250 ms` Flowlet 切换 |
| `nitrogen_carrier_and_session` | `CarrierReplayCache` 处理时钟回退、`UINT64_MAX` 和三桶保留 `600 s`。小于 `160 B` 与不小于 `160 B` 的输入使用相同的静默读取时限。 |
| `nitrogen_carrier_and_session` | 部分写入返回 `Again` 后不重复发送、`rx_failed_` 持续生效、双栈 `allowFrom` 对 `::ffff:` 和 `::/0` 的匹配，以及建连期间或刚建连时立即拒绝连接 |
| `nitrogen_carrier_and_session` | `slot = 0` 无中断重连时 `256 KiB` BGP 接收环饱和、`0600` 文件权限、密钥脱敏和文件描述符数量守恒 |
| `nitrogen_link_e2e` | 单流 `pskFile` 链路（`streams: 0`）、多流混合 `X25519 + pskFile` 链路（`streams: 2`）、3 台服务器经上游辅助的 NAT1/IPv6 P2P 打洞建立横向 BGP 邻接（`p2pAssist` 和 `links.<name>.p2p`）、P2P 监听端执行 `allowFrom`，以及对称 `"both"` 碰撞消解、反向自愈、入站 `allowFrom` 和无损软换钥 |
| `nitrogen_reliability` | `GF(2^8)` 半字节拆分 SIMD 与多项式参考实现对照、变长 Cauchy RS 矩阵恢复 4 个擦除分片、双槽位 `450 ms` TCP 冻结故障注入（丢包率 `0%`，恢复时间 `< 5 ms`）、`5 ms` 缺口超时和 `jitterBufferMs` 截止时间刷新、`seen_bitmap_` 在非 64 位对齐的 `+65,500..65,535` 处回绕、拒绝 `UINT64_MAX` 和超大 `seq` 拒绝服务输入、自适应 `1+1` PRP 与 Cauchy FEC、多落地 `stripeLandings` 和 `slot = 0` 无中断故障切换，以及 Jumbo MTU（`4000 B`）FEC、扩展 `windowMs`/`flushMs` 与 `1,024` 组 `O(1)` 环回绕 |

## 10. 性能

`LowEntropyTable::encode_groups` 用 3 组 64 位 SWAR 掩码和移位将两个 `56` 位半块拆为十六个 `7` 位通道，在 x86_64 AVX2（每轮并发处理 `2` 组 `30 -> 34 B`）或 ARM64 NEON `vqtbl4q_u8` 双表查找上映射全部 16 个由链路密钥确定的低熵符号，再将第 15 个原始密文字节插入 `raw_pos_at(frame_seq, g)`（帧体增加 `13.33%`，`lowEntropy: false` 时为 `0%`）。`decode_groups` 提取全部 16 个低熵通道，并通过 256 位 AVX2 或四组分区 NEON `vqtbl4q_u8` 寄存器查表验证、转换全部 256 个字节值。高吞吐传输时，`PeerLinkTxWave` 在 `tx_mu` 锁外准备报文拷贝并按波次一次性唤醒数据槽位，`run_slot_tx` 每次取锁最多弹出 `4` 个帧（`<= 64 KiB`，单帧最多 `32` 包或 `16,436` B）原位封装并通过单次 `write()` 合并写出，稀疏单包则保持 `0 us` 等待；流选择采用零堆分配的 `4,096` 项 4 路组相联 SipHash-2-4 缓存与 `250 ms` Flowlet 均衡。测量方法、套接字参数与链路集成模型见 [docs/zh/optimization.md](https://github.com/kerlico/kerlico/blob/main/docs/zh/optimization.md) 和 [docs/zh/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/zh/architecture.md)。

批量传输时，`run_slot_tx` 每次 AEAD 加密和 `write()` 系统调用最多合并 `32` 个排队报文（`<= 16,436` B），稀疏单包的合批等待时间为 `0 us`。流选择使用固定的 `4,096` 项四路组相联 SipHash-2-4 缓存，稳定运行时不分配堆内存。共享测量方法、套接字调优参数和链路集成模型见[优化指南](https://github.com/kerlico/kerlico/blob/main/docs/zh/optimization.md)和[系统架构](https://github.com/kerlico/kerlico/blob/main/docs/zh/architecture.md)。
