# Nitrogen design

[English](design.md) · [简体中文](zh/design.md)

## 1. Scope

[Kerlico](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md) registers `kerlico/nitrogen` under `links.<name>` with `"protocol": "nitrogen"`. Each authenticated TCP link carries IPv4/IPv6 transit packets and an in-band MP-BGP byte stream over direct TCP, an existing landing or upstream-assisted P2P. In mixed-transport overlays, Nitrogen serves as the real-TCP backup transport for paths with severe UDP/Fake-TCP reordering, strict TCP-only middleboxes, or low-entropy DPI links, while `kerlico/wireguard` (`transport: "faketcp"` or `"udp"`) serves as the default datagram transport.

Peers authenticate with pinned static X25519 keys (`privateKeyFile` and `peerPublicKey`), a 32-byte preshared secret (`pskFile`) or both. Each connection uses fresh ephemeral X25519 keys for forward secrecy. The carrier batches records into roughly `16 KiB` frames with `AES-256-GCM` (default) or `ChaCha20-Poly1305`. By default `lowEntropy` also enables `15-to-17` encoding, printable preambles and suffixes, and segmented handshake writes.

The module exposes only `validate_link` and `make_link` for `PeerLink` and `BgpByteChannel`. It has no proxy `InboundNode` or `Landing` dialer.

The following features are outside the protocol’s scope.

- UDP transport, TLS/HTTPS handshakes, X.509 certificates, SNI/Host domain headers, or static cleartext protocol magic prefixes (such as `"IKETCP"`).
- Cleartext framing, automatic protocol downgrade, or inline secret values in JSON configuration.
- BGP message parsing and route selection. Nitrogen passes opaque BGP bytes and validated IPv4/IPv6 packets to the SDK’s `BgpEngine` and `FibRouter`.

## 2. Interoperability

Nitrogen is Kerlico's internal router-to-router peer-link protocol (`kerlico/nitrogen/v3`). Both peers run `kerlico-server` (or `kerlico-nitrogen-server`) sharing a 16-byte `linkId` and matching authentication keys (`pskFile` and/or reciprocal X25519 `privateKeyFile` + `peerPublicKey`), cipher selection, and `lowEntropy` setting. `tests/carrier_and_session.cpp`, `tests/link_e2e.cpp`, and `tests/reliability.cpp` verify wire statistics (`popcount`, printable ASCII density, full 256-byte histogram coverage, per-PSK alphabet distinctness, `mod 17` and `mod 8` length uniformity, and handshake segmentation), handshake authentication, unified active-probe silence, multi-stream BGP/IP multiplexing, and `5 ms` erasure recovery across direct TCP, `via` landings, and P2P hole-punched TCP streams.

## 3. Architecture

```mermaid
flowchart TB
    MOD["src/module.cpp<br/>kerlico::modules::nitrogen()"]
    SESS["src/session.cpp<br/>NitrogenPeerLink + BgpByteChannel"]
    REL["src/reliability.cpp<br/>GF(2^8) Cauchy FEC + 1+1 PRP +<br/>5 ms reorder window"]
    CAR["src/carrier.cpp<br/>1-RTT PFS handshake +<br/>16 KiB batched AEAD + replay cache"]
    LE["src/low_entropy.cpp<br/>Link-keyed 15-to-17 SWAR + AVX2 / NEON codec"]
    BSSL["kerlico-crypto (SDK BoringSSL)"]
    OUT["kerlico-outbound (SDK)<br/>direct TCP, P2P, or landing stream"]

    CONF["src/carrier_config.cpp<br/>credential files and link keys"]
    TCP["src/tcp_stream.cpp<br/>socket ownership and peer ACLs"]
    FLOW["src/flow.cpp<br/>flow affinity and slot cache"]
    IP["src/packet.hpp<br/>record fields and IP validation"]
    MOD --> CONF
    MOD --> TCP
    CONF --> BSSL
    CONF --> LE
    SLOT["src/slot_stream.hpp<br/>slot queues and shutdown"]
    CAND["src/candidate_registry.hpp<br/>listener capacity and deadlines"]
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

`NitrogenPeerLink` manages streams, queueing, liveness and the `64 KiB` BGP retransmission ring and `256 KiB` receive ring. `CarrierSession` and `LowEntropyTable` own per-stream framing and encryption.

| File | Role |
|---|---|
| `src/module.cpp` | `kerlico::modules::nitrogen()` registers `validate_link` and `make_link`. The module checks link, carrier and reliability JSON before opening any secret files. |
| `src/carrier_config.cpp/.hpp` | Loads `0600` key files, decodes keys and derives `K_root` and the link-specific `LowEntropyTable` |
| `src/candidate_registry.hpp` | `CandidateRegistry` tracks the `10 s` deadline with weak stream references. `CandidateGuard` owns the listener reservation from admission through worker startup and releases it on failure or slot handoff. The link collects expired streams under `mu_` and aborts them after unlocking. |
| `src/slot_stream.hpp` | Each `SlotStream` owns its carrier, `9,216 B`-recycled SFQ transmit queues, and CoDel standing-queue AQM (`250 ms` sojourn / `300 ms` interval / `1.5 MiB` floor). The writer releases `tx_mu` before I/O. On replacement, only the current control slot can advance the link’s BGP cursor. |
| `src/tcp_stream.cpp/.hpp` | Direct TCP sockets, listener setup, connection cancellation, mapped IPv4 normalization and `allowFrom` checks |
| `src/packet.hpp` | Shared big-endian field access and exact IP length checks for session and recovery records |
| `src/flow.cpp/.hpp` | Fragment-aware flow signatures and the bounded `BoundedFlowCache` for data slot selection |
| `src/low_entropy.hpp/.cpp` | `LowEntropyTable::from_psk` deterministic `HKDF-SHA256` + unbiased ChaCha20 selection of a per-link 128-symbol low-Hamming-weight / printable-ASCII alphabet (`94` printable/whitespace ASCII + `34` low-weight binary framing bytes across `190` candidates, `mean popcount ~ 3.29`, `73.44%` printable/whitespace), per-session ChaCha20 Fisher-Yates permutation + 512-slot raw-lane schedule, and bit-exact 64-bit SWAR, x86_64 AVX2, and ARM64 NEON `vqtbl4q_u8` / `vbslq_u8` `15-to-17` codec |
| `src/carrier.hpp/.cpp` | Sanitized 12-byte printable-ASCII preamble + per-connection handshake codec, 1-RTT ephemeral-X25519 PFS handshake (`M1 -> M2`) with authenticated `36..99` B full-printable-ASCII suffixes (optional `\r\n` trailer) and initial TCP write segmentation, three-epoch `4,096`-slot monotonic `nonce_i` replay cache, unified randomized zero-response probe drain, ChaCha20 24-bit header mask stream, `16,436` B multi-record batch AEAD (`AES-256-GCM` / `ChaCha20-Poly1305`), sticky fail-closed RX state |
| `src/session.hpp/.cpp` | `NitrogenPeerLink`, `BgpByteChannel`, TCP and P2P `allowFrom` ACL enforcement (with dual-stack `::ffff:a.b.c.d` matching), per-IP pending handshake caps, slot admission/cutover, `64 KiB` / `256 KiB` credit-tracked BGP rings, `32`-record TX coalescing, congestion-aware carrier-diverse scheduler, queue rescue, and bufferbloat-safe liveness and key-budget maintenance |
| `src/reliability.hpp/.cpp` | Split-nibble SIMD (x86_64 AVX2/SSSE3 and ARM64 NEON) `GF(2^8)` Cauchy Reed-Solomon codec, zero-hold systematic `ReliabilitySender` (`adaptive` / `fec` / `duplicate`), `65,536`-bit per-step sliding bitmap deduplicator with `2^62` / `+65,536` sequence jump bounds, `8,192`-slot reorder ring, `O(1)` `1,024`-group FEC ring, and bounded `windowMs` (`1..200 ms`, default `5 ms`) `ReliabilityReceiver` |

The listener allocates the worker list entry before starting the thread. If allocation or thread creation fails, the listener releases the reservation and closes the candidate. A failed launch for a published slot retires that slot through the I/O failure path. Workers join outside `workers_mu_`.

## 4. Wire format

### Link-keyed `15-to-17` encoding (`lowEntropy: true`)

1. Each encoded frame expands by `13.33%` before the suffix. The plaintext includes padding so the masked header, ciphertext and tag (`3 B + plain_len + 16 B = plain_len + 19`) occupy `15 * G` bytes. The encoder produces `17 * G` bytes.
   - Bytes `0..13` (`2 x 56` bits) unpack into sixteen 7-bit indices mapped through a link-keyed, per-session ChaCha20-permuted 128-symbol alphabet (`LowEntropyTable::from_psk`). Each link secret deterministically selects `94` printable/whitespace ASCII bytes and `34` low-Hamming-weight binary framing bytes (`popcount` sum `419..425`, `mean popcount` in `[3.27, 3.32]`) from `190` candidates so no universal static 128-byte subset exists across links.
   - Byte `14` (already uniform encrypted ciphertext) is spliced unmodified into lane `p = raw_pos_at(frame_seq, g) in 0..16`, where `raw_pos[512]` is ChaCha20-derived per direction and mixed with the 64-bit `frame_seq` via a golden-ratio product. This populates all `256` byte values (`0x00..0xFF`) across a stream at aperiodic offsets while holding overall body `mean popcount` below `3.36` and printable/whitespace ASCII above `71%`.
2. **Printable suffixes in one-byte increments.** The masked 24-bit header carries both `plain_len` and an unaligned `outer_suffix_len` drawn uniformly across an unbiased integer span (`36..99` B = `64` values on handshakes; `0..16` B = `17` values or `0..33` B = `34` values on data frames) and sampled uniformly across all `95` printable ASCII characters (`0x20..0x7E`, plus optional `\r\n` line termination). Saturated `15-to-17` bulk frames (`18,649` B body + `0..33` B suffix) therefore achieve uniform `mod 17` residue coverage alongside full `mod 8` coverage.

### Handshake frames (`M1` and `M2`)

| Message | Outer wire layout (`lowEntropy: true`) | Encrypted AEAD plaintext |
|---|---|---|
| `M1` (Dialer -> Listener) | `preamble_i[12] (printable ASCII 0x21..0x7E) \|\| 15-to-17(masked_hdr24[3] \|\| AEAD(K_m1, AD=preamble_i\|\|masked_hdr24, plain_1) \|\| tag[16]) \|\| auth_printable_suffix[36..99]` | `nonce_i[16] \|\| E_i[32] \|\| be64(unix_sec)[8] \|\| inner_pad_len[1] \|\| rand_pad[0..89]` |
| `M2` (Listener -> Dialer) | `preamble_r[12] (printable ASCII 0x21..0x7E) \|\| 15-to-17(masked_hdr24[3] \|\| AEAD(K_m2, AD=preamble_r\|\|masked_hdr24, plain_2) \|\| tag[16]) \|\| auth_printable_suffix[36..99]` | `nonce_r[16] \|\| E_r[32] \|\| ee_confirm[16] \|\| inner_pad_len[1] \|\| rand_pad[0..89]` |

Each connection's `preamble[12]` (sanitized so leading tokens never collide with HTTP/SSH/SIP parser prefixes) serves as the `HKDF-SHA256` salt over `K_root` to derive a one-time `aead_key`, `hdr_mask24`, `suffix_key`, and per-connection permutation of the link-keyed `LowEntropyTable`. With encoding enabled (`lowEntropy: true`), `M1` and `M2` are written across `2` or `3` back-to-back TCP `write()` calls drawn uniformly from length ranges with a multiple of 8 choices (`16..55` B and `24..63` B) with zero sleep delay.

### Post-handshake batched transport frame

| Layer | Layout |
|---|---|
| Pre-encoded raw body (`15 * G` B when `lowEntropy: true`) | `masked_hdr24[3] \|\| ciphertext[plain_len] \|\| tag[16]`, where `hdr24 = (0x5 << 21) \| (outer_suffix_len << 15) \| plain_len` masked by `CRYPTO_chacha_20` keystream and passed as AEAD associated data |
| Wire frame | `15-to-17(raw_body)[17 * G] \|\| printable_suffix[outer_suffix_len]` (or `raw_body \|\| rand_suffix[outer_suffix_len]` when `lowEntropy: false`) |

### Logical records inside a batch

Each record starts with a 1-byte kind and a 2-byte big-endian body length (maximum `16,383 B`). `PAD_END` omits the length.

| Kind (hex) | Body fields (big-endian) | Allowed slots and purpose |
|---|---|---|
| `00 PAD_END` | trailing random bytes to end of frame | Terminates sub-record list inside a batch frame (no 2-byte length field) |
| `01 OPEN` | `count:u8 (0..16), mtu:u16 (1280..9000)[, flags:u8]` | Initial `slot = 0` stream from dialer (`flags = 0x01` negotiates `reliability`) |
| `02 OPEN_OK` | `sid[16], count:u8, mtu:u16[, ackFlags:u8]` | Listener negotiates `min(count)`, `min(mtu)`, and echoes capability flags |
| `03 ATTACH` | `sid[16], slot:u8, generation:u64, rxNext:u64` | Dedicated data slot `1..16` (`rxNext = 0`) or replacement `slot = 0` |
| `04 ATTACH_OK` | `sid[16], slot:u8, generation:u64, rxNext:u64` | Listener confirms slot generation and echoes its `slot = 0` `rxNext` |
| `10 BGP_DATA` | `offset:u64, bytes[1..16375]` | `slot = 0` continuous BGP byte stream |
| `11 BGP_ACK` | `rxNext:u64` | `slot = 0` cumulative flow-controlled BGP window acknowledgement |
| `20 PING`, `21 PONG` | `token:u64` | Same-stream liveness or `telemetryRouting` RTT probe |
| `22 REPLACE` | empty | Listener soft-rekey replacement hint |
| `40 IPv4`, `60 IPv6` | Complete validated IP packet `<= negotiated_mtu` | `slot = 0` when `count == 0`; `slot = 1..count` when `count > 0` |
| `43 REL_DATA` | `seq:u64, group:u32, shard:u8, maxK:u8, parityM:u8, flags:u8, ip_pkt` | Systematic reliability data frame (`group = 0` on `1+1` duplicate packets) |
| `44 REL_PARITY` | `baseSeq:u64, group:u32, parityIdx:u8, actualK:u8, parityM:u8, maxK:u8, coded[10 + maxIpLen]` | `GF(2^8)` Cauchy RS parity shard over virtual shards `[be64(seq_i) \|\| be16(len_i) \|\| ip_pkt_i \|\| 0..0]` |

## 5. Handshake and session lifecycle

```mermaid
sequenceDiagram
    participant D as Dialer
    participant L as Listener
    D->>L: Segmented M1 (printable preamble_i, link-keyed 15-to-17 body, auth suffix)
    Note over L: Derive one-time M1 keys from preamble_i,<br/>verify AEAD + suffix + ±300s clock + 3x4096-nonce cache<br/>(unified randomized zero-response drain on any failure)
    L-->>D: Segmented M2 (printable preamble_r, link-keyed 15-to-17 body, auth suffix)
    D->>L: Encrypted OPEN(count, mtu[, flags])
    L-->>D: Encrypted OPEN_OK(sid, min_count, min_mtu[, ackFlags])
    opt Dedicated data slots (count in 1..16)
        D->>L: Fresh M1..M2 + ATTACH(sid, slot, gen=1, rxNext=0)
        L-->>D: ATTACH_OK(sid, slot, gen=1, rxNext=0)
    end
    D->>L: BGP_DATA on slot 0 and coalesced IP batches
    L-->>D: BGP_ACK on slot 0 and reverse traffic
```

When `count == 0`, `OPEN_OK` immediately makes `slot = 0` usable for both BGP and IP forwarding over a single TCP connection. When `count > 0` (default `4`), the link enters `Binding` on `OPEN_OK` and transitions to `Ready` upon the first `ATTACH_OK` on `slot = 1..count`.

```mermaid
stateDiagram-v2
    [*] --> Down
    Down --> Binding : OPEN accepted with data slots
    Down --> Ready : OPEN_OK (count == 0)
    Binding --> Ready : first data slot attached
    Binding --> Down : 10s open timeout or slot 0 lost
    Ready --> NoData : last dedicated data slot lost
    NoData --> Ready : data slot re-attached
    NoData --> Down : slot 0 lost
    Ready --> Recovering : slot 0 lost with recovery enabled
    Ready --> Down : slot 0 lost with recovery disabled
    Recovering --> Ready : ATTACH(slot=0) within retained ring
    Recovering --> Down : grace expires, impossible offset, or no data remains
    Down --> [*] : stop()
```

The first loss of `slot = 0` starts the `fastFailoverMs` deadline. Retries do not extend it. A multi-stream session needs at least one surviving data slot to recover.

In `"both"` mode, the link runs both the acceptor and the dialer. If both peers initiate `OPEN` concurrently before a session exists, the peer with the lexicographically higher X25519 static public key—or the higher authenticated 16-byte `M1` `nonce_i` when using PSK-only authentication—wins the dialer role, while the losing peer aborts its outbound attempt and accepts the inbound `OPEN`. The winning dialer owns data-slot attachment and soft rekey replacement for the life of that session; if the session tears down, both peers resume dialing.

## 6. Data plane

Each bound `SlotStream` runs one reader and owns one writer. Both use a `1 MiB` `CompactThread` stack and separate cipher state. Direct TCP sockets apply `tune_tcp_socket` (`TCP_NODELAY`, `SO_NOSIGPIPE`, kernel BBR where available) and cap `TCP_NOTSENT_LOWAT` at `64 KiB` when `streams == 0`. Direct stream reads use `::recv()` with `SO_RCVTIMEO` (`100 ms`) and `SO_SNDTIMEO` (`250 ms`), interrupted on shutdown via `::shutdown(SHUT_RDWR)`.

```mermaid
flowchart TB
    BGP["BgpByteChannel::try_write<br/>64 KiB credit-tracked TX ring"] --> PRI["Slot 0 strict priority TX<br/>1. ACK / PING / REPLACE<br/>2. BGP_DATA chunks<br/>3. Coalesced IP batch"]
    FIB["PeerLink::send_ip_packet<br/>exact IPv4 / IPv6 check"] --> HASH["Keyed SipHash-2-4<br/>5-tuple / frag_id + IPv6 ext walk"]
    HASH --> CACHE["4096-entry 4-way flow cache<br/>+ HRW rendezvous over live slots"]
    CACHE -->|"count == 0"| PRI
    CACHE -->|"count in 1..16"| DTX["Data slot 1..N TX queue<br/>coalesce up to 32 pkts / 16 KiB"]
    PRI --> SEAL["Masked-hdr24 AEAD + 15-to-17 encode<br/>+ 0..33 B printable suffix"]
    DTX --> SEAL
```

The diagram shows the default encoded path. A lone queued packet has `0 us` of batching delay. Frames below `512 B` can include random internal padding. With traffic already queued, a writer pops up to `4` frames (`<= 64 KiB`, `32` records or `16,436 B` per frame), seals each frame in place, and flushes the coalesced super-write in one stream write. The default direct-link suffix range `0..33 B` offers `34 = 2 * 17` choices, covering all `17` residues.

- `BgpByteChannel` separates retransmission resume offset (`rx_next_`) from window credit (`tx_acked_` capped by `rx_read_offset_ + 192 KiB`) with reserved coalesced `BGP_ACK` control-queue capacity so hitless `slot = 0` re-attachment never overflows the `256 KiB` RX ring. Outbound `PING` deadlines are stamped when the slot TX loop actually writes the probe onto the socket, and advancing authenticated RX timestamps extend liveness when upload buffers fill.
- With `streams: 1..16`, unfragmented TCP/UDP/SCTP packets hash `(src, dst, proto, sport, dport)`; fragmented IPv4/IPv6 packets hash `(src, dst, proto, frag_id)`. Slots under write backpressure (`>= 25 ms` active write or `>= 512 KiB` queued bytes, up to `3,072` packets / `4 MiB` per-slot SFQ budget) sort behind uncongested slots, cached flows rebalance across uncongested slots after a `250 ms` idle flowlet gap, `PeerLinkTxWave` prepares packet copies outside `tx_mu` and commits each drain wave in one lock acquisition, unsent records on a closed slot are rescued onto surviving carriers, and `stripeLandings` spreads slots across distinct `via` landing endpoints.
- With `reliability` enabled in adaptive mode, systematic `REL_DATA` frames transmit immediately while computing `1..4` `GF(2^8)` Cauchy Reed-Solomon parity shards (`REL_PARITY`), paired with `1+1` duplication for packets `<= smallPacketBytes`, a `65,536`-packet per-bit sliding deduplication bitmap, and a playout ring with a default `5 ms` window.

## 7. Configuration

The SDK passes `links.<name>` to `nitrogen`. Set `protocol` to `"nitrogen"`. `settings.allowFrom` and `settings.reliability` are aliases for the corresponding top-level keys. Supplying both forms of one key is an error.

| Key | Type | Default | Notes |
|---|---|---|---|
| `mode` | string | inferred unless `p2p` enabled | `"both"`, `"dial"`, or `"listen"`. When omitted on a non-P2P link, inferred as `"both"` when both `listen` and `address` are set, `"dial"` when only `address` is set, or `"listen"` when only `listen` is set. P2P requires explicit `"dial"` or `"listen"`. |
| `address` / `listen` | string | required per mode unless `p2p` enabled | Dial target host/IP (`"dial"` and `"both"`) and literal listener IP (`"listen"` and `"both"`) |
| `port` | number | required unless `p2p` enabled | `1..65535` (`0` or omitted allowed when `p2p` is enabled). Remote target port in `"dial"` and `"both"`, or local bind port in `"listen"`. |
| `listenPort` | number | `port` | Optional `1..65535` local listener bind port for `"both"` (defaults to `port`) or `"listen"` (must match `port` if both are set). Rejected in `"dial"`. |
| `allowFrom` | array of strings | — | Optional source IPv4, IPv6, or IPv4-mapped IPv6 (`::ffff:a.b.c.d`) literal/CIDR whitelist (`"listen"` and `"both"` modes only, enforced on inbound direct TCP and `p2p` listeners before spawning handshake workers) |
| `via` | string | — | `"landing"` or `"landing:<name>"` for outbound dials in `"dial"` and `"both"`, incompatible with `p2p` |
| `p2p` | object | — | Optional upstream-assisted dual-stack IPv6 / NAT1 / DDNS P2P hole-punching config |
| `streams` | number | `4` | `0` multiplexes one TCP stream (`keepaliveSec = 60, holdTimeSec = 180`); `1..16` opens `slot = 0` + `streams` data slots (`keepaliveSec = 30, holdTimeSec = 90`) |
| `mtu` | number | `1360` | Inner IP MTU in `1280..9000`; negotiated to `min(dialer, listener)` |
| `probeIntervalMs` | number | `1000` (active), `10000..30000` (idle) | Suppresses probes while inbound traffic flows, probes at `1000 ms ± 25%` when outbound traffic awaits peer activity, and widens to a `10..30 s` uniform random walk during idle silence unless `probeIntervalMs` is explicitly pinned |
| `probeTimeoutMs` | number | `3000` | Must be strictly greater than `probeIntervalMs` |
| `fastFailoverMs` | number | `1500` | `slot = 0` control continuity recovery grace (`>= 0`) |
| `reliability` | object | disabled | Optional Cauchy RS FEC and `1+1` duplication, with a default `5 ms` receive window |

`src/module.cpp` checks `links.<name>.settings`. Unknown keys are rejected. Validation checks key paths as strings. Link creation opens the files.

| Key | Type | Default | Notes |
|---|---|---|---|
| `linkId` | string | required | Exact 32 hexadecimal digits (16 bytes) bound into `K_root` |
| `pskFile` | string | required unless static keys set | `0600` regular file with canonical 44-char Base64 32-byte shared secret (may be used alone or combined with static X25519 keys) |
| `privateKeyFile` | string | optional (paired with `peerPublicKey`) | `0600` regular file with canonical 44-char Base64 32-byte X25519 static private key |
| `peerPublicKey` | string | optional (paired with `privateKeyFile`) | Canonical 44-char Base64 32-byte peer X25519 static public key pin |
| `cipher` | string | `"aes-256-gcm"` | `"aes-256-gcm"` or `"chacha20-poly1305"` |
| `lowEntropy` | boolean | `true` | Enables link-keyed `15-to-17` encoding, printable preambles and suffixes, and segmented handshake writes. Both peers may set `false`, including inside an encrypted `via` landing. |
| `paddingMax` | integer | `64` (direct), `16` (`via`) | `0..255`. Limits random inner padding on frames `< 512 B` and caps the data suffix at `0..33 B`. |
| `rekeySeconds` | integer | `3600` | `1..604800`. Stream replacement starts at `81%..99%` of the time budget or `2^23` frames. The hard frame limit is `2^24`. |

The optional `reliability` object has these fields.

| Key | Type | Default | Notes |
|---|---|---|---|
| `enabled` | boolean | `true` when present | Omit the object to disable recovery. `mode: "off"` excludes `enabled: true`. |
| `mode` | string | `"adaptive"` | `"adaptive"`, `"fec"`, `"duplicate"` or `"off"` |
| `windowMs` | integer | `5` | `1..200` ms receive and reorder window |
| `flushMs` | integer | `min(2, windowMs)` | `1..50` ms before flushing partial parity, at most `windowMs` |
| `jitterBufferMs` | integer | `0` | `0..20` ms playout delay, at most `windowMs` |
| `dataShards` | integer | `4` | `2..16` data shards |
| `parityShards` | integer | `1` | `1..4` parity shards |
| `smallPacketBytes` | integer | `256` | `0..1500` bytes, inclusive duplication threshold in adaptive mode |
| `stripeLandings` | boolean | `true` | Spread slots across `via` endpoints and fail over `slot = 0` |

## 8. Security notes

`carrier_server_handshake` validates the printable preamble when encoding is enabled, derives one-time keys and verifies the AEAD body (`AD = preamble || masked_hdr24`) and suffix (`suffix_key`). Inside `CarrierReplayCache::mu_` it checks unsigned `unix_sec` within `±300 s` of a monotonically clamped clock and tests `nonce_i[16]` across three rotating `300 s` buckets of `4,096` slots each, covering the `600 s` validity span.

Incomplete probes (`< 160 B`), failed authentication and replayed inputs (`>= 160 B` in the tests) share a randomized drain deadline of `[probe_tarpit_ms, 2 * probe_tarpit_ms]` (`3000..6000 ms` by default) and receive `0` response bytes. Listeners allow `8` pending handshakes per source IP and `32` in total.

Every TCP stream performs a fresh ephemeral X25519 exchange (`ee`) mixed into `HKDF-SHA256` alongside `K_root`, `nonce_i`, and `nonce_r`. `CarrierSession` latches `rx_failed_` permanently on any framing or AEAD failure; `ReliabilityReceiver` rejects `seq >= 2^62` or jumps `> +65,536` and fences session epochs before reset. Secret files must be `0600` regular non-zero canonical Base64 files; all ephemeral keys, thread CSPRNG pools, lookup tables, and scratch buffers are erased with `OPENSSL_cleanse`; secret values and file paths must stay out of errors, API responses and logs.

## 9. Testing

| Test | Covers |
|---|---|
| `nitrogen_carrier_and_session` | After 32 consecutive allocation and thread creation failures, the listener aborts each failed stream exactly once and starts the next worker. |
| `nitrogen_carrier_and_session` | Candidate expiry and handoff, per-address and listener limits, release of reservations for streams without peer addresses |
| `nitrogen_carrier_and_session` | Queue ownership and priority, BGP ring wraparound, slot retirement and queue rescue |
| `nitrogen_carrier_and_session` | Wire statistics over `1.1 MiB` of samples. The mean popcount falls in `[3.15, 3.38)`, printable ASCII exceeds `70%`, Shannon entropy is at most `7.30` and every byte value from `0x00` to `0xFF` occurs. |
| `nitrogen_carrier_and_session` | Uniform length residues modulo `17` and `8` for handshakes, small ACKs and `16 KiB` batches. Printable runs reach at least `36 B`. The test checks the distribution of two- and three-part handshake writes. |
| `nitrogen_carrier_and_session` | Distinct alphabets per PSK in `LowEntropyTable::from_psk`, bit-for-bit agreement across AVX2, NEON, and scalar codecs, congestion-first slot selection, and `250 ms` flowlet switching |
| `nitrogen_carrier_and_session` | Clock rollback, `UINT64_MAX` and `600 s` retention across three `CarrierReplayCache` buckets. The same drain window applies below and above the `160 B` boundary. |
| `nitrogen_carrier_and_session` | No duplicate bytes after partial writes with `Again`, persistent `rx_failed_`, dual-stack `allowFrom` checks for `::ffff:` and `::/0`, and immediate rejection during or after connection establishment |
| `nitrogen_carrier_and_session` | Saturation of the `256 KiB` BGP receive ring during seamless `slot = 0` reattachment, `0600` file permissions, secret redaction and file descriptor counts |
| `nitrogen_link_e2e` | End-to-end single-stream `pskFile` link (`streams: 0`), multi-stream hybrid `X25519 + pskFile` link (`streams: 2`), 3-server upstream-assisted NAT1/IPv6 P2P hole-punched lateral BGP peering (`p2pAssist` + `links.<name>.p2p`), P2P listener `allowFrom` enforcement, and symmetric `"both"` collision resolution, reverse recovery, inbound `allowFrom`, and hitless soft rekey |
| `nitrogen_reliability` | `GF(2^8)` split-nibble SIMD vs polynomial reference, variable-length 4-erasure Cauchy RS matrix recovery, dual-slot `450 ms` TCP freeze fault injection with `0%` loss and `< 5 ms` recovery, bounded `5 ms` gap expiry and `jitterBufferMs` deadline refresh, `seen_bitmap_` non-64-aligned `+65,500..65,535` wrap and `UINT64_MAX` / huge-`seq` DoS rejection, adaptive `1+1` PRP + Cauchy FEC, multi-landing `stripeLandings` + hitless `slot = 0` failover, and Jumbo MTU (`4000 B`) FEC with extended `windowMs`/`flushMs` and `1,024`-group `O(1)` ring wrap |

## 10. Performance

`LowEntropyTable::encode_groups` unpacks two `56`-bit halves into sixteen `7`-bit lanes in 3 64-bit SWAR masks/shifts, translates all 16 link-keyed low-entropy symbols via x86_64 AVX2 (`2` groups / `30 -> 34 B` per pass) or ARM64 NEON `vqtbl4q_u8` dual-table lookups, and splices the 15th raw encrypted byte into `raw_pos_at(frame_seq, g)` (`13.33%` body expansion; `0%` when `lowEntropy: false`); `decode_groups` extracts all 16 low-entropy lanes and validates/translates all 256 byte values in 256-bit AVX2 or four-quadrant NEON `vqtbl4q_u8` passes. Under bulk traffic, `PeerLinkTxWave` stages packet copies outside `tx_mu` and wakes each data slot once per wave, `run_slot_tx` pops up to `4` frames (`<= 64 KiB`, `<= 32` packets or `16,436` B per frame) for in-place AEAD sealing and a single super-write `write()` syscall while keeping `0 us` hold on sparse single packets, and flow selection uses a fixed `4,096`-entry 4-way set-associative SipHash-2-4 cache with `250 ms` flowlet rebalancing and zero steady-state heap allocations; see [docs/optimization.md](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) and [docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md) for the shared measurement methodology, socket tuning parameters, and link integration model.
