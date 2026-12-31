# Nitrogen Design

- Repository: `kerlico/nitrogen` (module `nitrogen`, config alias `nitrogen`)
- Role: authenticated router-to-router TCP peer link (`links.<name>`) carrying IPv4/IPv6 packets and a reliable `BgpByteChannel`
- Upstream design: [kerlico/kerlico docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md)

## 1. Scope

**Supported link protocol** (`links.<name>` with `"protocol": "nitrogen"`):

- Unified signature-free, low-entropy polymorphic TCP carrier authenticating via pinned X25519 static keys (`privateKeyFile` + `peerPublicKey`), a 32-byte preshared secret (`pskFile`), or both combined, with ephemeral X25519 Perfect Forward Secrecy on every TCP connection, `AES-256-GCM` (default) or `ChaCha20-Poly1305` AEAD, ChaCha20 24-bit frame-header masking, multi-record `16 KiB` batch coalescing, PSK-derived and session-permuted `15-to-17` hybrid low-entropy wire encoding (`lowEntropy: true` by default) matching standard enterprise/application TCP byte-distribution profiles, 1-byte-granularity full-printable-ASCII outer suffixes, and back-to-back initial handshake TCP write segmentation.

**Roles**: `PeerLink` and `BgpByteChannel` (`validate_link` and `make_link` only). Nitrogen exposes neither a client proxy `InboundNode` nor a proxy `Landing` dialer.

**Deliberately not supported**:

- UDP transport, TLS/HTTPS handshakes, X.509 certificates, SNI/Host domain headers, or static cleartext protocol magic prefixes (such as `"IKETCP"`).
- Cleartext framing, automatic protocol downgrade, or inline secret values in JSON configuration.
- BGP message parsing or route selection; Nitrogen transports opaque BGP bytes and validated IPv4/IPv6 packets for the SDK's `BgpEngine` and `FibRouter`.

## 2. Interoperability

Nitrogen is Kerlico's internal router-to-router peer-link protocol (`kerlico/nitrogen/v3`). Both peers run `kerlico-server` (or `kerlico-nitrogen-server`) sharing a 16-byte `linkId` and matching authentication keys (`pskFile` and/or reciprocal X25519 `privateKeyFile` + `peerPublicKey`), cipher selection, and `lowEntropy` setting. `tests/carrier_and_session.cpp`, `tests/link_e2e.cpp`, and `tests/reliability.cpp` verify wire statistics (`popcount`, printable ASCII density, full 256-byte histogram coverage, per-PSK alphabet distinctness, `mod 17` and `mod 8` length uniformity, and handshake segmentation), handshake authentication, unified active-probe silence, multi-stream BGP/IP multiplexing, and `5 ms` erasure recovery across direct TCP, `via` landings, and P2P hole-punched TCP streams.

## 3. Architecture

```mermaid
flowchart TB
    MOD["src/module.cpp<br/>kerlico::modules::nitrogen()"]
    SESS["src/session.cpp<br/>NitrogenPeerLink + BgpByteChannel"]
    REL["src/reliability.cpp<br/>GF(2^8) Cauchy FEC + 1+1 PRP +<br/>5ms ReorderPlayoutRing"]
    CAR["src/carrier.cpp<br/>1-RTT PFS sandwich handshake +<br/>16 KiB batched AEAD + replay cache"]
    LE["src/low_entropy.cpp<br/>PSK-keyed 15-to-17 SWAR + NEON codec"]
    BSSL["kerlico-crypto (SDK BoringSSL)"]
    OUT["kerlico-outbound (SDK)<br/>direct TCP, P2P, or landing stream"]

    MOD --> SESS
    SESS --> REL
    SESS --> CAR
    SESS --> OUT
    CAR --> LE
    CAR --> BSSL
    LE --> BSSL
```

`NitrogenPeerLink` owns slot admission, per-IP handshake rate limiting, the `64 KiB` BGP retransmission ring and `256 KiB` flow-controlled receive ring, `32`-record / `16 KiB` TX batch coalescing, congestion-aware multi-carrier slot selection, queue rescue, liveness timers, and state transitions. `CarrierSession` and `LowEntropyTable` handle per-stream 1-RTT authentication, anti-replay filtering, 24-bit header masking, AEAD batch sealing, PSK-keyed `15-to-17` hybrid low-entropy wire encoding, and 1-byte-granularity outer printable-ASCII suffixes.

| File | Role |
|---|---|
| `src/module.cpp` | `kerlico::modules::nitrogen()`: registers `validate_link` and `make_link` |
| `src/low_entropy.hpp/.cpp` | `LowEntropyTable::from_psk` deterministic `HKDF-SHA256` + unbiased ChaCha20 selection of a per-link 128-symbol low-Hamming-weight / printable-ASCII alphabet (`94` printable/whitespace ASCII + `34` low-weight binary framing bytes across `190` candidates, `mean popcount ~ 3.29`, `73.44%` printable/whitespace), per-session ChaCha20 Fisher-Yates permutation + 512-slot raw-lane schedule, and bit-exact 64-bit SWAR + ARM64 NEON `vqtbl4q_u8` / `vbslq_u8` `15-to-17` codec |
| `src/carrier.hpp/.cpp` | Pre-handshake `K_root` + per-link `LowEntropyTable` derivation, sanitized 12-byte printable-ASCII preamble + per-connection handshake codec, 1-RTT ephemeral-X25519 PFS handshake (`M1 -> M2`) with authenticated `36..99` B full-printable-ASCII suffixes (optional `\r\n` trailer) and initial TCP write segmentation, three-epoch `4,096`-slot monotonic `nonce_i` replay cache, unified randomized zero-response probe drain, ChaCha20 24-bit header mask stream, `16,436` B multi-record batch AEAD (`AES-256-GCM` / `ChaCha20-Poly1305`), sticky fail-closed RX state, and `0600` secret loader |
| `src/session.hpp/.cpp` | `NitrogenPeerLink`, `BgpByteChannel`, TCP and P2P `allowFrom` ACL enforcement (with dual-stack `::ffff:a.b.c.d` matching), per-IP pending handshake caps, slot admission/cutover, `64 KiB` / `256 KiB` credit-tracked BGP rings, `32`-record TX coalescing, congestion-aware carrier-diverse scheduler, queue rescue, and bufferbloat-safe liveness and key-budget maintenance |
| `src/reliability.hpp/.cpp` | Split-nibble SIMD `GF(2^8)` Cauchy Reed-Solomon codec, zero-hold systematic `ReliabilitySender` (`adaptive` / `fec` / `duplicate`), `65,536`-bit per-step sliding bitmap deduplicator with `2^62` / `+65,536` sequence jump bounds, and bounded `windowMs` (`5 ms`) `ReliabilityReceiver` |

## 4. Wire format

### PSK-keyed `15-to-17` hybrid low-entropy codec and sandwich framing (`lowEntropy: true`)

1. **`15-to-17` hybrid body encoding (`13.33%` expansion)**: every pre-encoded frame body (`3 B masked_hdr + plain_len + 16 B tag = plain_len + 19`) is padded inside its AEAD plaintext boundary to an exact multiple of `15` bytes (`15 * G`), then encoded group-by-group into `17 * G` wire bytes:
   - Bytes `0..13` (`2 x 56` bits) unpack into sixteen 7-bit indices mapped through a per-link PSK-derived, per-session ChaCha20-permuted 128-symbol alphabet (`LowEntropyTable::from_psk`). Each link secret deterministically selects `94` printable/whitespace ASCII bytes and `34` low-Hamming-weight binary framing bytes (`popcount` sum `419..425`, `mean popcount` in `[3.27, 3.32]`) from `190` candidates so no universal static 128-byte subset exists across links.
   - Byte `14` (already uniform encrypted ciphertext) is spliced unmodified into lane `p = raw_pos_at(frame_seq, g) in 0..16`, where `raw_pos[512]` is ChaCha20-derived per direction and mixed with the 64-bit `frame_seq` via a golden-ratio product. This populates all `256` byte values (`0x00..0xFF`) across a stream at aperiodic offsets while holding overall body `mean popcount` below `3.36` and printable/whitespace ASCII above `71%`.
2. **1-byte-granularity outer printable-ASCII suffix**: the masked 24-bit header carries both `plain_len` and an unaligned `outer_suffix_len` drawn uniformly across an unbiased integer span (`36..99` B = `64` values on handshakes; `0..16` B = `17` values or `0..33` B = `34` values on data frames) and sampled uniformly across all `95` printable ASCII characters (`0x20..0x7E`, plus optional `\r\n` line termination). Saturated `15-to-17` bulk frames (`18,649` B body + `0..33` B suffix) therefore achieve uniform `mod 17` residue coverage alongside full `mod 8` coverage.

### Handshake frames (`M1` and `M2`)

| Message | Outer wire layout (`lowEntropy: true`) | Encrypted AEAD plaintext |
|---|---|---|
| `M1` (Dialer -> Listener) | `preamble_i[12] (printable ASCII 0x21..0x7E) \|\| 15-to-17(masked_hdr24[3] \|\| AEAD(K_m1, AD=preamble_i\|\|hdr, plain_1) \|\| tag[16]) \|\| auth_printable_suffix[36..99]` | `nonce_i[16] \|\| E_i[32] \|\| be64(unix_sec)[8] \|\| inner_pad_len[1] \|\| rand_pad[0..89]` |
| `M2` (Listener -> Dialer) | `preamble_r[12] (printable ASCII 0x21..0x7E) \|\| 15-to-17(masked_hdr24[3] \|\| AEAD(K_m2, AD=preamble_r\|\|hdr, plain_2) \|\| tag[16]) \|\| auth_printable_suffix[36..99]` | `nonce_r[16] \|\| E_r[32] \|\| ee_confirm[16] \|\| inner_pad_len[1] \|\| rand_pad[0..89]` |

Each connection's `preamble[12]` (sanitized so leading tokens never collide with HTTP/SSH/SIP parser prefixes) serves as the `HKDF-SHA256` salt over `K_root` to derive a one-time `aead_key`, `hdr_mask24`, `suffix_key`, and per-connection permutation of the link's PSK-derived `LowEntropyTable`. On direct links (`lowEntropy: true`), `M1` and `M2` are written across `2` or `3` back-to-back TCP `write()` calls drawn uniformly from multiple-of-8 length ranges (`16..55` B and `24..63` B) with zero sleep delay.

### Post-handshake batched transport frame

| Layer | Layout |
|---|---|
| Pre-encoded raw body (`15 * G` B when `lowEntropy: true`) | `masked_hdr24[3] \|\| ciphertext[plain_len] \|\| tag[16]`, where `hdr24 = (0x5 << 21) \| (outer_suffix_len << 15) \| plain_len` masked by `CRYPTO_chacha_20` keystream and passed as AEAD associated data |
| Wire frame | `15-to-17(raw_body)[17 * G] \|\| printable_suffix[outer_suffix_len]` (or `raw_body \|\| rand_suffix[outer_suffix_len]` when `lowEntropy: false`) |

### Logical Nitrogen sub-records inside a batch frame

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
    D->>L: Segmented M1 (printable preamble_i, PSK-keyed 15-to-17 body, auth suffix)
    Note over L: Derive one-time M1 keys from preamble_i,<br/>verify AEAD + suffix + ±300s clock + 3x4096-nonce cache<br/>(unified randomized zero-response drain on any failure)
    L-->>D: Segmented M2 (printable preamble_r, PSK-keyed 15-to-17 body, auth suffix)
    D->>L: Encrypted OPEN(count, mtu[, flags])
    L-->>D: Encrypted OPEN_OK(sid, min_count, min_mtu[, ackFlags])
    opt Dedicated data slots (count in 1..16)
        D->>L: Fresh M1..M2 + ATTACH(sid, slot, gen=1, rxNext=0)
        L-->>D: ATTACH_OK(sid, slot, gen=1, rxNext=0)
    end
    D<<->>L: BGP_DATA / BGP_ACK on slot 0 + coalesced IPv4 / IPv6 batches
```

When `count == 0`, `OPEN_OK` immediately makes `slot = 0` usable for both BGP and IP forwarding over a single TCP connection. When `count > 0` (default `4`), the link enters `Binding` on `OPEN_OK` and transitions to `Ready` upon the first `ATTACH_OK` on `slot = 1..count`.

```mermaid
stateDiagram-v2
    [*] --> Down
    Down --> Binding : OPEN accepted (count > 0)
    Down --> Ready : OPEN_OK (count == 0)
    Binding --> Ready : first data slot attached
    Binding --> Down : 10s open timeout or slot 0 lost
    Ready --> NoData : last dedicated data slot lost
    NoData --> Ready : data slot re-attached
    NoData --> Down : slot 0 lost
    Ready --> Recovering : slot 0 lost (fastFailoverMs > 0)
    Recovering --> Ready : ATTACH(slot=0) within retained ring
    Recovering --> Down : grace expires, impossible offset, or no data remains
    Down --> [*] : stop()
```

## 6. Data plane

Each bound `SlotStream` runs a `1 MiB`-stack `CompactThread` RX reader and an owned `1 MiB`-stack `CompactThread` TX writer with exclusive cipher state. Direct TCP sockets apply `tune_tcp_socket` (`TCP_NODELAY`, `SO_NOSIGPIPE`, kernel BBR where available) and cap `TCP_NOTSENT_LOWAT` at `64 KiB` when `streams == 0`.

```mermaid
flowchart LR
    BGP["BgpByteChannel::try_write<br/>64 KiB credit-tracked TX ring"] --> PRI["Slot 0 strict priority TX<br/>1. ACK / PING / REPLACE<br/>2. BGP_DATA chunks<br/>3. Coalesced IP batch"]
    FIB["PeerLink::send_ip_packet<br/>exact IPv4 / IPv6 check"] --> HASH["Keyed SipHash-2-4<br/>5-tuple / frag_id + IPv6 ext walk"]
    HASH --> CACHE["4096-entry 4-way flow cache<br/>+ HRW rendezvous over live slots"]
    CACHE -->|"count == 0"| PRI
    CACHE -->|"count in 1..16"| DTX["Data slot 1..N TX queue<br/>coalesce up to 32 pkts / 16 KiB"]
    PRI --> SEAL["Masked-hdr24 AEAD + 15-to-17 encode<br/>+ 0..33 B printable suffix"]
    DTX --> SEAL
```

- **Zero-hold multi-packet batch coalescing and 1-byte-granularity sandwich jitter**: when a single packet sits in `ip_queue`, the TX writer seals and flushes it immediately (`0 us` hold) with inner random jitter (when `< 512` B) plus a `0..16` B or `0..33` B outer printable-ASCII suffix. Under load, up to `32` ready records (`<= 16,436` B) are packed into one AEAD seal and one `15-to-17` SIMD pass with a `0..33` B (`34 = 2 * 17` span) outer suffix so saturated bulk writes distribute uniformly across all `17` group-width residues.
- **Credit-tracked BGP continuity and bufferbloat-safe liveness**: `BgpByteChannel` separates retransmission resume offset (`rx_next_`) from window credit (`tx_acked_` capped by `rx_read_offset_ + 192 KiB`) with reserved coalesced `BGP_ACK` control-queue capacity so hitless `slot = 0` re-attachment never overflows the `256 KiB` RX ring. Outbound `PING` deadlines are stamped when the slot TX loop actually writes the probe onto the socket, and advancing authenticated RX timestamps extend liveness under upload bufferbloat.
- **Fragment-consistent flow striping (`streams: 1..16`) and congestion-aware carrier diversity**: unfragmented TCP/UDP/SCTP packets hash `(src, dst, proto, sport, dport)`; fragmented IPv4/IPv6 packets hash `(src, dst, proto, frag_id)`. Slots stalled in write backpressure (`>= 2 ms` active write or `>= 64 KiB` queued bytes) are deprioritized immediately, unsent records on a closed slot are rescued onto surviving carriers, and `stripeLandings` spreads slots across distinct `via` landing endpoints.
- **Optional `5 ms` hitless erasure coding (`reliability`)**: systematic `REL_DATA` frames transmit immediately while computing `1..4` `GF(2^8)` Cauchy Reed-Solomon parity shards (`REL_PARITY`), paired with `1+1` duplication for packets `<= smallPacketBytes`, a `65,536`-packet per-bit sliding deduplication bitmap, and a `5 ms` playout ring.

## 7. Configuration

Top-level `links.<name>` fields consumed by `nitrogen`:

| Key | Type | Default | Notes |
|---|---|---|---|
| `mode` | string | required | `"dial"` or `"listen"` |
| `address` / `listen` | string | required unless `p2p` enabled | Dial target host/IP or literal listener IP |
| `port` | number | required unless `p2p` enabled | `1..65535` (`0` or omitted allowed when `p2p` is enabled) |
| `allowFrom` | array of strings | — | Optional source IPv4, IPv6, or IPv4-mapped IPv6 (`::ffff:a.b.c.d`) literal/CIDR whitelist (`"listen"` mode only, enforced on both direct TCP and `p2p` listeners before spawning handshake workers) |
| `via` | string | — | Optional `"landing"` or `"landing:<name>"` (`"dial"` only) |
| `p2p` | object | — | Optional upstream-assisted dual-stack IPv6 / NAT1 / DDNS P2P hole-punching config |
| `streams` | number | `4` | `0` multiplexes one TCP stream (`keepaliveSec = 60, holdTimeSec = 180`); `1..16` opens `slot = 0` + `streams` data slots (`keepaliveSec = 30, holdTimeSec = 90`) |
| `mtu` | number | `1360` | Inner IP MTU in `1280..9000`; negotiated to `min(dialer, listener)` |
| `probeIntervalMs` | number | `1000` (active), `10000..30000` (idle) | Suppresses probes while inbound traffic flows, probes at `1000 ms ± 25%` when outbound traffic awaits peer activity, and widens to a `10..30 s` uniform random walk during idle silence unless `probeIntervalMs` is explicitly pinned |
| `probeTimeoutMs` | number | `3000` | Must be strictly greater than `probeIntervalMs` |
| `fastFailoverMs` | number | `1500` | `slot = 0` control continuity recovery grace (`>= 0`) |
| `reliability` | object | — | Optional `5 ms` hitless Cauchy RS FEC + `1+1` duplication config |

`links.<name>.settings` keys (`src/carrier.cpp`):

| Key | Type | Default | Notes |
|---|---|---|---|
| `linkId` | string | required | Exact 32 hexadecimal digits (16 bytes) bound into `K_root` |
| `pskFile` | string | required unless static keys set | `0600` regular file with canonical 44-char Base64 32-byte shared secret (may be used alone or combined with static X25519 keys) |
| `privateKeyFile` | string | optional (paired with `peerPublicKey`) | `0600` regular file with canonical 44-char Base64 32-byte X25519 static private key |
| `peerPublicKey` | string | optional (paired with `privateKeyFile`) | Canonical 44-char Base64 32-byte peer X25519 static public key pin |
| `cipher` | string | `"aes-256-gcm"` | `"aes-256-gcm"` or `"chacha20-poly1305"` |
| `lowEntropy` | boolean | `true` | Enables PSK-keyed `15-to-17` hybrid low-entropy wire encoding, printable handshake preambles/suffixes, and initial TCP write segmentation (`false` permitted for links nested inside an encrypted `via` landing) |
| `paddingMax` | number | `64` (direct), `16` (`via`) | Maximum random inner jitter (`< 512` B frames) and outer suffix cap (`0..33` B) |
| `rekeySeconds` | number | `3600` | `1..604800`; hitless stream replacement at `90% ± 10%` or `2^23` frames |

## 8. Security notes

- **Full-packet handshake authentication, unified probe draining, and monotonic anti-replay**: `carrier_server_handshake` draws a single per-connection randomized deadline (`[probeTarpitMs, 2 * probeTarpitMs]`), validates the printable preamble, derives one-time handshake keys over the link's PSK-derived alphabet, authenticates both the AEAD body (`AD = preamble || masked_hdr24`) and the trailing outer suffix (`suffix_key`), checks unsigned `unix_sec` within `±300 s` against a monotonically clamped clock inside `CarrierReplayCache::mu_`, and checks `nonce_i[16]` across three rotating `300 s` (`4,096`-slot) buckets covering the full `600 s` validity span. Both short `< 160` B incomplete probes and `>= 160` B failed-AEAD or replayed inputs drain silently until the same randomized deadline (`0` response bytes, zero close-timing cliff). Listeners cap pending unauthenticated handshakes at `8` per source IP and `32` total.
- **Fail-closed transport, sequence bounds, and key hygiene**: every TCP stream performs a fresh ephemeral X25519 exchange (`ee`) mixed into `HKDF-SHA256` alongside `K_root`, `nonce_i`, and `nonce_r`. `CarrierSession` latches `rx_failed_` permanently on any framing or AEAD failure; `ReliabilityReceiver` rejects `seq >= 2^62` or jumps `> +65,536` and fences session epochs before reset. Secret files must be `0600` regular non-zero canonical Base64 files; all ephemeral keys, thread CSPRNG pools, lookup tables, and scratch buffers are erased with `OPENSSL_cleanse`; secret values and file paths never appear in error strings or logs.

## 9. Testing

| Test | Covers |
|---|---|
| `nitrogen_carrier_and_session` | `1.1 MiB` empirical wire statistics (`mean popcount` in `[3.15, 3.38)`, `> 70%` printable ASCII, `<= 7.30` Shannon entropy, all `256` byte values `0x00..0xFF` populated, uniform `mod 17` and `mod 8` coverage across handshakes, small ACKs, and `16 KiB` bulk batches, `>= 36` B contiguous printable runs, unbiased 2..3-chunk handshake write segmentation), `LowEntropyTable::from_psk` per-PSK alphabet distinctness and NEON vs scalar bit-exactness, `CarrierReplayCache` backward-clock clamping / `UINT64_MAX` / 3-bucket `600 s` retention, unified `< 160` B vs `>= 160` B probe drain window, `Again` partial-write non-duplication, sticky `rx_failed_`, dual-stack `::ffff:` / `::/0` `allowFrom` matching, `256 KiB` BGP RX ring saturation across hitless `slot = 0` re-attach, `0600` secret redaction, and FD parity |
| `nitrogen_link_e2e` | End-to-end single-stream `pskFile` link (`streams: 0`), multi-stream hybrid `X25519 + pskFile` link (`streams: 2`), 3-server upstream-assisted NAT1/IPv6 P2P hole-punched lateral BGP peering (`p2pAssist` + `links.<name>.p2p`), and P2P listener `allowFrom` enforcement |
| `nitrogen_reliability` | `GF(2^8)` split-nibble SIMD vs polynomial reference, variable-length 4-erasure Cauchy RS matrix recovery, dual-slot `450 ms` TCP freeze fault injection with `0%` loss and `< 5 ms` recovery, bounded `5 ms` gap expiry and `jitterBufferMs` deadline refresh, `seen_bitmap_` non-64-aligned `+65,500..65,535` wrap and `UINT64_MAX` / huge-`seq` DoS rejection, adaptive `1+1` PRP + Cauchy FEC, and multi-landing `stripeLandings` + hitless `slot = 0` failover |

## 10. Performance

`LowEntropyTable::encode_groups` unpacks two `56`-bit halves into sixteen `7`-bit lanes in 3 64-bit SWAR masks/shifts, translates all 16 PSK-derived low-entropy symbols in one ARM64 NEON `vqtbl4q_u8` dual-table pass, and splices the 15th raw encrypted byte into `raw_pos_at(frame_seq, g)` via branchless `vextq_u8` + `vbslq_u8` (`13.33%` body expansion; `0%` when `lowEntropy: false`); `decode_groups` extracts all 16 low-entropy lanes in a single `vbslq_u8` blend and validates/translates all 256 byte values via four quadrant `vqtbl4q_u8` register lookups + `vminvq_u8`. Under bulk traffic, `run_slot_tx` coalesces up to `32` queued packets (`<= 16,436` B) per AEAD seal and `write()` syscall while keeping `0 us` hold on sparse single packets, and flow selection uses a fixed `4,096`-entry 4-way set-associative SipHash-2-4 cache with zero steady-state heap allocations; see [docs/optimization.md](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) and [docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md) for the shared measurement methodology, socket tuning parameters, and link integration model.
