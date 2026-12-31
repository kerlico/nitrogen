# Nitrogen Design

- Repository: `kerlico/nitrogen` (module `nitrogen`, config alias `nitrogen`)
- Role: authenticated router-to-router peer link (`links.<name>`) carrying IPv4/IPv6 packets and a reliable `BgpByteChannel`
- Interoperability: Noise Protocol Framework rev 34 (`noise`), RFC 9329 + RFC 7296 + RFC 7383 + RFC 4303 (`ipsec-tcp`), and `GM/T 0022-2023` + `GM/T 0015` (`gm-ipsec-tcp`)
- Upstream design: [kerlico/kerlico docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md)

## 1. Scope

**Supported link profiles** (`links.<name>` with `"protocol": "nitrogen"`):

- `framing: "noise"` (default): Noise Protocol Framework revision 34 `Noise_IK` and `Noise_IKpsk2` over X25519, `chacha20-poly1305` (default) or `aes-256-gcm`, and SHA-256, designed for links dialled through `via: "landing"` / `"landing:<name>"` or private networks (`19` bytes outer record overhead per IP packet).
- `framing: "ipsec-tcp"`: user-space RFC 9329 (`IKETCP`) encapsulation of RFC 7296 IKEv2, RFC 7383 `SKF` encrypted fragmentation, and RFC 4303 direct tunnel-mode ESP (`AES-256-GCM-16` or `ChaCha20-Poly1305`, `PRF_HMAC_SHA2_256`, `ECP_256` Group 19 or `X25519` Group 31), authenticating inside encrypted `IKE_AUTH` via 32-byte PSK, pinned Ed25519 (RFC 8420), or X.509 CA certificates.
- `framing: "gm-ipsec-tcp"`: `GM/T 0022-2023` IPsec VPN over RFC 9329 `IKETCP` (`sm2p256v1`, `PRF_HMAC_SM3`, `SM4-GCM` default or `SM4-CBC` + `HMAC-SM3`), authenticating inside encrypted `IKE_AUTH` via 32-byte PSK, external `GM/T 0015` dual-SM2 PEM certificates, or direct dual-SM2 key pins with deterministic in-memory `GM/T 0015` certificate synthesis.

**Roles**: `PeerLink` and `BgpByteChannel` (`validate_link` and `make_link` only). Nitrogen exposes neither a client proxy `InboundNode` nor a proxy `Landing` dialer.

**Deliberately not supported**:

- Cleartext `"plain"` framing, automatic protocol sniffing, or unauthenticated cipher/PSK downgrade.
- Inline private keys or preshared keys in JSON configuration.
- Kernel `XFRM` or `PF_KEY` sockets; all IKEv2, ESP, and Noise cryptography executes in user space.
- BGP message parsing or route selection; Nitrogen transports opaque BGP bytes and validated IPv4/IPv6 packets for the SDK's `BgpEngine` and `FibRouter`.

## 2. Interoperability

- `noise` follows [Noise Protocol Framework revision 34](https://noiseprotocol.org/noise.html) (`Noise_IK_25519_ChaChaPoly_SHA256`, `Noise_IKpsk2_25519_ChaChaPoly_SHA256`, `Noise_IK_25519_AESGCM_SHA256`, `Noise_IKpsk2_25519_AESGCM_SHA256`) with prologue `"kerlico/nitrogen/v1" || linkId[16]` and 2-byte big-endian record length authenticated as explicit AEAD associated data. `tests/noise_and_session.cpp` verifies the handshake hash and transport ciphertexts byte-for-byte against the deterministic worked wire vector.
- `ipsec-tcp` follows RFC 9329 (`IKETCP` 6-byte initiator prefix and 2-byte length framing), RFC 7296 IKEv2 (`IKE_SA_INIT`, `IKE_AUTH`, `CREATE_CHILD_SA`, `INFORMATIONAL` DPD and `DELETE`), RFC 7383 (`SKF` encrypted fragmentation), RFC 8420 (`Ed25519` `AUTH`), and RFC 4303 tunnel-mode ESP (`Next Header` `4` IPv4, `41` IPv6, `59` dummy, `253` Nitrogen control), matching strongSwan `IKETCP` routed tunnel-mode wire framing.
- `gm-ipsec-tcp` follows `GM/T 0022-2023`, `GM/T 0015`, `GB/T 32918.3` (`sm2p256v1`), `GB/T 32905` (`SM3`), and `GB/T 32907` / `GB/T 36624` (`SM4-GCM` / `SM4-CBC`), verified against `GM/T 0022` and ShangMi primitive test vectors in `tests/ipsec.cpp`.

## 3. Architecture

```mermaid
flowchart TB
    MOD["src/module.cpp<br/>kerlico::modules::nitrogen()"]
    SESS["src/session.cpp<br/>NitrogenPeerLink + BgpByteChannel"]
    NOISE["src/noise.cpp<br/>Noise rev 34 IK / IKpsk2 + AEAD"]
    IPSEC["src/ipsec.cpp<br/>RFC 9329 IKETCP + IKEv2 + ESP"]
    GM["src/gm_crypto.cpp<br/>SM2 / SM3 / SM4 + GM/T 0015 X.509"]
    GMSSL["third_party/gmssl<br/>hidden-visibility C99 ShangMi subset"]
    BSSL["kerlico-crypto (SDK BoringSSL)"]
    OUT["kerlico-outbound (SDK)<br/>direct TCP 4500 or landing stream"]

    MOD --> SESS
    SESS --> NOISE
    SESS --> IPSEC
    SESS --> OUT
    NOISE --> BSSL
    IPSEC --> BSSL
    IPSEC --> GM
    GM --> GMSSL
```

`NitrogenPeerLink` owns slot admission, the `64 KiB` BGP retransmission ring, flow hashing, liveness timers, and state transitions, delegating per-stream cryptography to `NoiseTransportSession` or `IpsecTcpSession`.

| File | Role |
|---|---|
| `src/module.cpp` | `kerlico::modules::nitrogen()`: registers `validate_link` and `make_link` |
| `src/session.hpp/.cpp` | `NitrogenPeerLink`, `BgpByteChannel`, slot admission/cutover, `64 KiB` BGP ring, SipHash-2-4 5-tuple/fragment rendezvous cache, liveness and key-budget maintenance |
| `src/noise.hpp/.cpp` | Noise rev 34 `IK` / `IKpsk2` state machine, post-`Split()` explicit-AD record cipher, permission-checked 32-byte Base64 secret loader, `noise` settings validator |
| `src/ipsec.hpp/.cpp` | User-space RFC 9329 `IKETCP`, RFC 7296 / `GM/T 0022-2023` IKEv2, RFC 7383 `SKF`, in-band `CREATE_CHILD_SA` rekeying, RFC 7296 §2.4 DPD, and RFC 4303 tunnel-mode ESP |
| `src/gm_crypto.hpp/.cpp` | ShangMi wrapper (`SM2`, `SM3`, `SM4-GCM`, `SM4-CBC`) and `GM/T 0015` dual-certificate validation and deterministic synthesis |
| `third_party/gmssl/` | Private hidden-visibility C99 subset of GmSSL 3 isolated from BoringSSL symbols |

## 4. Wire format

### Native `noise` framing

Handshake messages use a 2-byte big-endian payload length (`00 60` + 96 bytes for `M1: e, es, s, ss`; `00 30` + 48 bytes for `M2: e, ee, se[, psk]`). Post-`Split()` transport records authenticate the 2-byte length header as AEAD associated data:

| Offset | Size | Field |
|---|---|---|
| `0` | `2` B | `be16(L)` (`17 <= L <= 16400`), authenticated as AEAD associated data |
| `2` | `L - 16` B | Ciphertext of `u8(kind) || body` (`1..16384` B plaintext) |
| `2 + L - 16` | `16` B | ChaCha20-Poly1305 (LE counter) or AES-256-GCM (BE counter) authentication tag |

### Enterprise `ipsec-tcp` and `gm-ipsec-tcp` framing (RFC 9329 `IKETCP`)

The dialer sends the 6-byte ASCII prefix `IKETCP` (`49 4b 45 54 43 50`) once per TCP stream. Every frame begins with `be16(TotalLength)` including the 2-byte length field itself:

| Frame type | Wire layout after `be16(TotalLength)` | Inner demultiplexing |
|---|---|---|
| IKEv2 control | `0x00000000` (4 B non-ESP marker) `\|\|` IKEv2 header (28 B) `\|\|` payloads (`SA`, `KE`, `Ni`/`Nr`, `SK` / `SKF`) | `IKE_SA_INIT`, encrypted `IKE_AUTH`, `CREATE_CHILD_SA`, `INFORMATIONAL` DPD / `DELETE` |
| Tunnel-mode ESP | `SPI` (4 B) `\|\|` `Seq` (4 B) `\|\|` `IV` (8/16 B) `\|\|` AEAD/CBC `[Payload \|\| Pad \|\| PadLen(1) \|\| NextHdr(1)]` `\|\|` `ICV` | `NextHdr = 4`: raw IPv4 (`0` extra header bytes)<br/>`NextHdr = 41`: raw IPv6 (`0` extra header bytes)<br/>`NextHdr = 59`: dummy packet (discarded)<br/>`NextHdr = 253`: Nitrogen control (`01..04` carry `kind \|\| linkId[16] \|\| body`; `10..21` carry `kind \|\| body`, padded per RFC 4303 §2.4) |

### Logical Nitrogen session records

| Kind (hex) | Body fields (big-endian) | Allowed slots and purpose |
|---|---|---|
| `01 OPEN` | `count:u8 (0..16), mtu:u16 (1280..9000)` | Initial `slot = 0` stream from dialer |
| `02 OPEN_OK` | `sid[16], count:u8, mtu:u16` | Listener negotiates `min(count)` and `min(mtu)` |
| `03 ATTACH` | `sid[16], slot:u8, generation:u64, rxNext:u64` | Dedicated data slot `1..count` (`rxNext = 0`) or replacement `slot = 0` |
| `04 ATTACH_OK` | `sid[16], slot:u8, generation:u64, rxNext:u64` | Listener confirms slot generation and echoes its `slot = 0` `rxNext` |
| `10 BGP_DATA` | `offset:u64, bytes[1..16375]` | `slot = 0` continuous BGP byte stream |
| `11 BGP_ACK` | `rxNext:u64` | `slot = 0` cumulative contiguous BGP acknowledgement |
| `20 PING`, `21 PONG` | `token:u64` | Same-stream probe (`noise` liveness or `telemetryRouting` data RTT) |
| `22 REPLACE` | empty | Listener soft-rekey replacement hint (`noise` only) |
| `40 IPv4`, `60 IPv6` | Complete validated IP packet `<= negotiated_mtu` | `slot = 0` when `count == 0`; `slot = 1..count` when `count > 0` |

## 5. Handshake and session lifecycle

```mermaid
sequenceDiagram
    participant D as Dialer
    participant L as Listener
    D->>L: Noise M1..M2 or IKETCP + IKE_SA_INIT + encrypted IKE_AUTH
    D->>L: Encrypted OPEN(count, mtu) [+ linkId on IPsec]
    L-->>D: Encrypted OPEN_OK(sid, min_count, min_mtu) [+ linkId on IPsec]
    opt Dedicated data slots (count in 1..16)
        D->>L: Fresh handshake + ATTACH(sid, slot, gen=1, rxNext=0)
        L-->>D: ATTACH_OK(sid, slot, gen=1, rxNext=0)
    end
    D<<->>L: BGP_DATA / BGP_ACK on slot 0 + IPv4 / IPv6 packets
    opt Hitless slot-0 replacement (ATTACH gen >= 1)
        D->>L: Fresh handshake + ATTACH(sid, slot=0, gen, dialer_rxNext)
        L-->>D: ATTACH_OK(sid, slot=0, gen, listener_rxNext)
        D<<->>L: Replay [peer_rxNext, txNext) under new keys (session_epoch unchanged)
    end
```

When `count == 0` (the default on `ipsec-tcp` and `gm-ipsec-tcp`), `OPEN_OK` immediately makes `slot = 0` usable for both BGP and IP forwarding over a single outer `TCP 4500` connection. When `count > 0`, the link enters `Binding` on `OPEN_OK` and transitions to `Ready` upon the first `ATTACH_OK` on `slot = 1..count`.

```mermaid
stateDiagram-v2
    [*] --> Down
    Down --> Binding : OPEN accepted (count #gt; 0)
    Down --> Ready : OPEN_OK (count == 0)
    Binding --> Ready : first data slot attached
    Binding --> Down : 10s open timeout or slot 0 lost
    Ready --> NoData : last dedicated data slot lost
    NoData --> Ready : data slot re-attached
    NoData --> Down : slot 0 lost
    Ready --> Recovering : slot 0 lost (fastFailoverMs #gt; 0)
    Recovering --> Ready : ATTACH(slot=0) within retained ring
    Recovering --> Down : grace expires, impossible offset, or no data remains
    Down --> [*] : stop()
```

`BgpByteChannel::session_epoch()` increments monotonically on each fresh `OPEN` / `OPEN_OK` session and remains constant across hitless `ATTACH(slot=0)` rebinds.

## 6. Data plane

Each bound `SlotStream` runs a `1 MiB`-stack `CompactThread` RX reader and an owned `1 MiB`-stack `CompactThread` TX writer with exclusive cipher ownership. Direct TCP sockets apply `tune_tcp_socket` (`TCP_NODELAY`, `SO_NOSIGPIPE`, kernel BBR where available) and cap `TCP_NOTSENT_LOWAT` at `64 KiB` when `streams == 0` so bulk IP traffic cannot queue multi-megabyte kernel socket buffers ahead of BGP `KEEPALIVE` or IKEv2 DPD frames.

```mermaid
flowchart LR
    BGP["BgpByteChannel::try_write<br/>64 KiB TX ring"] --> PRI["Slot 0 strict priority TX<br/>1. DPD / ACK / PING<br/>2. BGP_DATA chunks<br/>3. Bounded IP queue"]
    FIB["PeerLink::send_ip_packet<br/>exact IPv4 / IPv6 check"] --> HASH["Keyed SipHash-2-4<br/>5-tuple / frag_id + IPv6 ext walk"]
    HASH --> CACHE["4096-entry 4-way flow cache<br/>+ HRW rendezvous over live slots"]
    CACHE -->|"count == 0"| PRI
    CACHE -->|"count in 1..16"| DTX["Data slot 1..N TX queue<br/>(1024 pkts / 2 MiB cap)"]
    PRI --> SEAL["Noise explicit-AD AEAD<br/>or tunnel-mode ESP"]
    DTX --> SEAL
```

- **Short-write safety (`noise`)**: plaintext records wait in bounded queues before sealing; once sealed, `NoiseTransportSession` retains the exact ciphertext and write offset across partial `InboundStream::write` returns or `OpenError::Kind::Again`.
- **Fragment-consistent flow striping (`streams: 1..16`)**: unfragmented TCP/UDP/SCTP packets hash `(src, dst, proto, sport, dport)`; fragmented IPv4 packets (`MF` or fragment offset nonzero) and IPv6 packets carrying a Fragment extension header (parsed up to 8 bounded extension headers) hash `(src, dst, proto, frag_id)` so every fragment of one datagram lands on the same slot.
- **Activity-suppressed jittered liveness**: every slot records monotonic `lastRxAuthenticatedNs` on authenticated inbound frames. When `telemetryRouting` is `false`, `noise` `PING` (`1,000 ms ± 25%`) and IPsec empty `INFORMATIONAL` DPD (`30,000 ms ± 25%`) are suppressed whenever `lastRxAuthenticatedNs` advanced during the interval. When `telemetryRouting` is `true`, data carriers sample smoothed RTT via `PING` / `PONG`, updating `LinkMetrics::data_rtt_us` without mixing control-only `slot = 0` RTT when `count > 0`.

## 7. Configuration

Top-level `links.<name>` fields consumed by `nitrogen`:

| Key | Type | Default | Notes |
|---|---|---|---|
| `mode` | string | required | `"dial"` or `"listen"` |
| `address` / `listen` | string | required unless `p2p` enabled | Dial target host/IP or literal listener IP (`via` forbidden on `"listen"` and `"p2p"`; optional when `p2p` discovers peer endpoints dynamically) |
| `port` | number | required unless `p2p` enabled | `1..65535` (`0` or omitted allowed when opt-in `p2p` hole punching is enabled; conventionally `4500` for `ipsec-tcp` and `gm-ipsec-tcp`) |
| `via` | string | — | Optional `"landing"` or `"landing:<name>"` (`"dial"` only; landing endpoint is pinned per active session) |
| `p2p` | object | — | Optional opt-in upstream-assisted dual-stack IPv6 / NAT1 / DDNS Simultaneous-Open P2P hole-punching config (`assistAddress`, `assistPort`, `secretFile`, `rendezvousId` or `settings.linkId`, optional `enableIpv6`, `bindAddress`, `bindPort`, `bindAddressV6`, `bindPortV6`, `mappedEndpoints`, `punchTimeoutMs`, `maxFailures`, `cooldownMs`, `directFallback`); supplies connected streams via `LinkSpec::dial` and `LinkSpec::accept` |
| `streams` | number | `4` (`noise`), `0` (IPsec) | `0` multiplexes one TCP stream; `1..16` opens `slot = 0` + `streams` data slots (`50..250 ms` dial pacing on IPsec) |
| `mtu` | number | `1360` | Inner IP MTU in `1280..9000`; negotiated to `min(dialer, listener)` |
| `probeIntervalMs` | number | `1000` (`noise`), `30000` (IPsec) | Jittered `±25%` per arm; must be `> 0` |
| `probeTimeoutMs` | number | `3000` (`noise`), `90000` (IPsec) | Must be strictly greater than `probeIntervalMs` |
| `fastFailoverMs` | number | `1500` (`noise`), `5000` (IPsec) | `slot = 0` control continuity recovery grace (`>= 0`) |

`links.<name>.settings` keys (`src/noise.cpp`, `src/ipsec.cpp`):

| Key | Type | Default | Profiles | Notes |
|---|---|---|---|---|
| `framing` | string | `"noise"` | all | `"noise"`, `"ipsec-tcp"`, or `"gm-ipsec-tcp"` (`"plain"` rejected) |
| `linkId` | string | required | all | Exact 32 hexadecimal digits (16 bytes) |
| `cipher` | string | profile-dependent | all | `noise`: `"chacha20-poly1305"` (default), `"aes-256-gcm"`; `ipsec-tcp`: `"aes-256-gcm"` (default), `"chacha20-poly1305"`; `gm-ipsec-tcp`: `"sm4-gcm"` (default), `"sm4-cbc"` |
| `rekeySeconds` | number | `3600` | all | `1..604800`; stream replacement at `90% ± 10%` or `2^23` records on `noise`, in-band `CREATE_CHILD_SA` on IPsec |
| `privateKeyFile` | string | required on `noise` | `noise`, `ipsec-tcp` | `0600` regular file with canonical 44-char RFC 4648 Base64 32-byte X25519 (`noise`) or Ed25519 (`ipsec-tcp`) key |
| `peerPublicKey` | string | required on `noise` | `noise`, `ipsec-tcp` | Canonical 44-char RFC 4648 Base64 32-byte peer public key pin |
| `pskFile` | string | — | all | `0600` regular file with canonical 44-char Base64 32-byte random secret (`IKpsk2` on `noise`, `IKE_AUTH` PSK on IPsec) |
| `localId`, `peerId` | string | required on IPsec | `ipsec-tcp`, `gm-ipsec-tcp` | Reciprocal IKE identities carried only inside encrypted `IKE_AUTH` |
| `ikeDhGroup` | string | `"p256"` | `ipsec-tcp` | `"p256"` (Group 19) or `"x25519"` (Group 31) |
| `signCertFile`, `signKeyFile`, `caFile` | string | — | `ipsec-tcp`, `gm-ipsec-tcp` | PEM X.509 (`ipsec-tcp`) or `GM/T 0015` signing credentials (`gm-ipsec-tcp`) |
| `encCertFile`, `encKeyFile` | string | — | `gm-ipsec-tcp` | `GM/T 0015` SM2 encryption certificate/key (external PKI or direct-key file) |
| `peerSignPublicKey`, `peerEncPublicKey` | string | — | `gm-ipsec-tcp` | Base64 33-byte compressed or 65-byte uncompressed `sm2p256v1` pins |
| `gmTransforms` | object | `{130/129,129,129,1029}` | `gm-ipsec-tcp` | Optional private-use `GM/T 0022` Transform ID overrides (`encr`, `prf`, `integ`, `dh`) |

Default BGP timers returned via `LinkDefaults`: `keepaliveSec = 3, holdTimeSec = 9` on `noise` when effective `streams >= 1`; `keepaliveSec = 60, holdTimeSec = 180` on `ipsec-tcp`, `gm-ipsec-tcp`, or when `streams == 0`.

## 8. Security notes

- **Constant-time peer and link verification**: `noise` compares the decrypted initiator static X25519 public key against `peerPublicKey` with `CRYPTO_memcmp`; `ipsec-tcp` and `gm-ipsec-tcp` verify all peer identities and certificates strictly inside encrypted `IKE_AUTH` `SK` / `SKF` payloads (exposing zero cleartext domain names or certificates on TCP `4500`) and compare `linkId[16]` with `CRYPTO_memcmp` on `OPEN`, `OPEN_OK`, `ATTACH`, and `ATTACH_OK`.
- **Key hygiene and zeroization**: secret key files must be regular files (`S_ISREG`) with zero group/other permissions (`(st_mode & 0077) == 0`) and non-zero canonical 32-byte Base64 values. Self-pins, reused signing/encryption SM2 key pairs, and inline JSON secrets fail closed. Ephemeral DH scalars, Noise chaining keys, temporary HKDF outputs, and buffered BGP plaintext are erased with `OPENSSL_cleanse` on `Split()` and `stop()`.
- **Bounded admission and strict budgets**: listeners cap unauthenticated/unbound candidates at `32` with a 10-second handshake-and-binding deadline and a 10-second multi-stream opening deadline. Streams enforce hard cutoffs at `rekeySeconds` and `2^24` packets without counter wrap or cipher reuse.
- **Redaction**: secret values, private keys, PSKs, packet payloads, and secret file paths never appear in error strings, logs, or stats counter names.

## 9. Testing

| Test | Covers |
|---|---|
| `nitrogen_noise_and_session` | Deterministic worked wire vector (`handshake_hash`, `OPEN`, `OPEN_OK`, `PING`, `1,379`-byte `05 61` IP record), all 4 `IK`/`IKpsk2` x `ChaChaPoly`/`AESGCM` suites, AD tamper and pin/PSK mismatch rejection, short-write ciphertext retention, `0600` secret file permission/canonical-Base64/redaction checks, `LinkDefaults`, `64 KiB`+`120 KiB` BGP streaming, IPv4/IPv6 fragment & extension-header striping, hitless `slot = 0` key rotation preserving `session_epoch()`, landing endpoint pinning, `telemetryRouting` RTT sampling, `streams: 0` single-connection multiplexing, and pre/post-`stop()` descriptor parity |
| `nitrogen_ipsec` | RFC 9329 `IKETCP` framing, RFC 7296 IKEv2 (`AES-256-GCM`, `ChaCha20-Poly1305`, `P-256`, `X25519`), PSK / Ed25519 / X.509 CA authentication, RFC 7383 `SKF` encrypted fragmentation, `GM/T 0022-2023` ShangMi (`sm2p256v1`, `HMAC-SM3`, `SM4-GCM`, `SM4-CBC`), external `GM/T 0015` dual-cert PKI and deterministic direct-key synthesis, RFC 4303 direct tunnel-mode ESP (`NextHdr` `4`, `41`, `59`, `253` padding), in-band `CREATE_CHILD_SA` Child/IKE SA rekeying, and RFC 7296 §2.4 `INFORMATIONAL` DPD |
| `nitrogen_link_e2e` | End-to-end single-stream `ipsec-tcp`, multi-stream dual-key `gm-ipsec-tcp`, and 3-server upstream-assisted NAT1 P2P hole-punched `noise` lateral BGP peering (`p2pAssist` + `links.<name>.p2p`) with direct peer-to-peer IPv4/IPv6 overlay forwarding and descriptor parity |

## 10. Performance

Native `noise` adds `19` wire bytes per forwarded IP packet (`2`-byte length AD, `1`-byte encrypted kind, `16`-byte AEAD tag) with one AEAD operation per record and zero IKE control overhead. Direct tunnel-mode ESP on `ipsec-tcp` and `gm-ipsec-tcp` adds `36..39` wire bytes per IP packet (`78` bytes outer frame for a `40`-byte TCP ACK; `1,398` bytes for a `1,360`-byte IP packet) with zero inner Nitrogen header bytes. Flow selection uses a fixed `4,096`-entry 4-way set-associative SipHash-2-4 cache with zero steady-state heap allocations in the lookup path; see [optimization.md](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) for the shared measurement methodology and socket tuning parameters.
