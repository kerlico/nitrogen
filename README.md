# kerlico/nitrogen

Low-entropy, signature-free TCP router-to-router peer links for [Kerlico](https://github.com/kerlico/kerlico), carrying IPv4/IPv6 transit packets and an in-band MP-BGP byte channel over direct TCP, an existing landing, or opt-in upstream-assisted P2P hole punching:

- **PSK-keyed `15-to-17` hybrid low-entropy codec and sandwich framing**: maps 14 of every 15 encrypted bytes through a per-link PSK-derived, per-session ChaCha20-permuted 128-symbol low-Hamming-weight / printable-ASCII alphabet (`mean popcount ~ 3.29`) while splicing the 15th encrypted byte into a frame-sequence-mixed keyed lane `0..16` (`13.33%` body expansion, `mean popcount < 3.36`, `> 71%` printable/whitespace ASCII, full 256-byte histogram coverage across `0x00..0xFF`), paired with 1-byte-granularity full-printable-ASCII outer suffixes (`0..16` or `0..33` B) so wire frames carry uniform mod-17 and mod-8 coverage and zero TLS, HTTP, SNI, certificate, or fixed magic headers.
- **1-RTT PFS handshake, initial TCP write segmentation, and silent probe draining**: ephemeral X25519 key exchange pre-authenticated under pinned static X25519 keys and/or a 32-byte PSK (`K_root`), using a 12-byte sanitized printable-ASCII preamble salt to derive a fresh one-time handshake codec, authenticated `36..99` B printable-ASCII trailing suffixes, back-to-back initial TCP write segmentation, `±300 s` timestamp + three-epoch `4,096`-slot monotonic `nonce_i` replay protection, and unified randomized zero-response probe draining against invalid or replayed probes.
- **Multi-packet `16 KiB` batch coalescing and hitless multi-stream session mux**: hardware `AES-256-GCM` (default) or `ChaCha20-Poly1305` batching up to `32` queued records (`16,432` B) into one ChaCha20-masked 24-bit header frame (`0 us` hold on single packets), `1 + N` SipHash-2-4 rendezvous striping, and hitless `slot = 0` key rotation preserving `BgpByteChannel` epochs.
- **Opt-in `5 ms` hitless reliability (`reliability`)**: zero-hold systematic `GF(2^8)` Cauchy Reed-Solomon erasure coding (`K` data + `M` parity shards with NEON/SSSE3 split-nibble SIMD), `1+1` active-active parallel duplication for interactive packets, a `65,536`-packet deduplication bitmap with a bounded `5 ms` in-order playout ring, queue rescue, and multi-landing carrier striping.

Link protocol alias: `nitrogen`. Inbound / landing roles: none (`links.<name>` only).

## Build and test

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR=<path to a kerlico checkout>   # omit to fetch kerlico/kerlico
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-nitrogen-server --version
```

## Documentation

- [docs/design.md](docs/design.md): wire format, `15-to-17` low-entropy algebra, handshake sequence, session state machine, data plane, configuration, and security notes.
- [kerlico/kerlico docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md): overall server and MP-BGP routing architecture.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
