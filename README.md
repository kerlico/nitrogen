# kerlico/nitrogen

Encrypted router-to-router peer links for [Kerlico](https://github.com/kerlico/kerlico), carrying IPv4/IPv6 transit packets and an in-band MP-BGP byte channel over direct TCP, an existing landing, or opt-in upstream-assisted P2P hole punching:

- **Native `noise` framing**: Noise Protocol Framework rev 34 (`Noise_IK` and `Noise_IKpsk2` with X25519, ChaCha20-Poly1305 or AES-256-GCM, and SHA-256), 19-byte record overhead, multi-stream keyed 5-tuple / fragment-ID rendezvous striping, and hitless control-slot replacement.
- **Enterprise `ipsec-tcp` framing**: user-space RFC 9329 (`IKETCP`) + RFC 7296 IKEv2 + RFC 7383 `SKF` encrypted fragmentation + RFC 4303 direct tunnel-mode ESP with zero cleartext domain names or certificates, in-band `CREATE_CHILD_SA` rekeying, and RFC 7296 §2.4 `INFORMATIONAL` DPD.
- **ShangMi `gm-ipsec-tcp` framing**: `GM/T 0022-2023` IKEv2 and tunnel-mode ESP over RFC 9329 `IKETCP` (`sm2p256v1`, `PRF_HMAC_SM3`, `SM4-GCM` / `SM4-CBC`), supporting both external `GM/T 0015` dual-certificate PKI and deterministic in-memory dual-SM2 key pinning.

Link protocol alias: `nitrogen`. Inbound / landing roles: none (`links.<name>` only).

## Build and test

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR=<path to a kerlico checkout>   # omit to fetch kerlico/kerlico
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-nitrogen-server --version
```

## Documentation

- [docs/design.md](docs/design.md): wire formats, handshake sequences, session state machine, data plane, configuration, and security notes.
- [kerlico/kerlico docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md): overall server and MP-BGP routing architecture.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
