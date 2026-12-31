# kerlico/nitrogen

Authenticated router-to-router peer links (`PeerLink` and `BgpByteChannel`) for Kerlico: native Noise (`Noise_IK` / `Noise_IKpsk2`), enterprise RFC 9329 IKEv2/ESP over TCP (`ipsec-tcp`), and ShangMi `GM/T 0022-2023` IKEv2/ESP over TCP (`gm-ipsec-tcp`). Part of the Kerlico server; see https://github.com/kerlico/kerlico. This repository owns exactly one protocol: everything under `src/` and `tests/` plus its private `third_party/`.

## Read first

| Before you change… | Read |
|---|---|
| anything | the main repo's [docs/standards.md](https://github.com/kerlico/kerlico/blob/main/docs/standards.md) |
| this protocol's design | `docs/design.md` here |
| module boundaries, links, MP-BGP | [docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md) |
| data-plane hot paths | [docs/optimization.md](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) |

## Change rules

- `src/module.cpp` is the only entry point: it defines `kerlico::modules::nitrogen()` (`validate_link` and `make_link`) and owns top-level link JSON validation. The server reaches this protocol in no other way.
- Nitrogen owns stream authentication, transport encryption, slot scheduling, liveness probes, and the `64 KiB` reliable BGP continuity ring; it never parses BGP messages or owns the routing table.
- Secret keys, preshared keys, private scalars, and secret file paths never appear in logs, the API, or error messages.
- `third_party/gmssl` is compiled privately with hidden symbol visibility so zero symbols collide with BoringSSL `kerlico-crypto`.
- A design change updates `docs/design.md` in the same change. All docs, comments, and commit messages are in English, with mermaid diagrams for structure and flow.
- `cmake/KerlicoSdk.cmake` is a byte-identical copy of the main repo's `sdk/cmake/KerlicoSdk.cmake`; do not edit it here.

## Verify

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR=<path to a kerlico checkout>
cmake --build build -j8 && ctest --test-dir build --output-on-failure --no-tests=error
```

Omit `-DKERLICO_SDK_DIR` to fetch the SDK from `kerlico/kerlico` at `KERLICO_SDK_REF` (default `main`). The result is a single-protocol `kerlico-nitrogen-server` reading the same config format as `kerlico-server` (check one with `-t -c <file>`).

The main repository consumes this repository as the submodule `protocols/nitrogen`; a merged change there is followed by a submodule bump in `kerlico/kerlico`.
