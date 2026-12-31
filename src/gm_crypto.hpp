#pragma once

/// Isolated ShangMi (`SM2`, `SM3`, `SM4`, `GM/T 0015` X.509v3 dual-certificate)
/// cryptographic wrapper for `kerlico/nitrogen`.
///
/// Only `gm_crypto.cpp` includes `<gmssl/*.h>`; this header exposes pure C++20
/// types so translation units that include BoringSSL `<openssl/*.h>` never mix
/// GmSSL and BoringSSL headers.

#include <array>
#include <cstdint>
#include <ctime>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace kerlico::nitrogen::gm {

/// KeyUsage bitmasks matching RFC 5280 / `GM/T 0015` (`X509_KU_*`).
inline constexpr int kKuDigitalSignature = (1 << 0);
inline constexpr int kKuNonRepudiation   = (1 << 1);
inline constexpr int kKuKeyEncipherment  = (1 << 2);
inline constexpr int kKuDataEncipherment = (1 << 3);
inline constexpr int kKuKeyAgreement     = (1 << 4);
inline constexpr int kKuKeyCertSign      = (1 << 5);
inline constexpr int kKuCrlSign          = (1 << 6);

/// Explicit volatile zeroization for temporary ShangMi private material.
void secure_zero(void* ptr, size_t len) noexcept;

/// Constant-time byte comparison (`true` iff `a.size() == b.size()` and all bytes match).
bool constant_time_equal(std::span<const uint8_t> a, std::span<const uint8_t> b) noexcept;

/// `GB/T 32905` / `GM/T 0004` 256-bit `SM3` digest.
std::array<uint8_t, 32> sm3_digest(std::span<const uint8_t> data);

/// `HMAC-SM3` (`PRF_HMAC_SM3`, 256-bit output).
std::array<uint8_t, 32> hmac_sm3(std::span<const uint8_t> key,
                                 std::span<const uint8_t> data);

/// RFC 7296 §2.13 `prf+` instantiated with `HMAC-SM3`.
std::vector<uint8_t> prf_plus_hmac_sm3(std::span<const uint8_t> key,
                                       std::span<const uint8_t> seed,
                                       size_t out_len);

/// `SM4-GCM` (`GB/T 32907` + `GB/T 36624`): 128-bit key, 12-byte IV (`4B salt || 8B explicit IV`),
/// arbitrary AAD, and 16-byte authentication tag.
bool sm4_gcm_seal(std::span<const uint8_t, 16> key,
                  std::span<const uint8_t, 12> iv,
                  std::span<const uint8_t> aad,
                  std::span<const uint8_t> plaintext,
                  std::span<uint8_t> ciphertext,
                  std::span<uint8_t, 16> tag);

bool sm4_gcm_open(std::span<const uint8_t, 16> key,
                  std::span<const uint8_t, 12> iv,
                  std::span<const uint8_t> aad,
                  std::span<const uint8_t> ciphertext,
                  std::span<const uint8_t, 16> tag,
                  std::span<uint8_t> plaintext);

/// Raw block `SM4-CBC` (`GB/T 32907`): 128-bit key, 16-byte IV, multiple-of-16-byte blocks
/// (IKEv2 `SK` and ESP `RFC 4303` apply their own protocol trailer padding).
bool sm4_cbc_encrypt(std::span<const uint8_t, 16> key,
                     std::span<const uint8_t, 16> iv,
                     std::span<const uint8_t> plaintext_blocks,
                     std::span<uint8_t> ciphertext_blocks);

bool sm4_cbc_decrypt(std::span<const uint8_t, 16> key,
                     std::span<const uint8_t, 16> iv,
                     std::span<const uint8_t> ciphertext_blocks,
                     std::span<uint8_t> plaintext_blocks);

/// Derives the 65-byte uncompressed `0x04 || X || Y` `sm2p256v1` public key from a 32-byte scalar
/// in `[1, n - 2]`. Rejects `0` and `>= n - 1`.
bool sm2_derive_public_uncompressed(std::span<const uint8_t, 32> private_scalar,
                                    std::array<uint8_t, 65>& out_uncompressed);

/// Encodes a validated 65-byte uncompressed `sm2p256v1` point into 33-byte `0x02/0x03 || X`.
bool sm2_compress_public(std::span<const uint8_t, 65> uncompressed,
                         std::array<uint8_t, 33>& out_compressed);

/// Accepts a 33-byte compressed (`0x02`/`0x03`) or 65-byte uncompressed (`0x04`) `sm2p256v1`
/// point and outputs canonical 65-byte `0x04 || X || Y`. Rejects infinity and off-curve points.
bool sm2_decompress_public(std::span<const uint8_t> point_bytes,
                           std::array<uint8_t, 65>& out_uncompressed);

/// Generates a fresh ephemeral `sm2p256v1` key pair (`32B` private scalar + `64B` wire `X || Y`).
bool sm2_ephemeral_keypair(std::array<uint8_t, 32>& out_private_scalar,
                           std::array<uint8_t, 64>& out_wire_xy);

/// Computes the 32-byte `sm2p256v1` ECDH shared secret `X` coordinate from a 32-byte local
/// private scalar and 64-byte peer `KE` payload (`X || Y`), rejecting invalid/infinity points.
bool sm2_ecdh_shared_secret(std::span<const uint8_t, 32> local_private_scalar,
                            std::span<const uint8_t, 64> peer_wire_xy,
                            std::array<uint8_t, 32>& out_shared_x);

/// Standard `GM/T 0009` `SM2-with-SM3` signature over `SM3(ZA || message)` using default ID
/// `"1234567812345678"`, returning ASN.1 DER `SM2Signature`.
bool sm2_sign_sm3(std::span<const uint8_t, 32> private_scalar,
                  std::span<const uint8_t> message,
                  std::vector<uint8_t>& out_der_sig,
                  std::string_view user_id = "1234567812345678");

bool sm2_verify_sm3(std::span<const uint8_t, 65> public_uncompressed,
                    std::span<const uint8_t> message,
                    std::span<const uint8_t> der_sig,
                    std::string_view user_id = "1234567812345678");

/// Parses a PEM-encoded SM2 private key (`EC PRIVATE KEY` or PKCS#8 `PRIVATE KEY`).
bool parse_sm2_private_key_pem(std::string_view pem,
                               std::array<uint8_t, 32>& out_private_scalar,
                               std::array<uint8_t, 65>& out_public_uncompressed);

/// Parses and validates external PKI `GM/T 0015` dual SM2 certificates and keys against `ca_pem`:
/// verifies `sm2sign-with-sm3` (`1.2.156.10197.1.501`) CA chain, validity timestamps,
/// public/private key match, distinct signing vs encryption keys, and strict `KeyUsage` separation.
bool validate_and_load_gmt0015_dual_pki(std::string_view sign_cert_pem,
                                        std::string_view sign_key_pem,
                                        std::string_view enc_cert_pem,
                                        std::string_view enc_key_pem,
                                        std::string_view ca_pem,
                                        std::array<uint8_t, 32>& out_sign_priv,
                                        std::array<uint8_t, 65>& out_sign_pub,
                                        std::array<uint8_t, 32>& out_enc_priv,
                                        std::array<uint8_t, 65>& out_enc_pub,
                                        std::vector<uint8_t>& out_sign_cert_der,
                                        std::vector<uint8_t>& out_enc_cert_der,
                                        std::string& error_reason);

/// Deterministically synthesizes compliant in-memory `GM/T 0015` X.509v3 signing and encryption
/// DER certificates (`sm2sign-with-sm3`, separated `KeyUsage`, fixed 2025–2035 UTC validity,
/// neutral enterprise DNs with zero software-identifying strings).
bool synthesize_gmt0015_dual_certs(std::span<const uint8_t, 32> sign_private,
                                   std::span<const uint8_t, 32> enc_private,
                                   std::string_view local_id,
                                   std::vector<uint8_t>& out_sign_cert_der,
                                   std::vector<uint8_t>& out_enc_cert_der,
                                   std::string& error_reason);

/// Verifies peer `[signCert, encCert]` DER certificates received inside encrypted `IKE_AUTH`
/// against `ca_pem` (`GmDualCertCa`) and outputs the peer's signing and encryption public keys.
bool verify_peer_gmt0015_dual_certs_ca(std::span<const uint8_t> sign_cert_der,
                                       std::span<const uint8_t> enc_cert_der,
                                       std::string_view ca_pem,
                                       std::array<uint8_t, 65>& out_peer_sign_pub,
                                       std::array<uint8_t, 65>& out_peer_enc_pub,
                                       std::string& error_reason);

/// Verifies peer `[signCert, encCert]` DER certificates received inside encrypted `IKE_AUTH`
/// in `GmDualKeyPin` mode (`GM/T 0015` structure, validity, separated `KeyUsage`, signature,
/// and constant-time match against `expected_sign_pub` and `expected_enc_pub`).
bool verify_peer_gmt0015_dual_certs_pinned(std::span<const uint8_t> sign_cert_der,
                                           std::span<const uint8_t> enc_cert_der,
                                           std::span<const uint8_t, 65> expected_sign_pub,
                                           std::span<const uint8_t, 65> expected_enc_pub,
                                           std::string& error_reason);

/// Encodes a 32-byte SM2 private scalar as PKCS#8 `-----BEGIN PRIVATE KEY-----` PEM.
bool encode_sm2_private_key_pem(std::span<const uint8_t, 32> private_scalar,
                                std::string& out_pem);

/// Builds a `GM/T 0015` X.509v3 SM2 CA PEM certificate (`BasicConstraints CA=TRUE`, `keyCertSign`).
bool build_gmt0015_ca_cert_pem(std::span<const uint8_t, 32> ca_private_scalar,
                               std::string_view common_name,
                               std::time_t not_before,
                               std::time_t not_after,
                               std::string& out_ca_pem);

/// Issues a `GM/T 0015` X.509v3 leaf PEM certificate signed by `ca_cert_pem` / `ca_private_scalar`.
bool build_gmt0015_leaf_cert_pem(std::span<const uint8_t, 32> leaf_private_scalar,
                                 std::string_view common_name,
                                 int key_usage_bits,
                                 std::time_t not_before,
                                 std::time_t not_after,
                                 std::string_view ca_cert_pem,
                                 std::span<const uint8_t, 32> ca_private_scalar,
                                 std::string& out_cert_pem);

}  // namespace kerlico::nitrogen::gm
