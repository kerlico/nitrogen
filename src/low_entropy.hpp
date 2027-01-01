#pragma once

/// PSK-keyed `15-to-17` hybrid low-entropy wire codec for Nitrogen.
///
/// Maps every 15 raw encrypted bytes into 17 wire bytes:
/// - 14 raw bytes (`2 x 56` bits) are unpacked into sixteen 7-bit indices and
///   mapped through a per-link PSK-derived, per-session ChaCha20-permuted
///   128-symbol low-Hamming-weight / printable-ASCII alphabet (`~73.4%`
///   printable/whitespace ASCII, `mean popcount ~ 3.29`, with the exact
///   128-byte symbol subset derived deterministically per link secret so no
///   universal static 128-byte set exists across links).
/// - 1 raw encrypted byte (`8` uniform bits) is spliced directly into an
///   aperiodic, frame-sequence-mixed, ChaCha20-keyed position `p in 0..16`.
///
/// Combined wire properties (`13.33%` expansion):
/// - Mean bit density `popcount < 3.36`.
/// - Printable/whitespace ASCII density `> 71%`.
/// - Full 256-byte support (`0x00..0xFF` all appear naturally across a stream).
/// - Prime output group width (`17` bytes, `gcd(17, 8) == 1`).

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace kerlico::nitrogen {

inline constexpr size_t kLowEntropyRawGroupBytes = 15;
inline constexpr size_t kLowEntropyWireGroupBytes = 17;

struct alignas(64) LowEntropyTable {
    std::array<uint8_t, 128> enc{};
    std::array<uint8_t, 256> dec_tagged{};  // `0x80 | idx7` if valid, `0x00` if invalid
    std::array<uint8_t, 512> raw_pos{};     // per-slot raw-byte lane in `0..16`

    LowEntropyTable() noexcept;
    explicit LowEntropyTable(const std::array<uint8_t, 32>& key) noexcept;
    ~LowEntropyTable() noexcept;

    LowEntropyTable(const LowEntropyTable&) noexcept = default;
    LowEntropyTable& operator=(const LowEntropyTable&) noexcept = default;
    LowEntropyTable(LowEntropyTable&&) noexcept = default;
    LowEntropyTable& operator=(LowEntropyTable&&) noexcept = default;

    /// Deterministically derives a link-specific 128-symbol low-entropy alphabet,
    /// symbol permutation, inverse lookup table, and 512-slot raw-byte lane
    /// schedule from a 32-byte link secret (`psk` or pre-handshake root secret).
    static LowEntropyTable from_psk(std::span<const uint8_t, 32> psk) noexcept;

    /// Default deterministic table instance for standalone codec unit tests.
    static const LowEntropyTable& instance() noexcept;

    /// Derives both the 128-symbol subset and per-instance permutation from `key`.
    void init_keyed(const std::array<uint8_t, 32>& key) noexcept;

    /// Permutes an already-derived link `base_alphabet` under a per-session or
    /// per-handshake `session_key` and derives a fresh `raw_pos` schedule.
    void init_keyed(const std::array<uint8_t, 32>& session_key,
                    const std::array<uint8_t, 128>& base_alphabet) noexcept;

    /// Zeroizes permuted lookup tables and position schedules on teardown.
    void cleanse() noexcept;

    /// Returns the raw-byte lane `0..16` for `(frame_seq, group_idx)`.
    uint8_t raw_pos_at(uint64_t frame_seq, size_t group_idx) const noexcept {
        const uint64_t mix = (frame_seq + 1ULL) * 0x9E3779B97F4A7C15ULL;
        const size_t idx = (static_cast<size_t>(mix >> 32) + group_idx * 131u) & 511u;
        return raw_pos[idx];
    }

    /// Encodes `15 * groups` raw bytes from `raw_in` into `17 * groups` wire bytes
    /// in `wire_out` starting at group index `start_group` of `frame_seq`.
    /// `raw_in` and `wire_out` must not overlap.
    void encode_groups(uint64_t frame_seq,
                       size_t start_group,
                       const uint8_t* __restrict raw_in,
                       size_t groups,
                       uint8_t* __restrict wire_out) const noexcept;

    /// Portable 64-bit SWAR scalar encoder (bit-exact with `encode_groups`).
    void encode_groups_scalar(uint64_t frame_seq,
                              size_t start_group,
                              const uint8_t* __restrict raw_in,
                              size_t groups,
                              uint8_t* __restrict wire_out) const noexcept;

    /// Decodes `17 * groups` wire bytes from `wire_in` into `15 * groups` raw bytes
    /// in `raw_out` starting at group index `start_group` of `frame_seq`.
    /// Returns `false` immediately if any of the 16 low-entropy lanes in a group
    /// falls outside this table's 128-symbol alphabet. `raw_out` may equal `wire_in`
    /// for in-place decoding, or must not overlap `wire_in`.
    bool decode_groups(uint64_t frame_seq,
                       size_t start_group,
                       const uint8_t* wire_in,
                       size_t groups,
                       uint8_t* raw_out) const noexcept;

    /// Portable 64-bit SWAR scalar decoder (bit-exact with `decode_groups`).
    bool decode_groups_scalar(uint64_t frame_seq,
                              size_t start_group,
                              const uint8_t* wire_in,
                              size_t groups,
                              uint8_t* raw_out) const noexcept;
};

/// Returns the smallest multiple of 15 greater than or equal to `n`.
inline constexpr size_t round_up_multiple_of_15(size_t n) noexcept {
    const size_t rem = n % kLowEntropyRawGroupBytes;
    return rem == 0 ? n : (n + (kLowEntropyRawGroupBytes - rem));
}

}  // namespace kerlico::nitrogen
