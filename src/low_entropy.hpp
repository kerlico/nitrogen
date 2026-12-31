#pragma once

/// Session-keyed `15-to-17` hybrid low-entropy wire codec for Nitrogen.
///
/// Maps every 15 raw encrypted bytes into 17 wire bytes:
/// - 14 raw bytes (`2 x 56` bits) are unpacked into sixteen 7-bit indices and
///   mapped through a per-session, per-direction ChaCha20-permuted 128-symbol
///   low-Hamming-weight / printable-ASCII alphabet (`mean popcount = 3.2500`,
///   `73.44%` printable/whitespace ASCII).
/// - 1 raw encrypted byte (`8` uniform bits) is spliced directly into an
///   aperiodic, frame-sequence-mixed, ChaCha20-keyed position `p in 0..16`.
///
/// Combined wire properties (`13.33%` expansion):
/// - Mean bit density `popcount = (16 * 3.25 + 4.0) / 17 = 3.2941 < 3.40`.
/// - Printable/whitespace ASCII density `> 71%`.
/// - Full 256-byte support (`0x00..0xFF` all appear naturally across a stream,
///   avoiding static 128-symbol zero-bucket histogram signatures).
/// - Prime output group width (`17` bytes, `gcd(17, 8) == 1`).

#include <array>
#include <cstddef>
#include <cstdint>

namespace kerlico::nitrogen {

inline constexpr size_t kLowEntropyRawGroupBytes = 15;
inline constexpr size_t kLowEntropyWireGroupBytes = 17;

/// Canonical unpermuted 128-symbol low-entropy alphabet:
/// - 91 printable ASCII characters (`0x20..0x7A`, `0x7C`, excluding 4 weight-6
///   punctuation bytes `0x5F, 0x7B, 0x7D, 0x7E`)
/// - 3 ASCII whitespace characters (`0x09`, `0x0A`, `0x0D`)
/// - 1 weight-0 byte (`0x00`)
/// - 6 weight-1 bytes (`0x01, 0x02, 0x04, 0x08, 0x10, 0x80`)
/// - 15 weight-2 bytes (`0x03..0x18`, `0x81..0xC0`)
/// - 12 weight-3 bytes (`0x07..0x1C`, `0x83..0x86`)
inline constexpr std::array<uint8_t, 128> kBaseLowEntropyAlphabet = {
    // 91 printable ASCII (popcount sum = 361 - 24 = 337)
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
    0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
    0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F,
    0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
    0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E,
    0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67,
    0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F,
    0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77,
    0x78, 0x79, 0x7A, 0x7C,
    // 3 ASCII whitespace (popcount sum = 7)
    0x09, 0x0A, 0x0D,
    // 1 weight-0 + 6 weight-1 (popcount sum = 6)
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x80,
    // 15 weight-2 (popcount sum = 30)
    0x03, 0x05, 0x06, 0x0C, 0x11, 0x12, 0x14, 0x18,
    0x81, 0x82, 0x84, 0x88, 0x90, 0xA0, 0xC0,
    // 12 weight-3 (popcount sum = 36)
    0x07, 0x0B, 0x0E, 0x13, 0x15, 0x16, 0x19, 0x1A,
    0x1C, 0x83, 0x85, 0x86,
};

/// 64-symbol low-Hamming-weight printable ASCII alphabet (`[0x20..0x7E]`,
/// `mean popcount = 205 / 64 = 3.203125`, 100% printable ASCII) used for
/// 1-byte-granularity outer frame suffixes.
inline constexpr std::array<uint8_t, 64> kPrintableSuffixAlphabet = {
    ' ', '@',
    '!', '"', '$', '(', '0', 'A', 'B', 'D', 'H', 'P', '`',
    '#', '%', '&', ')', '*', ',', '1', '2', '4', '8', 'C', 'E', 'F',
    'I', 'J', 'L', 'Q', 'R', 'T', 'X', 'a', 'b', 'd', 'h', 'p',
    '3', '5', '6', '9', '-', '.', '/', ':', '=', 'G', 'K', 'M', 'N',
    'S', 'U', 'V', 'c', 'e', 'f', 'i', 'j', 'l', 'q', 'r', 't', 'x',
};

struct alignas(64) LowEntropyTable {
    std::array<uint8_t, 128> enc{};
    std::array<uint8_t, 256> dec_tagged{};  // `0x80 | idx7` if valid, `0x00` if invalid
    std::array<uint8_t, 512> raw_pos{};     // per-slot raw-byte lane in `0..16`

    LowEntropyTable() noexcept;
    explicit LowEntropyTable(const std::array<uint8_t, 32>& key) noexcept;

    /// Initializes `enc`, `dec_tagged`, and `raw_pos` deterministically from `key`
    /// using ChaCha20 Fisher-Yates permutation and unbiased bounded sampling.
    void init_keyed(const std::array<uint8_t, 32>& key) noexcept;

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

    /// Decodes `17 * groups` wire bytes from `wire_in` into `15 * groups` raw bytes
    /// in `raw_out` starting at group index `start_group` of `frame_seq`.
    /// Returns `false` immediately if any of the 16 low-entropy lanes in a group
    /// falls outside the 128-symbol alphabet. `wire_in` and `raw_out` may alias.
    bool decode_groups(uint64_t frame_seq,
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
