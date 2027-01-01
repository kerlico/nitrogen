#include "low_entropy.hpp"

#include <openssl/chacha.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hkdf.h>

#include <cstring>

#if defined(__aarch64__) && (!defined(__BYTE_ORDER__) || __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#define KERLICO_NITROGEN_NEON_LE 1
#include <arm_neon.h>
#elif (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
#define KERLICO_NITROGEN_X86_SSSE3 1
#include <cpuid.h>
#include <immintrin.h>
#include <tmmintrin.h>
#endif

namespace kerlico::nitrogen {

namespace {

consteval uint8_t byte_popcount(uint8_t b) noexcept {
    uint8_t c = 0;
    while (b != 0) {
        c = static_cast<uint8_t>(c + (b & 1u));
        b >>= 1u;
    }
    return c;
}

consteval bool is_printable_or_ws(uint8_t b) noexcept {
    return (b >= 0x20u && b <= 0x7Eu) || b == 0x09u || b == 0x0Au || b == 0x0Du;
}

// Disjoint candidate pools covering 190 low/moderate-Hamming-weight ASCII and
// binary framing bytes across `0x00..0xFF`. Each PSK selects a distinct 128-byte
// subset across all 6 pools so no byte is universally invariant across links.
struct CandidatePools {
    std::array<uint8_t, 71> print_w1234{};
    std::array<uint8_t, 20> print_w5{};
    std::array<uint8_t, 7> print_w6{};
    std::array<uint8_t, 22> bin_w012{};
    std::array<uint8_t, 30> bin_w3{};
    std::array<uint8_t, 40> bin_w4{};
};

consteval CandidatePools make_candidate_pools() {
    CandidatePools p{};
    size_t i_pw1234 = 0;
    size_t i_pw5 = 0;
    size_t i_pw6 = 0;
    size_t i_bw012 = 0;
    size_t i_bw3 = 0;
    size_t i_bw4 = 0;

    for (size_t v = 0; v < 256; ++v) {
        const uint8_t b = static_cast<uint8_t>(v);
        const uint8_t w = byte_popcount(b);
        if (is_printable_or_ws(b)) {
            if (w <= 4) {
                p.print_w1234[i_pw1234++] = b;
            } else if (w == 5) {
                p.print_w5[i_pw5++] = b;
            } else if (w == 6) {
                p.print_w6[i_pw6++] = b;
            }
        } else {
            if (w <= 2) {
                p.bin_w012[i_bw012++] = b;
            } else if (w == 3) {
                p.bin_w3[i_bw3++] = b;
            } else if (w == 4) {
                p.bin_w4[i_bw4++] = b;
            }
        }
    }
    return p;
}

consteval bool verify_candidate_pools() {
    const CandidatePools p = make_candidate_pools();
    std::array<bool, 256> seen{};
    auto check_span = [&](const uint8_t* data, size_t n) {
        for (size_t i = 0; i < n; ++i) {
            if (seen[data[i]]) return false;
            seen[data[i]] = true;
        }
        return true;
    };
    return check_span(p.print_w1234.data(), p.print_w1234.size()) &&
           check_span(p.print_w5.data(), p.print_w5.size()) &&
           check_span(p.print_w6.data(), p.print_w6.size()) &&
           check_span(p.bin_w012.data(), p.bin_w012.size()) &&
           check_span(p.bin_w3.data(), p.bin_w3.size()) &&
           check_span(p.bin_w4.data(), p.bin_w4.size());
}

inline constexpr CandidatePools kCandidatePools = make_candidate_pools();
static_assert(verify_candidate_pools(),
              "LowEntropyTable candidate pools must contain 190 pairwise-disjoint byte values");

// Unbiased bounded draw in `[0, bound)` from a 32-bit ChaCha20 word stream via Lemire's
// rejection method so finite pool selections carry zero modulo or 16-bit multiplication bias.
uint32_t draw_unbiased_u32(const uint8_t* stream,
                           size_t stream_len,
                           size_t& cursor,
                           uint32_t bound) noexcept {
    if (bound <= 1) return 0;
    const uint32_t threshold = (0u - bound) % bound;
    while (cursor + 4 <= stream_len) {
        const uint32_t r = static_cast<uint32_t>(stream[cursor]) |
                           (static_cast<uint32_t>(stream[cursor + 1]) << 8) |
                           (static_cast<uint32_t>(stream[cursor + 2]) << 16) |
                           (static_cast<uint32_t>(stream[cursor + 3]) << 24);
        cursor += 4;
        const uint64_t prod = static_cast<uint64_t>(r) * static_cast<uint64_t>(bound);
        if (static_cast<uint32_t>(prod) >= threshold) {
            return static_cast<uint32_t>(prod >> 32);
        }
    }
    return 0;
}

template <size_t N>
void sample_k_without_replacement(const std::array<uint8_t, N>& pool,
                                  size_t k,
                                  const uint8_t* stream,
                                  size_t stream_len,
                                  size_t& cursor,
                                  uint8_t*& out) noexcept {
    std::array<uint8_t, N> work = pool;
    for (size_t i = 0; i < k; ++i) {
        const uint32_t off =
            draw_unbiased_u32(stream, stream_len, cursor, static_cast<uint32_t>(N - i));
        const size_t pick = i + static_cast<size_t>(off);
        const uint8_t chosen = work[pick];
        work[pick] = work[i];
        work[i] = chosen;
        *out++ = chosen;
    }
    OPENSSL_cleanse(work.data(), work.size());
}

void derive_psk_alphabet(std::span<const uint8_t, 32> psk,
                         std::array<uint8_t, 128>& out_alphabet,
                         std::array<uint8_t, 32>& out_perm_key) noexcept {
    static constexpr uint8_t kSalt[] = "kerlico/nitrogen/v3/low-entropy-psk";
    static constexpr uint8_t kInfo[] = "alphabet-and-permutation";

    uint8_t prk[32]{};
    size_t prk_len = 0;
    uint8_t okm[64]{};
    const bool ok =
        HKDF_extract(prk, &prk_len, EVP_sha256(), psk.data(), psk.size(), kSalt,
                     sizeof(kSalt) - 1) == 1 &&
        prk_len == 32 &&
        HKDF_expand(okm, sizeof(okm), EVP_sha256(), prk, 32, kInfo, sizeof(kInfo) - 1) == 1;
    OPENSSL_cleanse(prk, sizeof(prk));
    if (!ok) {
        // Fallback to direct ChaCha20 expansion if HKDF were ever unavailable.
        const uint8_t zeros64[64]{};
        const uint8_t nonce12[12]{};
        CRYPTO_chacha_20(okm, zeros64, sizeof(okm), psk.data(), nonce12, 0);
    }

    uint8_t stream[1024]{};
    const uint8_t zeros[sizeof(stream)]{};
    const uint8_t nonce[12]{};
    CRYPTO_chacha_20(stream, zeros, sizeof(stream), okm, nonce, 0);
    std::memcpy(out_perm_key.data(), okm + 32, 32);
    OPENSSL_cleanse(okm, sizeof(okm));

    // Select 94 printable/whitespace bytes + 34 low-Hamming-weight binary framing bytes:
    // - Mode bit 0: 71 of 71 w1..4 + 19 of 20 w5 + 4 of 7 w6 = 94 printable/ws
    // - Mode bit 1: 70 of 71 w1..4 + 20 of 20 w5 + 4 of 7 w6 = 94 printable/ws
    // - Plus 21 of 22 w0..2 + 12 of 30 w3 + 1 of 40 w4 = 34 binary framing bytes
    // Total = 128 distinct symbols, popcount sum in [419, 425] (mean 3.27..3.32).
    size_t cursor = 0;
    const uint32_t mode = draw_unbiased_u32(stream, sizeof(stream), cursor, 2);
    uint8_t* dst = out_alphabet.data();
    if (mode == 0) {
        sample_k_without_replacement(kCandidatePools.print_w1234, 71, stream, sizeof(stream),
                                     cursor, dst);
        sample_k_without_replacement(kCandidatePools.print_w5, 19, stream, sizeof(stream), cursor,
                                     dst);
    } else {
        sample_k_without_replacement(kCandidatePools.print_w1234, 70, stream, sizeof(stream),
                                     cursor, dst);
        sample_k_without_replacement(kCandidatePools.print_w5, 20, stream, sizeof(stream), cursor,
                                     dst);
    }
    sample_k_without_replacement(kCandidatePools.print_w6, 4, stream, sizeof(stream), cursor, dst);
    sample_k_without_replacement(kCandidatePools.bin_w012, 21, stream, sizeof(stream), cursor, dst);
    sample_k_without_replacement(kCandidatePools.bin_w3, 12, stream, sizeof(stream), cursor, dst);
    sample_k_without_replacement(kCandidatePools.bin_w4, 1, stream, sizeof(stream), cursor, dst);

    OPENSSL_cleanse(stream, sizeof(stream));
}

#if defined(KERLICO_NITROGEN_NEON_LE) || defined(KERLICO_NITROGEN_X86_SSSE3)
struct SpliceMasks {
    alignas(16) uint8_t keep_lo[17][16]{};
    alignas(16) uint8_t eq_pos[17][16]{};
};

consteval SpliceMasks make_splice_masks() {
    SpliceMasks m{};
    for (size_t p = 0; p <= 16; ++p) {
        for (size_t j = 0; j < 16; ++j) {
            m.keep_lo[p][j] = (j < p) ? 0xFFu : 0x00u;
            m.eq_pos[p][j] = (j == p) ? 0xFFu : 0x00u;
        }
    }
    return m;
}

inline constexpr SpliceMasks kSpliceMasks = make_splice_masks();
#endif

inline uint64_t unpack_56_to_8x7(const uint8_t* __restrict p) noexcept {
    uint64_t x = uint64_t(p[0]) | (uint64_t(p[1]) << 8) | (uint64_t(p[2]) << 16) |
                 (uint64_t(p[3]) << 24) | (uint64_t(p[4]) << 32) | (uint64_t(p[5]) << 40) |
                 (uint64_t(p[6]) << 48);
    x = (x & 0x000000000FFFFFFFULL) | ((x & 0x00FFFFFFF0000000ULL) << 4);
    x = (x & 0x00003FFF00003FFFULL) | ((x & 0x0FFFC0000FFFC000ULL) << 2);
    x = (x & 0x007F007F007F007FULL) | ((x & 0x3F803F803F803F80ULL) << 1);
    return x;
}

inline void pack_8x7_to_56(uint64_t w, uint8_t* __restrict out) noexcept {
    w = (w & 0x007F007F007F007FULL) | ((w & 0x7F007F007F007F00ULL) >> 1);
    w = (w & 0x00003FFF00003FFFULL) | ((w & 0x3FFF00003FFF0000ULL) >> 2);
    w = (w & 0x000000000FFFFFFFULL) | ((w & 0x0FFFFFFF00000000ULL) >> 4);
    out[0] = static_cast<uint8_t>(w);
    out[1] = static_cast<uint8_t>(w >> 8);
    out[2] = static_cast<uint8_t>(w >> 16);
    out[3] = static_cast<uint8_t>(w >> 24);
    out[4] = static_cast<uint8_t>(w >> 32);
    out[5] = static_cast<uint8_t>(w >> 40);
    out[6] = static_cast<uint8_t>(w >> 48);
}

#if defined(KERLICO_NITROGEN_X86_SSSE3)
bool cpu_has_ssse3() noexcept {
    static const bool supported = []() noexcept -> bool {
        unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
        if (__get_cpuid(1, &eax, &ebx, &ecx, &edx) == 0) return false;
        return (ecx & bit_SSSE3) != 0;
    }();
    return supported;
}

bool cpu_has_avx2() noexcept {
    static const bool supported = []() noexcept -> bool {
        unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
        if (__get_cpuid(1, &eax, &ebx, &ecx, &edx) == 0) return false;
        if ((ecx & bit_OSXSAVE) == 0 || (ecx & bit_AVX) == 0) return false;
        uint32_t xcr0_lo = 0;
        uint32_t xcr0_hi = 0;
        asm volatile("xgetbv" : "=a"(xcr0_lo), "=d"(xcr0_hi) : "c"(0));
        if ((xcr0_lo & 0x6u) != 0x6u) return false;
        unsigned int eax7 = 0, ebx7 = 0, ecx7 = 0, edx7 = 0;
        if (__get_cpuid_count(7, 0, &eax7, &ebx7, &ecx7, &edx7) == 0) return false;
        return (ebx7 & bit_AVX2) != 0;
    }();
    return supported;
}

__attribute__((target("ssse3")))
void encode_groups_ssse3(const LowEntropyTable& tbl,
                         uint64_t frame_seq,
                         size_t start_group,
                         const uint8_t* __restrict raw_in,
                         size_t groups,
                         uint8_t* __restrict wire_out) noexcept {
    const __m128i t0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(tbl.enc.data() + 0));
    const __m128i t1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(tbl.enc.data() + 16));
    const __m128i t2 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(tbl.enc.data() + 32));
    const __m128i t3 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(tbl.enc.data() + 48));
    const __m128i t4 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(tbl.enc.data() + 64));
    const __m128i t5 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(tbl.enc.data() + 80));
    const __m128i t6 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(tbl.enc.data() + 96));
    const __m128i t7 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(tbl.enc.data() + 112));
    const __m128i mask0f = _mm_set1_epi8(0x0F);

    for (size_t g = 0; g < groups; ++g) {
        const uint8_t* s = raw_in + g * kLowEntropyRawGroupBytes;
        uint8_t* d = wire_out + g * kLowEntropyWireGroupBytes;
        const uint8_t p = tbl.raw_pos_at(frame_seq, start_group + g);

        const uint64_t u0 = unpack_56_to_8x7(s);
        const uint64_t u1 = unpack_56_to_8x7(s + 7);
        const __m128i idx = _mm_set_epi64x(static_cast<long long>(u1), static_cast<long long>(u0));
        const __m128i hi = _mm_and_si128(_mm_srli_epi16(idx, 4), mask0f);

        __m128i enc16 = _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_setzero_si128()), _mm_shuffle_epi8(t0, idx));
        enc16 = _mm_or_si128(enc16, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(1)), _mm_shuffle_epi8(t1, idx)));
        enc16 = _mm_or_si128(enc16, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(2)), _mm_shuffle_epi8(t2, idx)));
        enc16 = _mm_or_si128(enc16, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(3)), _mm_shuffle_epi8(t3, idx)));
        enc16 = _mm_or_si128(enc16, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(4)), _mm_shuffle_epi8(t4, idx)));
        enc16 = _mm_or_si128(enc16, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(5)), _mm_shuffle_epi8(t5, idx)));
        enc16 = _mm_or_si128(enc16, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(6)), _mm_shuffle_epi8(t6, idx)));
        enc16 = _mm_or_si128(enc16, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(7)), _mm_shuffle_epi8(t7, idx)));

        const __m128i shifted = _mm_slli_si128(enc16, 1);
        const __m128i keep_lo = _mm_load_si128(reinterpret_cast<const __m128i*>(kSpliceMasks.keep_lo[p]));
        const __m128i eq_pos = _mm_load_si128(reinterpret_cast<const __m128i*>(kSpliceMasks.eq_pos[p]));
        const __m128i v_raw = _mm_set1_epi8(static_cast<char>(s[14]));

        __m128i out_lo = _mm_or_si128(_mm_and_si128(keep_lo, enc16), _mm_andnot_si128(keep_lo, shifted));
        out_lo = _mm_or_si128(_mm_and_si128(eq_pos, v_raw), _mm_andnot_si128(eq_pos, out_lo));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(d), out_lo);
        const uint8_t e15 = static_cast<uint8_t>(_mm_extract_epi16(enc16, 7) >> 8);
        d[16] = (p == 16) ? s[14] : e15;
    }
}

__attribute__((target("ssse3")))
bool decode_groups_ssse3(const LowEntropyTable& tbl,
                         uint64_t frame_seq,
                         size_t start_group,
                         const uint8_t* wire_in,
                         size_t groups,
                         uint8_t* raw_out) noexcept {
    const uint8_t* dtab = tbl.dec_tagged.data();
    const __m128i dt0  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 0));
    const __m128i dt1  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 16));
    const __m128i dt2  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 32));
    const __m128i dt3  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 48));
    const __m128i dt4  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 64));
    const __m128i dt5  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 80));
    const __m128i dt6  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 96));
    const __m128i dt7  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 112));
    const __m128i dt8  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 128));
    const __m128i dt9  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 144));
    const __m128i dt10 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 160));
    const __m128i dt11 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 176));
    const __m128i dt12 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 192));
    const __m128i dt13 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 208));
    const __m128i dt14 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 224));
    const __m128i dt15 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 240));
    const __m128i mask0f = _mm_set1_epi8(0x0F);
    const __m128i mask7f = _mm_set1_epi8(0x7F);

    for (size_t g = 0; g < groups; ++g) {
        const uint8_t* s = wire_in + g * kLowEntropyWireGroupBytes;
        uint8_t* d = raw_out + g * kLowEntropyRawGroupBytes;
        const uint8_t p = tbl.raw_pos_at(frame_seq, start_group + g);
        const uint8_t raw14 = s[p];

        const __m128i v0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(s));
        const __m128i v1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(s + 1));
        const __m128i keep_lo = _mm_load_si128(reinterpret_cast<const __m128i*>(kSpliceMasks.keep_lo[p]));
        const __m128i enc16 = _mm_or_si128(_mm_and_si128(keep_lo, v0), _mm_andnot_si128(keep_lo, v1));

        const __m128i lo = _mm_and_si128(enc16, mask0f);
        const __m128i hi = _mm_and_si128(_mm_srli_epi16(enc16, 4), mask0f);

        __m128i tagged = _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_setzero_si128()), _mm_shuffle_epi8(dt0, lo));
        tagged = _mm_or_si128(tagged, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(1)),  _mm_shuffle_epi8(dt1, lo)));
        tagged = _mm_or_si128(tagged, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(2)),  _mm_shuffle_epi8(dt2, lo)));
        tagged = _mm_or_si128(tagged, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(3)),  _mm_shuffle_epi8(dt3, lo)));
        tagged = _mm_or_si128(tagged, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(4)),  _mm_shuffle_epi8(dt4, lo)));
        tagged = _mm_or_si128(tagged, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(5)),  _mm_shuffle_epi8(dt5, lo)));
        tagged = _mm_or_si128(tagged, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(6)),  _mm_shuffle_epi8(dt6, lo)));
        tagged = _mm_or_si128(tagged, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(7)),  _mm_shuffle_epi8(dt7, lo)));
        tagged = _mm_or_si128(tagged, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(8)),  _mm_shuffle_epi8(dt8, lo)));
        tagged = _mm_or_si128(tagged, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(9)),  _mm_shuffle_epi8(dt9, lo)));
        tagged = _mm_or_si128(tagged, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(10)), _mm_shuffle_epi8(dt10, lo)));
        tagged = _mm_or_si128(tagged, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(11)), _mm_shuffle_epi8(dt11, lo)));
        tagged = _mm_or_si128(tagged, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(12)), _mm_shuffle_epi8(dt12, lo)));
        tagged = _mm_or_si128(tagged, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(13)), _mm_shuffle_epi8(dt13, lo)));
        tagged = _mm_or_si128(tagged, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(14)), _mm_shuffle_epi8(dt14, lo)));
        tagged = _mm_or_si128(tagged, _mm_and_si128(_mm_cmpeq_epi8(hi, _mm_set1_epi8(15)), _mm_shuffle_epi8(dt15, lo)));

        if (_mm_movemask_epi8(tagged) != 0xFFFF) {
            return false;
        }
        const __m128i vals = _mm_and_si128(tagged, mask7f);
        const uint64_t w0 = static_cast<uint64_t>(_mm_cvtsi128_si64(vals));
        const uint64_t w1 = static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(vals, 8)));
        pack_8x7_to_56(w0, d);
        pack_8x7_to_56(w1, d + 7);
        d[14] = raw14;
    }
    return true;
}

__attribute__((target("avx2")))
void encode_groups_avx2(const LowEntropyTable& tbl,
                        uint64_t frame_seq,
                        size_t start_group,
                        const uint8_t* __restrict raw_in,
                        size_t groups,
                        uint8_t* __restrict wire_out) noexcept {
    const __m256i t0 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(tbl.enc.data() + 0)));
    const __m256i t1 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(tbl.enc.data() + 16)));
    const __m256i t2 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(tbl.enc.data() + 32)));
    const __m256i t3 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(tbl.enc.data() + 48)));
    const __m256i t4 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(tbl.enc.data() + 64)));
    const __m256i t5 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(tbl.enc.data() + 80)));
    const __m256i t6 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(tbl.enc.data() + 96)));
    const __m256i t7 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(tbl.enc.data() + 112)));
    const __m256i mask0f = _mm256_set1_epi8(0x0F);

    size_t g = 0;
    for (; g + 2 <= groups; g += 2) {
        const uint8_t* s0 = raw_in + g * kLowEntropyRawGroupBytes;
        const uint8_t* s1 = s0 + kLowEntropyRawGroupBytes;
        uint8_t* d0 = wire_out + g * kLowEntropyWireGroupBytes;
        uint8_t* d1 = d0 + kLowEntropyWireGroupBytes;
        const uint8_t p0 = tbl.raw_pos_at(frame_seq, start_group + g);
        const uint8_t p1 = tbl.raw_pos_at(frame_seq, start_group + g + 1);

        const uint64_t u0_0 = unpack_56_to_8x7(s0);
        const uint64_t u0_1 = unpack_56_to_8x7(s0 + 7);
        const uint64_t u1_0 = unpack_56_to_8x7(s1);
        const uint64_t u1_1 = unpack_56_to_8x7(s1 + 7);

        const __m256i idx = _mm256_set_epi64x(static_cast<long long>(u1_1),
                                              static_cast<long long>(u1_0),
                                              static_cast<long long>(u0_1),
                                              static_cast<long long>(u0_0));
        const __m256i hi = _mm256_and_si256(_mm256_srli_epi16(idx, 4), mask0f);

        __m256i enc32 = _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_setzero_si256()),
                                         _mm256_shuffle_epi8(t0, idx));
        enc32 = _mm256_or_si256(
            enc32, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(1)),
                                    _mm256_shuffle_epi8(t1, idx)));
        enc32 = _mm256_or_si256(
            enc32, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(2)),
                                    _mm256_shuffle_epi8(t2, idx)));
        enc32 = _mm256_or_si256(
            enc32, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(3)),
                                    _mm256_shuffle_epi8(t3, idx)));
        enc32 = _mm256_or_si256(
            enc32, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(4)),
                                    _mm256_shuffle_epi8(t4, idx)));
        enc32 = _mm256_or_si256(
            enc32, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(5)),
                                    _mm256_shuffle_epi8(t5, idx)));
        enc32 = _mm256_or_si256(
            enc32, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(6)),
                                    _mm256_shuffle_epi8(t6, idx)));
        enc32 = _mm256_or_si256(
            enc32, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(7)),
                                    _mm256_shuffle_epi8(t7, idx)));

        const __m256i shifted = _mm256_slli_si256(enc32, 1);
        const __m256i keep_lo = _mm256_set_m128i(
            _mm_load_si128(reinterpret_cast<const __m128i*>(kSpliceMasks.keep_lo[p1])),
            _mm_load_si128(reinterpret_cast<const __m128i*>(kSpliceMasks.keep_lo[p0])));
        const __m256i eq_pos = _mm256_set_m128i(
            _mm_load_si128(reinterpret_cast<const __m128i*>(kSpliceMasks.eq_pos[p1])),
            _mm_load_si128(reinterpret_cast<const __m128i*>(kSpliceMasks.eq_pos[p0])));
        const __m256i v_raw = _mm256_set_m128i(_mm_set1_epi8(static_cast<char>(s1[14])),
                                               _mm_set1_epi8(static_cast<char>(s0[14])));

        __m256i out32 = _mm256_blendv_epi8(shifted, enc32, keep_lo);
        out32 = _mm256_blendv_epi8(out32, v_raw, eq_pos);

        const __m128i enc0 = _mm256_castsi256_si128(enc32);
        const __m128i enc1 = _mm256_extracti128_si256(enc32, 1);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(d0), _mm256_castsi256_si128(out32));
        d0[16] = (p0 == 16) ? s0[14] : static_cast<uint8_t>(_mm_extract_epi16(enc0, 7) >> 8);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(d1), _mm256_extracti128_si256(out32, 1));
        d1[16] = (p1 == 16) ? s1[14] : static_cast<uint8_t>(_mm_extract_epi16(enc1, 7) >> 8);
    }
    if (g < groups) {
        encode_groups_ssse3(tbl, frame_seq, start_group + g,
                            raw_in + g * kLowEntropyRawGroupBytes, groups - g,
                            wire_out + g * kLowEntropyWireGroupBytes);
    }
}

__attribute__((target("avx2")))
bool decode_groups_avx2(const LowEntropyTable& tbl,
                        uint64_t frame_seq,
                        size_t start_group,
                        const uint8_t* wire_in,
                        size_t groups,
                        uint8_t* raw_out) noexcept {
    const uint8_t* dtab = tbl.dec_tagged.data();
    const __m256i dt0 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 0)));
    const __m256i dt1 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 16)));
    const __m256i dt2 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 32)));
    const __m256i dt3 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 48)));
    const __m256i dt4 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 64)));
    const __m256i dt5 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 80)));
    const __m256i dt6 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 96)));
    const __m256i dt7 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 112)));
    const __m256i dt8 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 128)));
    const __m256i dt9 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 144)));
    const __m256i dt10 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 160)));
    const __m256i dt11 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 176)));
    const __m256i dt12 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 192)));
    const __m256i dt13 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 208)));
    const __m256i dt14 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 224)));
    const __m256i dt15 = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(dtab + 240)));
    const __m256i mask0f = _mm256_set1_epi8(0x0F);
    const __m256i mask7f = _mm256_set1_epi8(0x7F);

    size_t g = 0;
    for (; g + 2 <= groups; g += 2) {
        const uint8_t* s0 = wire_in + g * kLowEntropyWireGroupBytes;
        const uint8_t* s1 = s0 + kLowEntropyWireGroupBytes;
        uint8_t* d0 = raw_out + g * kLowEntropyRawGroupBytes;
        uint8_t* d1 = d0 + kLowEntropyRawGroupBytes;
        const uint8_t p0 = tbl.raw_pos_at(frame_seq, start_group + g);
        const uint8_t p1 = tbl.raw_pos_at(frame_seq, start_group + g + 1);
        const uint8_t raw14_0 = s0[p0];
        const uint8_t raw14_1 = s1[p1];

        const __m256i v0 = _mm256_set_m128i(
            _mm_loadu_si128(reinterpret_cast<const __m128i*>(s1)),
            _mm_loadu_si128(reinterpret_cast<const __m128i*>(s0)));
        const __m256i v1 = _mm256_set_m128i(
            _mm_loadu_si128(reinterpret_cast<const __m128i*>(s1 + 1)),
            _mm_loadu_si128(reinterpret_cast<const __m128i*>(s0 + 1)));
        const __m256i keep_lo = _mm256_set_m128i(
            _mm_load_si128(reinterpret_cast<const __m128i*>(kSpliceMasks.keep_lo[p1])),
            _mm_load_si128(reinterpret_cast<const __m128i*>(kSpliceMasks.keep_lo[p0])));
        const __m256i enc32 = _mm256_blendv_epi8(v1, v0, keep_lo);

        const __m256i lo = _mm256_and_si256(enc32, mask0f);
        const __m256i hi = _mm256_and_si256(_mm256_srli_epi16(enc32, 4), mask0f);

        __m256i tagged = _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_setzero_si256()),
                                          _mm256_shuffle_epi8(dt0, lo));
        tagged = _mm256_or_si256(
            tagged, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(1)),
                                     _mm256_shuffle_epi8(dt1, lo)));
        tagged = _mm256_or_si256(
            tagged, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(2)),
                                     _mm256_shuffle_epi8(dt2, lo)));
        tagged = _mm256_or_si256(
            tagged, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(3)),
                                     _mm256_shuffle_epi8(dt3, lo)));
        tagged = _mm256_or_si256(
            tagged, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(4)),
                                     _mm256_shuffle_epi8(dt4, lo)));
        tagged = _mm256_or_si256(
            tagged, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(5)),
                                     _mm256_shuffle_epi8(dt5, lo)));
        tagged = _mm256_or_si256(
            tagged, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(6)),
                                     _mm256_shuffle_epi8(dt6, lo)));
        tagged = _mm256_or_si256(
            tagged, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(7)),
                                     _mm256_shuffle_epi8(dt7, lo)));
        tagged = _mm256_or_si256(
            tagged, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(8)),
                                     _mm256_shuffle_epi8(dt8, lo)));
        tagged = _mm256_or_si256(
            tagged, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(9)),
                                     _mm256_shuffle_epi8(dt9, lo)));
        tagged = _mm256_or_si256(
            tagged, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(10)),
                                     _mm256_shuffle_epi8(dt10, lo)));
        tagged = _mm256_or_si256(
            tagged, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(11)),
                                     _mm256_shuffle_epi8(dt11, lo)));
        tagged = _mm256_or_si256(
            tagged, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(12)),
                                     _mm256_shuffle_epi8(dt12, lo)));
        tagged = _mm256_or_si256(
            tagged, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(13)),
                                     _mm256_shuffle_epi8(dt13, lo)));
        tagged = _mm256_or_si256(
            tagged, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(14)),
                                     _mm256_shuffle_epi8(dt14, lo)));
        tagged = _mm256_or_si256(
            tagged, _mm256_and_si256(_mm256_cmpeq_epi8(hi, _mm256_set1_epi8(15)),
                                     _mm256_shuffle_epi8(dt15, lo)));

        if (static_cast<uint32_t>(_mm256_movemask_epi8(tagged)) != 0xFFFFFFFFu) {
            return false;
        }
        const __m256i vals = _mm256_and_si256(tagged, mask7f);
        const __m128i vals0 = _mm256_castsi256_si128(vals);
        const __m128i vals1 = _mm256_extracti128_si256(vals, 1);

        pack_8x7_to_56(static_cast<uint64_t>(_mm_cvtsi128_si64(vals0)), d0);
        pack_8x7_to_56(static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(vals0, 8))), d0 + 7);
        d0[14] = raw14_0;

        pack_8x7_to_56(static_cast<uint64_t>(_mm_cvtsi128_si64(vals1)), d1);
        pack_8x7_to_56(static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(vals1, 8))), d1 + 7);
        d1[14] = raw14_1;
    }
    if (g < groups) {
        return decode_groups_ssse3(tbl, frame_seq, start_group + g,
                                   wire_in + g * kLowEntropyWireGroupBytes, groups - g,
                                   raw_out + g * kLowEntropyRawGroupBytes);
    }
    return true;
}
#endif

}  // namespace

LowEntropyTable::LowEntropyTable() noexcept {
    static constexpr std::array<uint8_t, 32> kDefaultSeed = {
        0x4b, 0x65, 0x72, 0x6c, 0x69, 0x63, 0x6f, 0x2d,
        0x4e, 0x69, 0x74, 0x72, 0x6f, 0x67, 0x65, 0x6e,
        0x2d, 0x44, 0x65, 0x66, 0x61, 0x75, 0x6c, 0x74,
        0x2d, 0x54, 0x61, 0x62, 0x6c, 0x65, 0x30, 0x31,
    };
    init_keyed(kDefaultSeed);
}

LowEntropyTable::LowEntropyTable(const std::array<uint8_t, 32>& key) noexcept {
    init_keyed(key);
}

LowEntropyTable::~LowEntropyTable() noexcept {
    cleanse();
}

LowEntropyTable LowEntropyTable::from_psk(std::span<const uint8_t, 32> psk) noexcept {
    std::array<uint8_t, 128> alphabet{};
    std::array<uint8_t, 32> perm_key{};
    derive_psk_alphabet(psk, alphabet, perm_key);

    LowEntropyTable out;
    out.init_keyed(perm_key, alphabet);

    OPENSSL_cleanse(alphabet.data(), alphabet.size());
    OPENSSL_cleanse(perm_key.data(), perm_key.size());
    return out;
}

const LowEntropyTable& LowEntropyTable::instance() noexcept {
    static const LowEntropyTable kDefault{};
    return kDefault;
}

void LowEntropyTable::init_keyed(const std::array<uint8_t, 32>& key) noexcept {
    std::array<uint8_t, 128> alphabet{};
    std::array<uint8_t, 32> perm_key{};
    derive_psk_alphabet(key, alphabet, perm_key);
    init_keyed(perm_key, alphabet);
    OPENSSL_cleanse(alphabet.data(), alphabet.size());
    OPENSSL_cleanse(perm_key.data(), perm_key.size());
}

void LowEntropyTable::init_keyed(const std::array<uint8_t, 32>& session_key,
                                 const std::array<uint8_t, 128>& base_alphabet) noexcept {
    uint8_t stream[3072]{};
    const uint8_t zeros[sizeof(stream)]{};
    const uint8_t nonce[12]{};
    CRYPTO_chacha_20(stream, zeros, sizeof(stream), session_key.data(), nonce, 0);

    enc = base_alphabet;
    size_t cursor = 0;
    for (size_t i = 127; i > 0; --i) {
        const size_t j = static_cast<size_t>(
            draw_unbiased_u32(stream, sizeof(stream), cursor, static_cast<uint32_t>(i + 1)));
        const uint8_t tmp = enc[i];
        enc[i] = enc[j];
        enc[j] = tmp;
    }

    dec_tagged.fill(0x00u);
    for (size_t i = 0; i < 128; ++i) {
        dec_tagged[enc[i]] = static_cast<uint8_t>(0x80u | i);
    }

    for (size_t i = 0; i < raw_pos.size(); ++i) {
        raw_pos[i] = static_cast<uint8_t>(
            draw_unbiased_u32(stream, sizeof(stream), cursor, kLowEntropyWireGroupBytes));
    }

    OPENSSL_cleanse(stream, sizeof(stream));
}

void LowEntropyTable::cleanse() noexcept {
    OPENSSL_cleanse(enc.data(), enc.size());
    OPENSSL_cleanse(dec_tagged.data(), dec_tagged.size());
    OPENSSL_cleanse(raw_pos.data(), raw_pos.size());
}

void LowEntropyTable::encode_groups_scalar(uint64_t frame_seq,
                                           size_t start_group,
                                           const uint8_t* __restrict raw_in,
                                           size_t groups,
                                           uint8_t* __restrict wire_out) const noexcept {
    for (size_t g = 0; g < groups; ++g) {
        const uint8_t* s = raw_in + g * kLowEntropyRawGroupBytes;
        uint8_t* d = wire_out + g * kLowEntropyWireGroupBytes;
        const uint8_t p = raw_pos_at(frame_seq, start_group + g);

        const uint64_t u0 = unpack_56_to_8x7(s);
        const uint64_t u1 = unpack_56_to_8x7(s + 7);
        uint8_t e[16];
        e[0] = enc[(u0 >> 0) & 0x7Fu];
        e[1] = enc[(u0 >> 8) & 0x7Fu];
        e[2] = enc[(u0 >> 16) & 0x7Fu];
        e[3] = enc[(u0 >> 24) & 0x7Fu];
        e[4] = enc[(u0 >> 32) & 0x7Fu];
        e[5] = enc[(u0 >> 40) & 0x7Fu];
        e[6] = enc[(u0 >> 48) & 0x7Fu];
        e[7] = enc[(u0 >> 56) & 0x7Fu];
        e[8] = enc[(u1 >> 0) & 0x7Fu];
        e[9] = enc[(u1 >> 8) & 0x7Fu];
        e[10] = enc[(u1 >> 16) & 0x7Fu];
        e[11] = enc[(u1 >> 24) & 0x7Fu];
        e[12] = enc[(u1 >> 32) & 0x7Fu];
        e[13] = enc[(u1 >> 40) & 0x7Fu];
        e[14] = enc[(u1 >> 48) & 0x7Fu];
        e[15] = enc[(u1 >> 56) & 0x7Fu];

        if (p > 0) std::memcpy(d, e, p);
        d[p] = s[14];
        if (p < 16) std::memcpy(d + p + 1, e + p, 16 - p);
    }
}

void LowEntropyTable::encode_groups(uint64_t frame_seq,
                                    size_t start_group,
                                    const uint8_t* __restrict raw_in,
                                    size_t groups,
                                    uint8_t* __restrict wire_out) const noexcept {
#if defined(KERLICO_NITROGEN_NEON_LE)
    const uint8x16x4_t tbl_lo = vld1q_u8_x4(enc.data());
    const uint8x16x4_t tbl_hi = vld1q_u8_x4(enc.data() + 64);
    const uint8x16_t bias64 = vdupq_n_u8(64);
    for (size_t g = 0; g < groups; ++g) {
        const uint8_t* s = raw_in + g * kLowEntropyRawGroupBytes;
        uint8_t* d = wire_out + g * kLowEntropyWireGroupBytes;
        const uint8_t p = raw_pos_at(frame_seq, start_group + g);

        const uint64_t u0 = unpack_56_to_8x7(s);
        const uint64_t u1 = unpack_56_to_8x7(s + 7);
        const uint8x16_t idx =
            vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(u0), vcreate_u64(u1)));
        const uint8x16_t enc16 =
            vorrq_u8(vqtbl4q_u8(tbl_lo, idx), vqtbl4q_u8(tbl_hi, vsubq_u8(idx, bias64)));

        const uint8x16_t shifted = vextq_u8(enc16, enc16, 15);
        const uint8x16_t v_raw = vdupq_n_u8(s[14]);
        uint8x16_t out_lo = vbslq_u8(vld1q_u8(kSpliceMasks.keep_lo[p]), enc16, shifted);
        out_lo = vbslq_u8(vld1q_u8(kSpliceMasks.eq_pos[p]), v_raw, out_lo);
        vst1q_u8(d, out_lo);
        d[16] = (p == 16) ? s[14] : vgetq_lane_u8(enc16, 15);
    }
#elif defined(KERLICO_NITROGEN_X86_SSSE3)
    if (groups >= 2 && cpu_has_avx2()) {
        encode_groups_avx2(*this, frame_seq, start_group, raw_in, groups, wire_out);
        return;
    }
    if (cpu_has_ssse3()) {
        encode_groups_ssse3(*this, frame_seq, start_group, raw_in, groups, wire_out);
        return;
    }
    encode_groups_scalar(frame_seq, start_group, raw_in, groups, wire_out);
#else
    encode_groups_scalar(frame_seq, start_group, raw_in, groups, wire_out);
#endif
}

bool LowEntropyTable::decode_groups_scalar(uint64_t frame_seq,
                                           size_t start_group,
                                           const uint8_t* wire_in,
                                           size_t groups,
                                           uint8_t* raw_out) const noexcept {
    const uint8_t* dtab = dec_tagged.data();
    for (size_t g = 0; g < groups; ++g) {
        const uint8_t* s = wire_in + g * kLowEntropyWireGroupBytes;
        uint8_t* d = raw_out + g * kLowEntropyRawGroupBytes;
        const uint8_t p = raw_pos_at(frame_seq, start_group + g);
        const uint8_t raw14 = s[p];

        uint8_t e[16];
        if (p > 0) std::memcpy(e, s, p);
        if (p < 16) std::memcpy(e + p, s + p + 1, 16 - p);

        uint64_t w0 = 0;
        uint64_t w1 = 0;
        uint8_t ok_all = 0x80u;
        for (size_t j = 0; j < 8; ++j) {
            const uint8_t t0 = dtab[e[j]];
            const uint8_t t1 = dtab[e[8 + j]];
            ok_all &= (t0 & t1);
            w0 |= uint64_t(t0 & 0x7Fu) << (8 * j);
            w1 |= uint64_t(t1 & 0x7Fu) << (8 * j);
        }
        if ((ok_all & 0x80u) == 0) {
            return false;
        }
        pack_8x7_to_56(w0, d);
        pack_8x7_to_56(w1, d + 7);
        d[14] = raw14;
    }
    return true;
}

bool LowEntropyTable::decode_groups(uint64_t frame_seq,
                                    size_t start_group,
                                    const uint8_t* wire_in,
                                    size_t groups,
                                    uint8_t* raw_out) const noexcept {
#if defined(KERLICO_NITROGEN_NEON_LE)
    const uint8x16x4_t dt0 = vld1q_u8_x4(dec_tagged.data());
    const uint8x16x4_t dt1 = vld1q_u8_x4(dec_tagged.data() + 64);
    const uint8x16x4_t dt2 = vld1q_u8_x4(dec_tagged.data() + 128);
    const uint8x16x4_t dt3 = vld1q_u8_x4(dec_tagged.data() + 192);
    const uint8x16_t b64 = vdupq_n_u8(64);
    const uint8x16_t b128 = vdupq_n_u8(128);
    const uint8x16_t b192 = vdupq_n_u8(192);
    const uint8x16_t mask7f = vdupq_n_u8(0x7Fu);

    for (size_t g = 0; g < groups; ++g) {
        const uint8_t* s = wire_in + g * kLowEntropyWireGroupBytes;
        uint8_t* d = raw_out + g * kLowEntropyRawGroupBytes;
        const uint8_t p = raw_pos_at(frame_seq, start_group + g);
        const uint8_t raw14 = s[p];

        const uint8x16_t v0 = vld1q_u8(s);
        const uint8x16_t v1 = vld1q_u8(s + 1);
        const uint8x16_t enc16 = vbslq_u8(vld1q_u8(kSpliceMasks.keep_lo[p]), v0, v1);

        const uint8x16_t q0 = vqtbl4q_u8(dt0, enc16);
        const uint8x16_t q1 = vqtbl4q_u8(dt1, vsubq_u8(enc16, b64));
        const uint8x16_t q2 = vqtbl4q_u8(dt2, vsubq_u8(enc16, b128));
        const uint8x16_t q3 = vqtbl4q_u8(dt3, vsubq_u8(enc16, b192));
        const uint8x16_t tagged = vorrq_u8(vorrq_u8(q0, q1), vorrq_u8(q2, q3));
        if (vminvq_u8(tagged) < 0x80u) {
            return false;
        }

        const uint64x2_t idx64 = vreinterpretq_u64_u8(vandq_u8(tagged, mask7f));
        pack_8x7_to_56(vgetq_lane_u64(idx64, 0), d);
        pack_8x7_to_56(vgetq_lane_u64(idx64, 1), d + 7);
        d[14] = raw14;
    }
    return true;
#elif defined(KERLICO_NITROGEN_X86_SSSE3)
    if (groups >= 2 && cpu_has_avx2()) {
        return decode_groups_avx2(*this, frame_seq, start_group, wire_in, groups, raw_out);
    }
    if (cpu_has_ssse3()) {
        return decode_groups_ssse3(*this, frame_seq, start_group, wire_in, groups, raw_out);
    }
    return decode_groups_scalar(frame_seq, start_group, wire_in, groups, raw_out);
#else
    return decode_groups_scalar(frame_seq, start_group, wire_in, groups, raw_out);
#endif
}

}  // namespace kerlico::nitrogen

#undef KERLICO_NITROGEN_NEON_LE
#undef KERLICO_NITROGEN_X86_SSSE3
