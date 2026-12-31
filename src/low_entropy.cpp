#include "low_entropy.hpp"

#include <openssl/chacha.h>
#include <openssl/crypto.h>

#include <cstring>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

namespace kerlico::nitrogen {

namespace {

consteval bool verify_base_alphabet() {
    std::array<bool, 256> seen{};
    size_t pop_sum = 0;
    size_t printable_count = 0;
    for (uint8_t b : kBaseLowEntropyAlphabet) {
        if (seen[b]) return false;
        seen[b] = true;
        uint8_t v = b;
        while (v != 0) {
            pop_sum += (v & 1u);
            v >>= 1u;
        }
        if ((b >= 0x20 && b <= 0x7E) || b == 0x09 || b == 0x0A || b == 0x0D) {
            ++printable_count;
        }
    }
    // Exact mean popcount = 416 / 128 = 3.2500, printable/whitespace = 94 / 128 (73.44%).
    return pop_sum == 416 && printable_count == 94;
}

consteval bool verify_printable_suffix_alphabet() {
    std::array<bool, 256> seen{};
    size_t pop_sum = 0;
    for (uint8_t b : kPrintableSuffixAlphabet) {
        if (b < 0x20 || b > 0x7E || seen[b]) return false;
        seen[b] = true;
        uint8_t v = b;
        while (v != 0) {
            pop_sum += (v & 1u);
            v >>= 1u;
        }
    }
    return pop_sum == 205;
}

static_assert(verify_base_alphabet(),
              "kBaseLowEntropyAlphabet must contain 128 unique low-popcount symbols");
static_assert(verify_printable_suffix_alphabet(),
              "kPrintableSuffixAlphabet must contain 64 unique low-popcount printable ASCII bytes");

#if defined(__aarch64__)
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

}  // namespace

LowEntropyTable::LowEntropyTable() noexcept {
    enc = kBaseLowEntropyAlphabet;
    dec_tagged.fill(0x00u);
    for (size_t i = 0; i < 128; ++i) {
        dec_tagged[enc[i]] = static_cast<uint8_t>(0x80u | i);
    }
    for (size_t i = 0; i < raw_pos.size(); ++i) {
        raw_pos[i] = static_cast<uint8_t>((i * 7u + 3u) % kLowEntropyWireGroupBytes);
    }
}

LowEntropyTable::LowEntropyTable(const std::array<uint8_t, 32>& key) noexcept {
    init_keyed(key);
}

void LowEntropyTable::init_keyed(const std::array<uint8_t, 32>& key) noexcept {
    uint8_t stream[1280]{};
    const uint8_t zeros[1280]{};
    const uint8_t nonce[12]{};
    CRYPTO_chacha_20(stream, zeros, sizeof(zeros), key.data(), nonce, 0);

    enc = kBaseLowEntropyAlphabet;
    for (size_t i = 127; i > 0; --i) {
        const uint16_t r16 =
            static_cast<uint16_t>(stream[2 * i]) | (static_cast<uint16_t>(stream[2 * i + 1]) << 8);
        const size_t j = (static_cast<uint32_t>(r16) * static_cast<uint32_t>(i + 1)) >> 16;
        const uint8_t tmp = enc[i];
        enc[i] = enc[j];
        enc[j] = tmp;
    }

    dec_tagged.fill(0x00u);
    for (size_t i = 0; i < 128; ++i) {
        dec_tagged[enc[i]] = static_cast<uint8_t>(0x80u | i);
    }

    const uint8_t* pos_stream = stream + 256;
    for (size_t i = 0; i < raw_pos.size(); ++i) {
        const uint16_t r16 = static_cast<uint16_t>(pos_stream[2 * i]) |
                             (static_cast<uint16_t>(pos_stream[2 * i + 1]) << 8);
        raw_pos[i] = static_cast<uint8_t>((static_cast<uint32_t>(r16) * 17u) >> 16);
    }

    OPENSSL_cleanse(stream, sizeof(stream));
}

void LowEntropyTable::cleanse() noexcept {
    OPENSSL_cleanse(enc.data(), enc.size());
    OPENSSL_cleanse(dec_tagged.data(), dec_tagged.size());
    OPENSSL_cleanse(raw_pos.data(), raw_pos.size());
}

void LowEntropyTable::encode_groups(uint64_t frame_seq,
                                    size_t start_group,
                                    const uint8_t* __restrict raw_in,
                                    size_t groups,
                                    uint8_t* __restrict wire_out) const noexcept {
#if defined(__aarch64__)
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
#else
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
#endif
}

bool LowEntropyTable::decode_groups(uint64_t frame_seq,
                                    size_t start_group,
                                    const uint8_t* wire_in,
                                    size_t groups,
                                    uint8_t* raw_out) const noexcept {
#if defined(__aarch64__)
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
#else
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
#endif
}

}  // namespace kerlico::nitrogen
