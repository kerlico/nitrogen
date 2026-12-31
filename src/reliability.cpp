#include "reliability.hpp"

#if defined(__aarch64__)
#include <arm_neon.h>
#elif defined(__SSSE3__)
#include <tmmintrin.h>
#endif

#include <algorithm>
#include <bit>
#include <chrono>
#include <cstring>
#include <limits>
#include <set>

namespace kerlico::nitrogen {

namespace {

constexpr int64_t kMsToNs = 1'000'000LL;

int64_t now_ns() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

uint16_t read_be16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>((uint16_t(p[0]) << 8) | uint16_t(p[1]));
}

uint32_t read_be32(const uint8_t* p) noexcept {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) |
           uint32_t(p[3]);
}

uint64_t read_be64(const uint8_t* p) noexcept {
    uint64_t v = 0;
    for (size_t i = 0; i < 8; ++i) {
        v = (v << 8) | uint64_t(p[i]);
    }
    return v;
}

void write_be16(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}

void write_be32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

void write_be64(uint8_t* p, uint64_t v) noexcept {
    for (size_t i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>((v >> (8 * (7 - i))) & 0xFFu);
    }
}

bool validate_inner_ip_packet(std::span<const uint8_t> pkt, uint16_t max_mtu) noexcept {
    if (pkt.size() < 20 || pkt.size() > max_mtu) return false;
    const uint8_t ver = static_cast<uint8_t>(pkt[0] >> 4);
    if (ver == 4) {
        const size_t ihl = size_t(pkt[0] & 0x0Fu) * 4;
        if (ihl < 20 || ihl > pkt.size()) return false;
        return read_be16(pkt.data() + 2) == pkt.size();
    }
    if (ver == 6) {
        if (pkt.size() < 40) return false;
        return size_t(40) + size_t(read_be16(pkt.data() + 4)) == pkt.size();
    }
    return false;
}

bool read_strict_u64_json(const nlohmann::json& val, uint64_t& out) noexcept {
    if (val.is_number_unsigned()) {
        out = val.get<uint64_t>();
        return true;
    }
    if (val.is_number_integer()) {
        const int64_t v = val.get<int64_t>();
        if (v < 0) return false;
        out = static_cast<uint64_t>(v);
        return true;
    }
    return false;
}

struct alignas(64) Gf256Tables {
    std::array<uint8_t, 512> exp{};
    std::array<uint8_t, 256> log{};
    std::array<uint8_t, 256> inv{};
    alignas(16) uint8_t mul_lo[256][16]{};
    alignas(16) uint8_t mul_hi[256][16]{};

    Gf256Tables() noexcept {
        uint32_t x = 1;
        for (size_t i = 0; i < 255; ++i) {
            exp[i] = static_cast<uint8_t>(x);
            exp[i + 255] = static_cast<uint8_t>(x);
            log[x] = static_cast<uint8_t>(i);
            x <<= 1;
            if ((x & 0x100u) != 0) {
                x ^= 0x11Du;  // x^8 + x^4 + x^3 + x^2 + 1
            }
        }
        exp[510] = exp[0];
        exp[511] = exp[1];
        log[0] = 0;
        inv[0] = 0;
        inv[1] = 1;
        for (size_t a = 2; a < 256; ++a) {
            inv[a] = exp[255 - log[a]];
        }

        for (size_t c = 0; c < 256; ++c) {
            for (size_t nib = 0; nib < 16; ++nib) {
                if (c == 0) {
                    mul_lo[c][nib] = 0;
                    mul_hi[c][nib] = 0;
                } else {
                    mul_lo[c][nib] = (nib == 0)
                                         ? 0
                                         : exp[size_t(log[c]) + size_t(log[nib])];
                    const size_t hi_val = nib << 4;
                    mul_hi[c][nib] = (hi_val == 0)
                                         ? 0
                                         : exp[size_t(log[c]) + size_t(log[hi_val])];
                }
            }
        }
    }
};

const Gf256Tables& gf_tables() noexcept {
    static const Gf256Tables kTables{};
    return kTables;
}

// Inverts an `r x r` (`1 <= r <= 4`) matrix over `GF(2^8)` on the stack via Gauss-Jordan.
bool invert_small_gf256_matrix(const uint8_t mat[kMaxFecParityShards][kMaxFecParityShards],
                               uint8_t inv_out[kMaxFecParityShards][kMaxFecParityShards],
                               size_t r) noexcept {
    if (r == 0 || r > kMaxFecParityShards) return false;
    uint8_t aug[kMaxFecParityShards][2 * kMaxFecParityShards]{};
    for (size_t row = 0; row < r; ++row) {
        for (size_t col = 0; col < r; ++col) {
            aug[row][col] = mat[row][col];
            aug[row][r + col] = (row == col) ? 1u : 0u;
        }
    }

    for (size_t col = 0; col < r; ++col) {
        size_t pivot = col;
        while (pivot < r && aug[pivot][col] == 0) {
            ++pivot;
        }
        if (pivot == r) return false;
        if (pivot != col) {
            for (size_t j = 0; j < 2 * r; ++j) {
                std::swap(aug[col][j], aug[pivot][j]);
            }
        }

        const uint8_t inv_piv = gf256_inv(aug[col][col]);
        if (inv_piv == 0) return false;
        for (size_t j = 0; j < 2 * r; ++j) {
            aug[col][j] = gf256_mul(aug[col][j], inv_piv);
        }

        for (size_t row = 0; row < r; ++row) {
            if (row == col) continue;
            const uint8_t factor = aug[row][col];
            if (factor == 0) continue;
            for (size_t j = 0; j < 2 * r; ++j) {
                aug[row][j] ^= gf256_mul(factor, aug[col][j]);
            }
        }
    }

    for (size_t row = 0; row < r; ++row) {
        for (size_t col = 0; col < r; ++col) {
            inv_out[row][col] = aug[row][r + col];
        }
    }
    return true;
}

}  // namespace

// ------------------------------------------------ GF(2^8) Cauchy Primitives ---

uint8_t gf256_mul(uint8_t a, uint8_t b) noexcept {
    if (a == 0 || b == 0) return 0;
    const auto& t = gf_tables();
    return t.exp[size_t(t.log[a]) + size_t(t.log[b])];
}

uint8_t gf256_inv(uint8_t a) noexcept {
    return gf_tables().inv[a];
}

uint8_t cauchy_coeff(uint8_t parity_idx, uint8_t data_idx, uint8_t parity_count) noexcept {
    const uint8_t denom = static_cast<uint8_t>(parity_idx ^ (parity_count + data_idx));
    return gf_tables().inv[denom];
}

void gf256_mul_acc(uint8_t* __restrict dst,
                   const uint8_t* __restrict src,
                   uint8_t coeff,
                   size_t len) noexcept {
    if (coeff == 0 || len == 0) return;

    if (coeff == 1) {
        size_t i = 0;
#if defined(__aarch64__)
        for (; i + 32 <= len; i += 32) {
            uint8x16_t d0 = vld1q_u8(dst + i);
            uint8x16_t s0 = vld1q_u8(src + i);
            uint8x16_t d1 = vld1q_u8(dst + i + 16);
            uint8x16_t s1 = vld1q_u8(src + i + 16);
            vst1q_u8(dst + i, veorq_u8(d0, s0));
            vst1q_u8(dst + i + 16, veorq_u8(d1, s1));
        }
        for (; i + 16 <= len; i += 16) {
            vst1q_u8(dst + i, veorq_u8(vld1q_u8(dst + i), vld1q_u8(src + i)));
        }
#elif defined(__SSSE3__)
        for (; i + 16 <= len; i += 16) {
            __m128i d = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + i));
            __m128i s = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + i));
            _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + i), _mm_xor_si128(d, s));
        }
#endif
        for (; i < len; ++i) {
            dst[i] ^= src[i];
        }
        return;
    }

    const auto& t = gf_tables();
    const uint8_t* __restrict t_lo = t.mul_lo[coeff];
    const uint8_t* __restrict t_hi = t.mul_hi[coeff];
    size_t i = 0;

#if defined(__aarch64__)
    const uint8x16_t vlo = vld1q_u8(t_lo);
    const uint8x16_t vhi = vld1q_u8(t_hi);
    const uint8x16_t mask0f = vdupq_n_u8(0x0Fu);
    for (; i + 32 <= len; i += 32) {
        const uint8x16_t s0 = vld1q_u8(src + i);
        const uint8x16_t s1 = vld1q_u8(src + i + 16);
        const uint8x16_t p0 =
            veorq_u8(vqtbl1q_u8(vlo, vandq_u8(s0, mask0f)), vqtbl1q_u8(vhi, vshrq_n_u8(s0, 4)));
        const uint8x16_t p1 =
            veorq_u8(vqtbl1q_u8(vlo, vandq_u8(s1, mask0f)), vqtbl1q_u8(vhi, vshrq_n_u8(s1, 4)));
        vst1q_u8(dst + i, veorq_u8(vld1q_u8(dst + i), p0));
        vst1q_u8(dst + i + 16, veorq_u8(vld1q_u8(dst + i + 16), p1));
    }
    for (; i + 16 <= len; i += 16) {
        const uint8x16_t s0 = vld1q_u8(src + i);
        const uint8x16_t p0 =
            veorq_u8(vqtbl1q_u8(vlo, vandq_u8(s0, mask0f)), vqtbl1q_u8(vhi, vshrq_n_u8(s0, 4)));
        vst1q_u8(dst + i, veorq_u8(vld1q_u8(dst + i), p0));
    }
#elif defined(__SSSE3__)
    const __m128i vlo = _mm_load_si128(reinterpret_cast<const __m128i*>(t_lo));
    const __m128i vhi = _mm_load_si128(reinterpret_cast<const __m128i*>(t_hi));
    const __m128i mask0f = _mm_set1_epi8(0x0F);
    for (; i + 16 <= len; i += 16) {
        const __m128i s0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + i));
        const __m128i lo_idx = _mm_and_si128(s0, mask0f);
        const __m128i hi_idx = _mm_and_si128(_mm_srli_epi16(s0, 4), mask0f);
        const __m128i p0 = _mm_xor_si128(_mm_shuffle_epi8(vlo, lo_idx),
                                         _mm_shuffle_epi8(vhi, hi_idx));
        const __m128i d0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + i));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + i), _mm_xor_si128(d0, p0));
    }
#endif

    for (; i < len; ++i) {
        const uint8_t s = src[i];
        dst[i] ^= static_cast<uint8_t>(t_lo[s & 0x0Fu] ^ t_hi[s >> 4]);
    }
}

bool cauchy_reconstruct_missing(
    uint8_t actual_data_count,
    uint8_t parity_count,
    uint16_t max_mtu,
    const std::array<KnownDataShardView, kMaxFecDataShards>& data_shards,
    const std::array<std::span<const uint8_t>, kMaxFecParityShards>& parity_shards,
    std::vector<ReconstructedPacket>& out_recovered) {
    out_recovered.clear();
    if (actual_data_count == 0 || actual_data_count > kMaxFecDataShards ||
        parity_count == 0 || parity_count > kMaxFecParityShards) {
        return false;
    }

    std::array<uint8_t, kMaxFecDataShards> missing_cols{};
    size_t r = 0;
    for (uint8_t i = 0; i < actual_data_count; ++i) {
        if (!data_shards[i].present) {
            if (r >= kMaxFecParityShards) return false;
            missing_cols[r++] = i;
        }
    }
    if (r == 0) return true;

    std::array<uint8_t, kMaxFecParityShards> parity_rows{};
    size_t avail_p = 0;
    size_t coded_len = 0;
    for (uint8_t j = 0; j < parity_count && avail_p < r; ++j) {
        if (!parity_shards[j].empty()) {
            if (parity_shards[j].size() < kRelVirtualPrefixBytes + 20 ||
                parity_shards[j].size() > kRelVirtualPrefixBytes + max_mtu) {
                return false;
            }
            if (coded_len == 0) {
                coded_len = parity_shards[j].size();
            } else if (parity_shards[j].size() != coded_len) {
                return false;
            }
            parity_rows[avail_p++] = j;
        }
    }
    if (avail_p < r || coded_len == 0) return false;

    // Verify no present data shard exceeds `coded_len`.
    for (uint8_t i = 0; i < actual_data_count; ++i) {
        if (data_shards[i].present &&
            kRelVirtualPrefixBytes + data_shards[i].ip_packet.size() > coded_len) {
            return false;
        }
    }

    // 1. Subtract known data shards from the `r` chosen parity rows directly (zero padding copy).
    std::array<std::vector<uint8_t>, kMaxFecParityShards> residuals;
    for (size_t a = 0; a < r; ++a) {
        const auto pspan = parity_shards[parity_rows[a]];
        residuals[a].assign(pspan.begin(), pspan.end());
    }

    for (uint8_t i = 0; i < actual_data_count; ++i) {
        if (!data_shards[i].present) continue;
        uint8_t hdr10[kRelVirtualPrefixBytes];
        write_be64(hdr10, data_shards[i].seq);
        write_be16(hdr10 + 8, static_cast<uint16_t>(data_shards[i].ip_packet.size()));
        const auto pkt = data_shards[i].ip_packet;

        for (size_t a = 0; a < r; ++a) {
            const uint8_t c = cauchy_coeff(parity_rows[a], i, parity_count);
            gf256_mul_acc(residuals[a].data(), hdr10, c, kRelVirtualPrefixBytes);
            gf256_mul_acc(residuals[a].data() + kRelVirtualPrefixBytes, pkt.data(), c, pkt.size());
        }
    }

    // 2. Invert the `r x r` Cauchy submatrix on the stack.
    uint8_t submat[kMaxFecParityShards][kMaxFecParityShards]{};
    uint8_t inv_mat[kMaxFecParityShards][kMaxFecParityShards]{};
    for (size_t a = 0; a < r; ++a) {
        for (size_t b = 0; b < r; ++b) {
            submat[a][b] = cauchy_coeff(parity_rows[a], missing_cols[b], parity_count);
        }
    }
    if (!invert_small_gf256_matrix(submat, inv_mat, r)) {
        return false;
    }

    // 3. Reconstruct and validate each missing IP packet.
    out_recovered.reserve(r);
    std::vector<uint8_t> rec_buf(coded_len, 0);
    for (size_t b = 0; b < r; ++b) {
        std::fill(rec_buf.begin(), rec_buf.end(), uint8_t(0));
        for (size_t a = 0; a < r; ++a) {
            gf256_mul_acc(rec_buf.data(), residuals[a].data(), inv_mat[b][a], coded_len);
        }
        const uint64_t rec_seq = read_be64(rec_buf.data());
        const uint16_t rec_len = read_be16(rec_buf.data() + 8);
        if (rec_len < 20 || rec_len > max_mtu ||
            kRelVirtualPrefixBytes + size_t(rec_len) > coded_len) {
            out_recovered.clear();
            return false;
        }
        // Any bytes past `10 + rec_len` in the virtual shard must reconstruct back to 0.
        for (size_t z = kRelVirtualPrefixBytes + size_t(rec_len); z < coded_len; ++z) {
            if (rec_buf[z] != 0) {
                out_recovered.clear();
                return false;
            }
        }
        std::span<const uint8_t> ip_view(rec_buf.data() + kRelVirtualPrefixBytes, rec_len);
        if (!validate_inner_ip_packet(ip_view, max_mtu)) {
            out_recovered.clear();
            return false;
        }
        ReconstructedPacket rp;
        rp.seq = rec_seq;
        rp.ip_packet.assign(ip_view.begin(), ip_view.end());
        out_recovered.push_back(std::move(rp));
    }
    return true;
}

// --------------------------------------------------- Configuration Helper ---

bool parse_reliability_json_object(const std::string& link_name,
                                   const nlohmann::json& jr,
                                   LinkReliabilityConfig& out,
                                   std::string& error) {
    const std::string prefix = "link " + link_name + ": ";
    if (!jr.is_object()) {
        error = prefix + "reliability must be a JSON object";
        return false;
    }
    static const std::set<std::string> kAllowedKeys = {
        "enabled", "mode", "windowMs", "flushMs", "jitterBufferMs",
        "dataShards", "parityShards", "smallPacketBytes", "stripeLandings",
    };
    for (auto it = jr.begin(); it != jr.end(); ++it) {
        if (kAllowedKeys.count(it.key()) == 0) {
            error = prefix + "unknown reliability option '" + it.key() + "'";
            return false;
        }
    }

    LinkReliabilityConfig rcfg;
    rcfg.enabled = true;
    bool explicit_enabled = false;
    if (jr.contains("enabled")) {
        if (!jr["enabled"].is_boolean()) {
            error = prefix + "reliability enabled must be boolean";
            return false;
        }
        rcfg.enabled = jr["enabled"].get<bool>();
        explicit_enabled = true;
    }
    if (jr.contains("mode")) {
        if (!jr["mode"].is_string()) {
            error = prefix + "reliability mode must be string";
            return false;
        }
        const std::string m = jr["mode"].get<std::string>();
        if (m == "off") {
            rcfg.mode = LinkReliabilityMode::Off;
            if (!explicit_enabled) {
                rcfg.enabled = false;
            } else if (rcfg.enabled) {
                error = prefix + "reliability cannot enable mode 'off'";
                return false;
            }
        } else if (m == "adaptive") {
            rcfg.mode = LinkReliabilityMode::Adaptive;
        } else if (m == "fec") {
            rcfg.mode = LinkReliabilityMode::Fec;
        } else if (m == "duplicate") {
            rcfg.mode = LinkReliabilityMode::Duplicate;
        } else {
            error = prefix + "unknown reliability mode '" + m + "'";
            return false;
        }
    }
    if (jr.contains("windowMs")) {
        uint64_t wm = 0;
        if (!read_strict_u64_json(jr["windowMs"], wm) || wm < 1 || wm > 50) {
            error = prefix + "reliability windowMs must be in 1..50";
            return false;
        }
        rcfg.window_ms = static_cast<uint32_t>(wm);
    }
    if (jr.contains("flushMs")) {
        uint64_t fm = 0;
        if (!read_strict_u64_json(jr["flushMs"], fm) || fm < 1 || fm > 25) {
            error = prefix + "reliability flushMs must be in 1..25";
            return false;
        }
        rcfg.flush_ms = static_cast<uint32_t>(fm);
    } else if (rcfg.flush_ms > rcfg.window_ms) {
        rcfg.flush_ms = rcfg.window_ms;
    }
    if (rcfg.flush_ms > rcfg.window_ms) {
        error = prefix + "reliability flushMs cannot exceed windowMs";
        return false;
    }
    if (jr.contains("jitterBufferMs")) {
        uint64_t jm = 0;
        if (!read_strict_u64_json(jr["jitterBufferMs"], jm) || jm > 20) {
            error = prefix + "reliability jitterBufferMs must be in 0..20";
            return false;
        }
        rcfg.jitter_buffer_ms = static_cast<uint32_t>(jm);
    }
    if (rcfg.jitter_buffer_ms > rcfg.window_ms) {
        error = prefix + "reliability jitterBufferMs cannot exceed windowMs";
        return false;
    }
    if (jr.contains("dataShards")) {
        uint64_t ds = 0;
        if (!read_strict_u64_json(jr["dataShards"], ds) || ds < 2 || ds > kMaxFecDataShards) {
            error = prefix + "reliability dataShards must be in 2..16";
            return false;
        }
        rcfg.data_shards = static_cast<uint8_t>(ds);
    }
    if (jr.contains("parityShards")) {
        uint64_t ps = 0;
        if (!read_strict_u64_json(jr["parityShards"], ps) || ps < 1 || ps > kMaxFecParityShards) {
            error = prefix + "reliability parityShards must be in 1..4";
            return false;
        }
        rcfg.parity_shards = static_cast<uint8_t>(ps);
    }
    if (jr.contains("smallPacketBytes")) {
        uint64_t sb = 0;
        if (!read_strict_u64_json(jr["smallPacketBytes"], sb) || sb > 1500) {
            error = prefix + "reliability smallPacketBytes must be in 0..1500";
            return false;
        }
        rcfg.small_packet_bytes = static_cast<uint16_t>(sb);
    }
    if (jr.contains("stripeLandings")) {
        if (!jr["stripeLandings"].is_boolean()) {
            error = prefix + "reliability stripeLandings must be boolean";
            return false;
        }
        rcfg.stripe_landings = jr["stripeLandings"].get<bool>();
    }
    out = rcfg;
    return true;
}

// ------------------------------------------------------ ReliabilitySender ---

ReliabilitySender::ReliabilitySender(LinkReliabilityConfig config, EmitRecordFn emit_fn)
    : cfg_(config), emit_fn_(std::move(emit_fn)) {
    // Initialize `GF(2^8)` tables upfront off the packet hot path.
    (void)gf_tables();
}

ReliabilitySender::~ReliabilitySender() {
    stop();
}

void ReliabilitySender::start() {
    if (!cfg_.enabled || cfg_.mode == LinkReliabilityMode::Off) return;
    if (started_.exchange(true, std::memory_order_acq_rel)) return;
    if (cfg_.mode == LinkReliabilityMode::Fec || cfg_.mode == LinkReliabilityMode::Adaptive) {
        timer_thread_ = CompactThread([this]() { timer_loop(); });
    }
}

void ReliabilitySender::stop() {
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (stopped_.exchange(true, std::memory_order_acq_rel)) return;
    }
    cv_.notify_all();
    if (timer_thread_.joinable() && !timer_thread_.is_current_thread()) {
        timer_thread_.join();
    }
}

void ReliabilitySender::reset_session(uint64_t epoch) {
    std::lock_guard<std::mutex> lock(mu_);
    epoch_ = epoch;
    next_seq_ = 0;
    next_group_id_ = 1;
    block_open_ = false;
    block_count_ = 0;
    block_max_coded_len_ = 0;
    for (auto& acc : parity_acc_) {
        acc.clear();
    }
}

ReliabilitySender::PendingParityBatch ReliabilitySender::seal_current_block_locked() {
    PendingParityBatch batch;
    if (!block_open_ || block_count_ == 0) {
        block_open_ = false;
        block_count_ = 0;
        return batch;
    }

    batch.base_seq = block_base_seq_;
    batch.group_id = block_group_id_;
    batch.actual_k = block_count_;
    batch.parity_m = cfg_.parity_shards;
    batch.flow_hash = block_flow_hash_;

    for (uint8_t j = 0; j < cfg_.parity_shards; ++j) {
        parity_acc_[j].resize(block_max_coded_len_, 0);
        batch.parity_payloads[j] = std::move(parity_acc_[j]);
        parity_acc_[j].clear();
    }

    block_open_ = false;
    block_count_ = 0;
    block_max_coded_len_ = 0;
    block_flush_deadline_ns_ = 0;
    return batch;
}

void ReliabilitySender::emit_parity_batch(const PendingParityBatch& batch) {
    if (batch.actual_k == 0 || batch.group_id == 0 || !emit_fn_) return;
    std::vector<uint8_t> frame;
    for (uint8_t j = 0; j < batch.parity_m; ++j) {
        const auto& pay = batch.parity_payloads[j];
        frame.resize(kRelHeaderBytes + pay.size());
        write_be64(frame.data(), batch.base_seq);
        write_be32(frame.data() + 8, batch.group_id);
        frame[12] = j;
        frame[13] = batch.actual_k;
        frame[14] = batch.parity_m;
        frame[15] = cfg_.data_shards;
        std::memcpy(frame.data() + kRelHeaderBytes, pay.data(), pay.size());

        const uint8_t stripe_ord = static_cast<uint8_t>(batch.actual_k + j);
        if (emit_fn_(kRecordRelParity, frame, batch.flow_hash, stripe_ord,
                     /*prefer_diverse_carrier=*/true)) {
            fec_parity_tx_.fetch_add(1, std::memory_order_relaxed);
        }
    }
}

bool ReliabilitySender::send_packet(std::span<const uint8_t> ip_packet,
                                    uint32_t flow_hash,
                                    uint64_t expected_epoch) {
    if (stopped_.load(std::memory_order_acquire) || !emit_fn_) return false;

    const bool use_duplicate =
        (cfg_.mode == LinkReliabilityMode::Duplicate) ||
        (cfg_.mode == LinkReliabilityMode::Adaptive &&
         ip_packet.size() <= cfg_.small_packet_bytes);

    if (use_duplicate) {
        uint64_t seq = 0;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopped_.load(std::memory_order_relaxed) ||
                (expected_epoch != 0 && expected_epoch != epoch_) ||
                next_seq_ >= kMaxValidRelSeq) {
                return false;
            }
            seq = next_seq_++;
        }

        std::vector<uint8_t> frame(kRelHeaderBytes + ip_packet.size());
        write_be64(frame.data(), seq);
        write_be32(frame.data() + 8, 0);  // fec_group = 0 (standalone / 1+1 duplicate)
        frame[12] = 0;
        frame[13] = 0;
        frame[14] = 0;
        frame[15] = 0;
        std::memcpy(frame.data() + kRelHeaderBytes, ip_packet.data(), ip_packet.size());

        const bool ok_primary =
            emit_fn_(kRecordRelData, frame, flow_hash, /*stripe_ordinal=*/0,
                     /*prefer_diverse_carrier=*/false);

        frame[15] = kRelFlagDuplicateCopy;
        const bool ok_dup =
            emit_fn_(kRecordRelData, frame, flow_hash, /*stripe_ordinal=*/1,
                     /*prefer_diverse_carrier=*/true);
        if (ok_dup) {
            duplicate_tx_.fetch_add(1, std::memory_order_relaxed);
        }
        return ok_primary || ok_dup;
    }

    // Systematic `GF(2^8)` Cauchy FEC path:
    //   1. Assign `seq` and `(group_id, shard_idx)`.
    //   2. Accumulate `[be64(seq) || be16(len) || ip_packet]` into `parity_acc_[0..M-1]` in place.
    //   3. Transmit the unpadded `REL_DATA` frame IMMEDIATELY (`0 us` sender hold).
    //   4. If this shard completed `data_shards` (`K`), emit `M` `REL_PARITY` frames right now;
    //      otherwise arm the `flush_ms` micro-timer on shard 0.
    uint64_t seq = 0;
    uint32_t group_id = 0;
    uint32_t group_anchor_hash = flow_hash;
    uint8_t shard_idx = 0;
    const uint8_t max_k = cfg_.data_shards;
    const uint8_t parity_m = cfg_.parity_shards;
    bool notify_timer = false;
    PendingParityBatch full_batch;

    {
        std::lock_guard<std::mutex> lock(mu_);
        if (stopped_.load(std::memory_order_relaxed) ||
            (expected_epoch != 0 && expected_epoch != epoch_) ||
            next_seq_ >= kMaxValidRelSeq) {
            return false;
        }
        seq = next_seq_++;
        if (!block_open_) {
            block_open_ = true;
            block_base_seq_ = seq;
            block_group_id_ = next_group_id_++;
            if (next_group_id_ == 0) next_group_id_ = 1;  // 0 is reserved for non-FEC
            block_count_ = 0;
            block_flow_hash_ = (flow_hash != 0) ? flow_hash : static_cast<uint32_t>(seq | 1ULL);
            block_max_coded_len_ = 0;
            block_flush_deadline_ns_ = now_ns() + int64_t(cfg_.flush_ms) * kMsToNs;
            for (uint8_t j = 0; j < parity_m; ++j) {
                parity_acc_[j].clear();
            }
            notify_timer = true;
        }

        group_id = block_group_id_;
        group_anchor_hash = block_flow_hash_;
        shard_idx = block_count_++;
        const size_t virt_len = kRelVirtualPrefixBytes + ip_packet.size();
        if (virt_len > block_max_coded_len_) {
            block_max_coded_len_ = virt_len;
        }

        uint8_t hdr10[kRelVirtualPrefixBytes];
        write_be64(hdr10, seq);
        write_be16(hdr10 + 8, static_cast<uint16_t>(ip_packet.size()));

        for (uint8_t j = 0; j < parity_m; ++j) {
            if (parity_acc_[j].size() < block_max_coded_len_) {
                parity_acc_[j].resize(block_max_coded_len_, 0);
            }
            const uint8_t c = cauchy_coeff(j, shard_idx, parity_m);
            gf256_mul_acc(parity_acc_[j].data(), hdr10, c, kRelVirtualPrefixBytes);
            gf256_mul_acc(parity_acc_[j].data() + kRelVirtualPrefixBytes, ip_packet.data(), c,
                          ip_packet.size());
        }

        if (block_count_ >= max_k) {
            full_batch = seal_current_block_locked();
            notify_timer = false;
        }
    }

    if (notify_timer) {
        cv_.notify_one();
    }

    std::vector<uint8_t> data_frame(kRelHeaderBytes + ip_packet.size());
    write_be64(data_frame.data(), seq);
    write_be32(data_frame.data() + 8, group_id);
    data_frame[12] = shard_idx;
    data_frame[13] = max_k;
    data_frame[14] = parity_m;
    data_frame[15] = 0;
    std::memcpy(data_frame.data() + kRelHeaderBytes, ip_packet.data(), ip_packet.size());

    const bool data_ok =
        emit_fn_(kRecordRelData, data_frame, group_anchor_hash, /*stripe_ordinal=*/shard_idx,
                 /*prefer_diverse_carrier=*/(shard_idx > 0));

    if (full_batch.actual_k > 0) {
        emit_parity_batch(full_batch);
    }
    return data_ok;
}

void ReliabilitySender::flush_open_block() {
    PendingParityBatch batch;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (block_open_ && block_count_ > 0) {
            batch = seal_current_block_locked();
        }
    }
    if (batch.actual_k > 0) {
        emit_parity_batch(batch);
    }
}

void ReliabilitySender::timer_loop() {
    while (!stopped_.load(std::memory_order_acquire)) {
        PendingParityBatch due_batch;
        {
            std::unique_lock<std::mutex> lock(mu_);
            if (!block_open_) {
                cv_.wait(lock, [this]() {
                    return stopped_.load(std::memory_order_relaxed) || block_open_;
                });
            }
            if (stopped_.load(std::memory_order_relaxed)) break;

            const int64_t now = now_ns();
            if (block_open_ && now >= block_flush_deadline_ns_) {
                due_batch = seal_current_block_locked();
            } else if (block_open_) {
                const int64_t wait_ns = std::max<int64_t>(100'000, block_flush_deadline_ns_ - now);
                cv_.wait_for(lock, std::chrono::nanoseconds(wait_ns));
                if (stopped_.load(std::memory_order_relaxed)) break;
                if (block_open_ && now_ns() >= block_flush_deadline_ns_) {
                    due_batch = seal_current_block_locked();
                }
            }
        }
        if (due_batch.actual_k > 0) {
            emit_parity_batch(due_batch);
        }
    }
}

ReliabilityTxStats ReliabilitySender::stats() const noexcept {
    ReliabilityTxStats s;
    s.fec_parity_tx = fec_parity_tx_.load(std::memory_order_relaxed);
    s.duplicate_tx = duplicate_tx_.load(std::memory_order_relaxed);
    return s;
}

// ---------------------------------------------------- ReliabilityReceiver ---

void ReliabilityReceiver::RxFecGroup::reset(uint32_t gid, uint8_t mk, uint8_t pm) {
    group_id = gid;
    completed = false;
    max_k = mk;
    known_actual_k = 0;
    parity_m = pm;
    present_data_mask = 0;
    present_parity_mask = 0;
    data_seqs.fill(0);
    for (auto& d : data_pkts) d.clear();
    for (auto& p : parity_payloads) p.clear();
}

ReliabilityReceiver::ReliabilityReceiver(LinkReliabilityConfig config, DeliverPacketFn deliver_fn)
    : cfg_(config),
      deliver_fn_(std::move(deliver_fn)),
      reorder_ring_(kReorderRingSlots),
      fec_groups_(kFecGroupRingSize) {
    (void)gf_tables();
}

ReliabilityReceiver::~ReliabilityReceiver() {
    stop();
}

void ReliabilityReceiver::start() {
    if (started_.exchange(true, std::memory_order_acq_rel)) return;
    timer_thread_ = CompactThread([this]() { timer_loop(); });
}

void ReliabilityReceiver::stop() {
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (stopped_.exchange(true, std::memory_order_acq_rel)) return;
    }
    cv_.notify_all();
    if (timer_thread_.joinable() && !timer_thread_.is_current_thread()) {
        timer_thread_.join();
    }
}

void ReliabilityReceiver::reset_session(uint16_t negotiated_mtu, uint64_t epoch) {
    std::lock_guard<std::mutex> lock(mu_);
    epoch_ = epoch;
    negotiated_mtu_ = (negotiated_mtu == 0) ? 1360 : negotiated_mtu;
    rx_base_seq_ = 0;
    buffered_count_ = 0;
    gap_opened_ns_ = 0;
    seen_bitmap_.fill(0);
    for (auto& slot : reorder_ring_) {
        slot.occupied = false;
        slot.packet.clear();
    }
    for (auto& g : fec_groups_) {
        g.reset(0, 0, 0);
    }
    fec_group_cursor_ = 0;
    ready_deliveries_.clear();
}

bool ReliabilityReceiver::is_duplicate_or_old_locked(uint64_t seq) const noexcept {
    if (seq < rx_base_seq_) return true;
    const uint64_t delta = seq - rx_base_seq_;
    if (delta >= kDedupWindowBits) return false;
    const size_t word_idx = static_cast<size_t>((seq >> 6) & (kDedupWords - 1));
    const uint64_t bit = 1ULL << (seq & 63ULL);
    return (seen_bitmap_[word_idx] & bit) != 0;
}

void ReliabilityReceiver::mark_seen_locked(uint64_t seq) noexcept {
    const size_t word_idx = static_cast<size_t>((seq >> 6) & (kDedupWords - 1));
    const uint64_t bit = 1ULL << (seq & 63ULL);
    seen_bitmap_[word_idx] |= bit;
}

void ReliabilityReceiver::advance_base_seq_to_locked(uint64_t new_base, int64_t now) noexcept {
    if (new_base > kMaxValidRelSeq) {
        new_base = kMaxValidRelSeq;
    }
    if (new_base <= rx_base_seq_) return;

    while (rx_base_seq_ < new_base) {
        ReorderSlot& slot = reorder_ring_[static_cast<size_t>(rx_base_seq_ & (kReorderRingSlots - 1))];
        if (slot.occupied && slot.seq == rx_base_seq_) {
            ready_deliveries_.push_back(std::move(slot.packet));
            slot.packet.clear();
            slot.occupied = false;
            if (buffered_count_ > 0) --buffered_count_;
            delivered_packets_.fetch_add(1, std::memory_order_relaxed);
        }

        // Clear the single retiring bit individually on every step so non-64-aligned
        // `rx_base_seq_` advances never leave stale bits set or wipe active bits in the word.
        const uint64_t retiring = rx_base_seq_;
        ++rx_base_seq_;
        const size_t word_idx = static_cast<size_t>((retiring >> 6) & (kDedupWords - 1));
        seen_bitmap_[word_idx] &= ~(1ULL << (retiring & 63ULL));

        if (new_base - rx_base_seq_ >= kDedupWindowBits && buffered_count_ == 0) {
            seen_bitmap_.fill(0);
            rx_base_seq_ = new_base;
            break;
        }
    }

    // Recompute `gap_opened_ns_` if out-of-order packets remain buffered ahead of `rx_base_seq_`.
    if (buffered_count_ == 0) {
        gap_opened_ns_ = 0;
    } else {
        const ReorderSlot& head =
            reorder_ring_[static_cast<size_t>(rx_base_seq_ & (kReorderRingSlots - 1))];
        if (!head.occupied || head.seq != rx_base_seq_) {
            // Find earliest arrival among currently buffered out-of-order packets.
            int64_t earliest = now;
            for (const auto& s : reorder_ring_) {
                if (s.occupied && s.seq > rx_base_seq_) {
                    earliest = std::min(earliest, s.arrival_ns);
                }
            }
            gap_opened_ns_ = earliest;
        } else {
            gap_opened_ns_ = 0;
        }
    }
}

void ReliabilityReceiver::drain_ready_locked(int64_t now, bool force_expired) {
    const int64_t window_ns = int64_t(cfg_.window_ms) * kMsToNs;
    const int64_t jitter_ns = int64_t(cfg_.jitter_buffer_ms) * kMsToNs;

    for (;;) {
        // 1. Drain any contiguous in-order prefix `[rx_base_seq_ ..)` whose optional
        //    jitter-smoothing playout time (`arrival_ns + jitter_ns`) has elapsed.
        bool drained_any = false;
        for (;;) {
            if (rx_base_seq_ >= kMaxValidRelSeq) break;
            ReorderSlot& head =
                reorder_ring_[static_cast<size_t>(rx_base_seq_ & (kReorderRingSlots - 1))];
            if (!head.occupied || head.seq != rx_base_seq_) break;
            if (jitter_ns > 0 && !force_expired && (now - head.arrival_ns) < jitter_ns) {
                return;
            }
            advance_base_seq_to_locked(rx_base_seq_ + 1, now);
            drained_any = true;
        }

        if (buffered_count_ == 0) {
            gap_opened_ns_ = 0;
            return;
        }

        // 2. A sequence gap exists at `rx_base_seq_` while `buffered_count_ > 0` future
        //    packets wait. If `window_ms` (`5 ms`) has expired on this gap, advance past
        //    the gap to the earliest buffered sequence number so hold delay never exceeds `window_ms`.
        if (gap_opened_ns_ == 0) {
            gap_opened_ns_ = now;
        }
        if (!force_expired && (now - gap_opened_ns_) < window_ns) {
            if (drained_any) continue;
            return;
        }

        uint64_t next_present = UINT64_MAX;
        for (const auto& s : reorder_ring_) {
            if (s.occupied && s.seq > rx_base_seq_ && s.seq < next_present) {
                next_present = s.seq;
            }
        }
        if (next_present == UINT64_MAX) {
            buffered_count_ = 0;
            gap_opened_ns_ = 0;
            return;
        }

        reorder_flushes_.fetch_add(1, std::memory_order_relaxed);
        advance_base_seq_to_locked(next_present, now);
        // Loop around to immediately drain the contiguous run starting at `next_present`!
        force_expired = false;
    }
}

bool ReliabilityReceiver::stage_verified_packet_locked(uint64_t seq,
                                                       std::span<const uint8_t> pkt,
                                                       int64_t now,
                                                       bool from_fec) {
    if (seq >= kMaxValidRelSeq || seq > rx_base_seq_ + kMaxFutureSeqJump) {
        return false;
    }
    if (is_duplicate_or_old_locked(seq)) {
        if (!from_fec) {
            duplicates_dropped_.fetch_add(1, std::memory_order_relaxed);
        }
        return false;
    }

    // Fast path: in-order packet with zero jitter buffer skips ring copy entirely!
    if (seq == rx_base_seq_ && cfg_.jitter_buffer_ms == 0) {
        mark_seen_locked(seq);
        ready_deliveries_.emplace_back(pkt.begin(), pkt.end());
        delivered_packets_.fetch_add(1, std::memory_order_relaxed);
        if (from_fec) {
            fec_recovered_.fetch_add(1, std::memory_order_relaxed);
        }

        const uint64_t retiring = rx_base_seq_;
        ++rx_base_seq_;
        const size_t word_idx = static_cast<size_t>((retiring >> 6) & (kDedupWords - 1));
        seen_bitmap_[word_idx] &= ~(1ULL << (retiring & 63ULL));

        // If out-of-order packets were already waiting right after `seq`, drain them now!
        if (buffered_count_ > 0) {
            reorder_flushes_.fetch_add(1, std::memory_order_relaxed);
            drain_ready_locked(now, /*force_expired=*/false);
        } else {
            gap_opened_ns_ = 0;
        }
        return true;
    }

    // If `seq` jumps beyond `kReorderRingSlots` (`2048` packets ahead), slide the ring window
    // forward first so buffered packets flush in order without collision.
    if (seq - rx_base_seq_ >= kReorderRingSlots) {
        const uint64_t target_base = seq - (kReorderRingSlots - 1);
        reorder_flushes_.fetch_add(1, std::memory_order_relaxed);
        advance_base_seq_to_locked(target_base, now);
    }

    mark_seen_locked(seq);
    if (from_fec) {
        fec_recovered_.fetch_add(1, std::memory_order_relaxed);
    }

    ReorderSlot& slot = reorder_ring_[static_cast<size_t>(seq & (kReorderRingSlots - 1))];
    if (!slot.occupied) {
        ++buffered_count_;
    }
    slot.occupied = true;
    slot.seq = seq;
    slot.arrival_ns = now;
    slot.packet.assign(pkt.begin(), pkt.end());

    if (seq > rx_base_seq_ && gap_opened_ns_ == 0) {
        const ReorderSlot& head =
            reorder_ring_[static_cast<size_t>(rx_base_seq_ & (kReorderRingSlots - 1))];
        if (!head.occupied || head.seq != rx_base_seq_) {
            gap_opened_ns_ = now;
        }
    }

    drain_ready_locked(now, /*force_expired=*/false);
    return true;
}

ReliabilityReceiver::RxFecGroup* ReliabilityReceiver::find_or_create_fec_group_locked(
    uint32_t group_id,
    uint8_t max_k,
    uint8_t parity_m) {
    if (group_id == 0) return nullptr;
    for (auto& g : fec_groups_) {
        if (g.group_id == group_id) {
            if (g.max_k != max_k || g.parity_m != parity_m) {
                return nullptr;  // Inconsistent group parameters rejected.
            }
            return &g;
        }
    }
    RxFecGroup& victim = fec_groups_[fec_group_cursor_];
    fec_group_cursor_ = (fec_group_cursor_ + 1) & (kFecGroupRingSize - 1);
    victim.reset(group_id, max_k, parity_m);
    return &victim;
}

void ReliabilityReceiver::try_recover_fec_group_locked(RxFecGroup& grp,
                                                       uint16_t mtu,
                                                       int64_t now) {
    if (grp.completed) return;

    // Determine effective `k`: either confirmed by a `REL_PARITY` frame (`known_actual_k > 0`),
    // or all `max_k` data shards have already arrived.
    const uint8_t have_data = static_cast<uint8_t>(std::popcount(grp.present_data_mask));
    if (grp.known_actual_k == 0) {
        if (have_data == grp.max_k) {
            grp.completed = true;
        }
        return;
    }

    const uint8_t actual_k = grp.known_actual_k;
    const uint16_t full_mask =
        (actual_k == 16) ? 0xFFFFu : static_cast<uint16_t>((1u << actual_k) - 1u);
    if ((grp.present_data_mask & full_mask) == full_mask) {
        grp.completed = true;
        return;
    }

    const uint8_t present_in_range =
        static_cast<uint8_t>(std::popcount(static_cast<uint16_t>(grp.present_data_mask & full_mask)));
    const uint8_t missing = static_cast<uint8_t>(actual_k - present_in_range);
    const uint8_t have_parity = static_cast<uint8_t>(std::popcount(grp.present_parity_mask));
    if (missing > grp.parity_m || have_parity < missing) {
        return;
    }

    std::array<KnownDataShardView, kMaxFecDataShards> data_views{};
    for (uint8_t i = 0; i < actual_k; ++i) {
        if ((grp.present_data_mask & (1u << i)) != 0) {
            data_views[i].present = true;
            data_views[i].seq = grp.data_seqs[i];
            data_views[i].ip_packet = grp.data_pkts[i];
        }
    }
    std::array<std::span<const uint8_t>, kMaxFecParityShards> parity_views{};
    for (uint8_t j = 0; j < grp.parity_m; ++j) {
        if ((grp.present_parity_mask & (1u << j)) != 0) {
            parity_views[j] = grp.parity_payloads[j];
        }
    }

    std::vector<ReconstructedPacket> recovered;
    if (!cauchy_reconstruct_missing(actual_k, grp.parity_m, mtu, data_views, parity_views,
                                    recovered)) {
        return;
    }
    for (const auto& rec : recovered) {
        if (rec.seq >= kMaxValidRelSeq || rec.seq > rx_base_seq_ + kMaxFutureSeqJump) {
            return;
        }
    }

    grp.completed = true;
    // Free retained shard payloads as soon as reconstruction finishes.
    for (auto& d : grp.data_pkts) d.clear();
    for (auto& p : grp.parity_payloads) p.clear();

    for (const auto& rec : recovered) {
        (void)stage_verified_packet_locked(rec.seq, rec.ip_packet, now, /*from_fec=*/true);
    }
}

void ReliabilityReceiver::flush_delivery_queue_outside_lock(std::unique_lock<std::mutex>& lock) {
    if (delivering_ || ready_deliveries_.empty()) return;
    delivering_ = true;
    while (!ready_deliveries_.empty()) {
        std::deque<std::vector<uint8_t>> batch;
        batch.swap(ready_deliveries_);
        lock.unlock();
        if (deliver_fn_) {
            for (const auto& pkt : batch) {
                if (stopped_.load(std::memory_order_acquire)) break;
                deliver_fn_(pkt);
            }
        }
        lock.lock();
    }
    delivering_ = false;
}

bool ReliabilityReceiver::on_rel_data(std::span<const uint8_t> body,
                                      uint16_t negotiated_mtu,
                                      uint64_t expected_epoch) {
    if (stopped_.load(std::memory_order_acquire)) return false;
    if (body.size() < kRelHeaderBytes + 20) return false;

    const uint64_t seq = read_be64(body.data());
    if (seq >= kMaxValidRelSeq) return false;
    const uint32_t fec_group = read_be32(body.data() + 8);
    const uint8_t shard_idx = body[12];
    const uint8_t max_k = body[13];
    const uint8_t parity_m = body[14];
    std::span<const uint8_t> ip_pkt = body.subspan(kRelHeaderBytes);

    if (!validate_inner_ip_packet(ip_pkt, negotiated_mtu)) return false;

    if (fec_group == 0) {
        if (shard_idx != 0 || max_k != 0 || parity_m != 0) return false;
    } else {
        if (max_k < 2 || max_k > kMaxFecDataShards || shard_idx >= max_k ||
            parity_m == 0 || parity_m > kMaxFecParityShards) {
            return false;
        }
        if (seq + uint64_t(max_k - 1 - shard_idx) >= kMaxValidRelSeq) {
            return false;
        }
    }

    const int64_t now = now_ns();
    bool wake_timer = false;
    {
        std::unique_lock<std::mutex> lock(mu_);
        if (stopped_.load(std::memory_order_relaxed) ||
            (expected_epoch != 0 && expected_epoch != epoch_)) {
            return false;
        }
        if (seq > rx_base_seq_ + kMaxFutureSeqJump) {
            return false;
        }
        negotiated_mtu_ = negotiated_mtu;
        const int64_t prev_deadline = next_wakeup_deadline_locked();

        (void)stage_verified_packet_locked(seq, ip_pkt, now, /*from_fec=*/false);

        if (fec_group != 0) {
            if (RxFecGroup* grp = find_or_create_fec_group_locked(fec_group, max_k, parity_m)) {
                if (grp->known_actual_k != 0 && shard_idx >= grp->known_actual_k) {
                    return false;
                }
                if (!grp->completed && (grp->present_data_mask & (1u << shard_idx)) == 0) {
                    grp->present_data_mask |= static_cast<uint16_t>(1u << shard_idx);
                    grp->data_seqs[shard_idx] = seq;
                    grp->data_pkts[shard_idx].assign(ip_pkt.begin(), ip_pkt.end());
                    try_recover_fec_group_locked(*grp, negotiated_mtu, now);
                }
            } else {
                return false;
            }
        }

        const int64_t new_deadline = next_wakeup_deadline_locked();
        wake_timer = (new_deadline > 0 && (prev_deadline == 0 || new_deadline < prev_deadline));
        flush_delivery_queue_outside_lock(lock);
    }

    if (wake_timer) {
        cv_.notify_one();
    }
    return true;
}

bool ReliabilityReceiver::on_rel_parity(std::span<const uint8_t> body,
                                        uint16_t negotiated_mtu,
                                        uint64_t expected_epoch) {
    if (stopped_.load(std::memory_order_acquire)) return false;
    if (body.size() < kRelHeaderBytes + kRelVirtualPrefixBytes + 20) return false;

    const uint64_t base_seq = read_be64(body.data());
    const uint32_t fec_group = read_be32(body.data() + 8);
    const uint8_t parity_idx = body[12];
    const uint8_t actual_k = body[13];
    const uint8_t parity_m = body[14];
    const uint8_t hdr_max_k = body[15];
    const uint8_t effective_max_k =
        (hdr_max_k >= actual_k && hdr_max_k <= kMaxFecDataShards && hdr_max_k >= 2)
            ? hdr_max_k
            : std::max<uint8_t>(actual_k, 2);
    if (fec_group == 0 || actual_k == 0 || actual_k > kMaxFecDataShards ||
        parity_m == 0 || parity_m > kMaxFecParityShards || parity_idx >= parity_m ||
        (hdr_max_k != 0 &&
         (hdr_max_k < actual_k || hdr_max_k < 2 || hdr_max_k > kMaxFecDataShards)) ||
        base_seq >= kMaxValidRelSeq || base_seq + actual_k > kMaxValidRelSeq) {
        return false;
    }

    std::span<const uint8_t> coded = body.subspan(kRelHeaderBytes);
    if (coded.size() > kRelVirtualPrefixBytes + size_t(negotiated_mtu)) {
        return false;
    }

    const int64_t now = now_ns();
    bool wake_timer = false;
    {
        std::unique_lock<std::mutex> lock(mu_);
        if (stopped_.load(std::memory_order_relaxed) ||
            (expected_epoch != 0 && expected_epoch != epoch_)) {
            return false;
        }
        if (base_seq > rx_base_seq_ + kMaxFutureSeqJump) {
            return false;
        }
        negotiated_mtu_ = negotiated_mtu;
        const int64_t prev_deadline = next_wakeup_deadline_locked();

        RxFecGroup* grp = find_or_create_fec_group_locked(fec_group, effective_max_k, parity_m);
        if (grp == nullptr) {
            return false;
        }
        if (actual_k > grp->max_k) {
            return false;
        }
        if (grp->known_actual_k != 0 && grp->known_actual_k != actual_k) {
            return false;
        }
        // Reject if a previously received data shard index was >= actual_k.
        const uint16_t valid_mask =
            (actual_k == 16) ? 0xFFFFu : static_cast<uint16_t>((1u << actual_k) - 1u);
        if ((grp->present_data_mask & ~valid_mask) != 0) {
            return false;
        }

        if (!grp->completed) {
            grp->known_actual_k = actual_k;
            if ((grp->present_parity_mask & (1u << parity_idx)) == 0) {
                if (grp->present_parity_mask != 0) {
                    for (uint8_t j = 0; j < parity_m; ++j) {
                        if ((grp->present_parity_mask & (1u << j)) != 0 &&
                            grp->parity_payloads[j].size() != coded.size()) {
                            return false;
                        }
                    }
                }
                grp->present_parity_mask |= static_cast<uint8_t>(1u << parity_idx);
                grp->parity_payloads[parity_idx].assign(coded.begin(), coded.end());
            }
            try_recover_fec_group_locked(*grp, negotiated_mtu, now);
        }

        const int64_t new_deadline = next_wakeup_deadline_locked();
        wake_timer = (new_deadline > 0 && (prev_deadline == 0 || new_deadline < prev_deadline));
        flush_delivery_queue_outside_lock(lock);
    }

    if (wake_timer) {
        cv_.notify_one();
    }
    return true;
}

int64_t ReliabilityReceiver::next_wakeup_deadline_locked() const noexcept {
    if (buffered_count_ == 0) return 0;
    const int64_t window_ns = int64_t(cfg_.window_ms) * kMsToNs;
    const int64_t jitter_ns = int64_t(cfg_.jitter_buffer_ms) * kMsToNs;

    int64_t deadline = std::numeric_limits<int64_t>::max();
    const ReorderSlot& head =
        reorder_ring_[static_cast<size_t>(rx_base_seq_ & (kReorderRingSlots - 1))];
    if (head.occupied && head.seq == rx_base_seq_ && jitter_ns > 0) {
        deadline = std::min(deadline, head.arrival_ns + jitter_ns);
    }
    if (gap_opened_ns_ > 0) {
        deadline = std::min(deadline, gap_opened_ns_ + window_ns);
    }
    return (deadline == std::numeric_limits<int64_t>::max()) ? (now_ns() + kMsToNs) : deadline;
}

void ReliabilityReceiver::timer_loop() {
    while (!stopped_.load(std::memory_order_acquire)) {
        std::unique_lock<std::mutex> lock(mu_);
        if (buffered_count_ == 0) {
            cv_.wait(lock, [this]() {
                return stopped_.load(std::memory_order_relaxed) || buffered_count_ > 0;
            });
        }
        if (stopped_.load(std::memory_order_relaxed)) break;

        const int64_t now = now_ns();
        const int64_t deadline = next_wakeup_deadline_locked();
        if (deadline > 0 && now < deadline) {
            const int64_t wait_ns = std::max<int64_t>(100'000, deadline - now);
            cv_.wait_for(lock, std::chrono::nanoseconds(wait_ns));
            if (stopped_.load(std::memory_order_relaxed)) break;
        }

        drain_ready_locked(now_ns(), /*force_expired=*/false);
        flush_delivery_queue_outside_lock(lock);
    }
}

ReliabilityRxStats ReliabilityReceiver::stats() const noexcept {
    ReliabilityRxStats s;
    s.delivered_packets = delivered_packets_.load(std::memory_order_relaxed);
    s.fec_recovered = fec_recovered_.load(std::memory_order_relaxed);
    s.duplicates_dropped = duplicates_dropped_.load(std::memory_order_relaxed);
    s.reorder_flushes = reorder_flushes_.load(std::memory_order_relaxed);
    return s;
}

}  // namespace kerlico::nitrogen
