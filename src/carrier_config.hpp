#pragma once

#include "carrier.hpp"

namespace kerlico::nitrogen {

inline bool is_all_zero_32(const std::array<uint8_t, 32>& key) noexcept {
    uint8_t acc = 0;
    for (uint8_t b : key) acc |= b;
    return acc == 0;
}

// Only link construction reads secret files. Errors may name the setting,
// never its value or the filesystem path.
bool load_carrier_secrets(const std::string& link_name, const std::string& priv_path,
                          const std::string& psk_path, CarrierLinkConfig& out,
                          std::string& error);

}  // namespace kerlico::nitrogen
