#include "crypto/types.hpp"

#include <string>

static constexpr CryptoAlgorithmInfo CRYPTO_ALGORITHMS[] = {
    {CryptoAlgorithm::AES_256_GCM, "AES-256-GCM", 32, 12, 16, "aes-256"},
};

const CryptoAlgorithmInfo &cryptoAlgorithmInfo(const CryptoAlgorithm id) {
    for (const auto &info : CRYPTO_ALGORITHMS) {
        if (info.id == id) {
            return info;
        }
    }
    throw CryptoUnsupportedAlgorithm("unsupported algorithm id " +
                                     std::to_string(static_cast<unsigned>(id)));
}

const CryptoAlgorithmInfo &cryptoAlgorithmInfo(const std::string_view name) {
    for (const auto &info : CRYPTO_ALGORITHMS) {
        if (!name.empty() && (info.name == name || info.alias == name)) {
            return info;
        }
    }
    throw CryptoUnsupportedAlgorithm("unsupported algorithm " + std::string(name));
}

CryptoConfig cryptoMakeConfig(const std::string_view algorithm, const long block_size) {
    if (block_size < static_cast<long>(CRYPTO_MIN_BLOCK_SIZE) ||
        block_size > static_cast<long>(CRYPTO_MAX_BLOCK_SIZE)) {
        throw CryptoError("invalid block size " + std::to_string(block_size));
    }
    CryptoConfig config;
    config.algorithm  = std::string(cryptoAlgorithmInfo(algorithm).name);
    config.block_size = static_cast<std::uint32_t>(block_size);
    return config;
}

static int cryptoHexDigit(const char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

CryptoMasterKey cryptoParseMasterKey(const std::string_view hex) {
    if (hex.size() != 2 * CRYPTO_MASTER_KEY_SIZE) {
        throw CryptoError("master key must be " + std::to_string(2 * CRYPTO_MASTER_KEY_SIZE) +
                          " hexadecimal digits");
    }
    CryptoMasterKey key{};
    for (std::size_t i = 0; i < key.size(); i++) {
        const int high = cryptoHexDigit(hex[2 * i]);
        const int low  = cryptoHexDigit(hex[2 * i + 1]);
        if (high < 0 || low < 0) {
            throw CryptoError("master key contains a non hexadecimal digit");
        }
        key[i] = static_cast<std::uint8_t>(high * 16 + low);
    }
    return key;
}