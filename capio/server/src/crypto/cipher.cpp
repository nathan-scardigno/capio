#include "crypto/cipher.hpp"

#include <string>

static constexpr CryptoAlgorithmInfo CRYPTO_ALGORITHMS[] = {
    {CryptoAlgorithm::AES_256_GCM, "AES-256-GCM", "AES-256-GCM", 32, 12, 16},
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
        if (info.name == name) {
            return info;
        }
    }
    throw CryptoUnsupportedAlgorithm("unsupported algorithm " + std::string(name));
}