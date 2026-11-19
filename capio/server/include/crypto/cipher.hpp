#ifndef CAPIO_CIPHER_HPP
#define CAPIO_CIPHER_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

inline constexpr std::size_t CRYPTO_MASTER_KEY_SIZE = 32;
inline constexpr std::size_t CRYPTO_FILE_ID_SIZE = 16;
inline constexpr std::size_t CRYPTO_MAX_KEY_SIZE = 32;

using CryptoFileId = std::array<std::uint8_t, CRYPTO_FILE_ID_SIZE>;
using CryptoBytes = std::vector<std::uint8_t>;

enum class CryptoAlgorithm : std::uint16_t {
    AES_256_GCM = 1,
};

struct CryptoAlgorithmInfo {
    CryptoAlgorithm id;
    std::string_view name;
    std::string_view openssl_name;
    std::size_t key_size;
    std::size_t nonce_size;
    std::size_t tag_size;
};

class CryptoError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class CryptoIntegrityError : public CryptoError {
public:
    using CryptoError::CryptoError;
};

class CryptoUnsupportedAlgorithm : public CryptoError {
public:
    using CryptoError::CryptoError;
};

const CryptoAlgorithmInfo &cryptoAlgorithmInfo(CryptoAlgorithm id);
const CryptoAlgorithmInfo &cryptoAlgorithmInfo(std::string_view name);

inline constexpr std::uint32_t CRYPTO_MIN_BLOCK_SIZE = 512;
inline constexpr std::uint32_t CRYPTO_MAX_BLOCK_SIZE = 64U * 1024 * 1024;
inline constexpr std::uint32_t CRYPTO_DEFAULT_BLOCK_SIZE = 4096;

struct CryptoConfig {
    std::string algorithm = "AES-256-GCM";
    std::uint32_t block_size = CRYPTO_DEFAULT_BLOCK_SIZE;
};

inline CryptoConfig cryptoDefaultConfig() { return {}; }

#endif // CAPIO_CIPHER_HPP
