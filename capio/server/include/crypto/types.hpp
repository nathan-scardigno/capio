#ifndef CAPIO_CRYPTO_TYPES_HPP
#define CAPIO_CRYPTO_TYPES_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

inline constexpr std::size_t CRYPTO_MASTER_KEY_SIZE = 32;
inline constexpr std::size_t CRYPTO_FILE_ID_SIZE = 16;

using CryptoMasterKey = std::array<std::uint8_t, CRYPTO_MASTER_KEY_SIZE>;
using CryptoFileId = std::array<std::uint8_t, CRYPTO_FILE_ID_SIZE>;
using CryptoBytes = std::vector<std::uint8_t>;

// AEAD algorithm id stored in the file header. To add one add a value and a row in types.cpp
enum class CryptoAlgorithm : std::uint16_t {
    AES_256_GCM = 1,
};

// Name and sizes of a supported algorithm
struct CryptoAlgorithmInfo {
    CryptoAlgorithm id;
    std::string_view name;
    std::size_t key_size;
    std::size_t nonce_size;
    std::size_t tag_size;
    std::string_view alias;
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

// Look up a supported algorithm by id or name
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

CryptoConfig cryptoMakeConfig(std::string_view algorithm, long block_size);

CryptoMasterKey cryptoParseMasterKey(std::string_view hex);
// development master key, public and hardcoded
inline constexpr CryptoMasterKey CRYPTO_DEVELOPMENT_MASTER_KEY = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};

#endif