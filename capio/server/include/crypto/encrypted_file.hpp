#ifndef CAPIO_CRYPTO_ENCRYPTED_FILE_HPP
#define CAPIO_CRYPTO_ENCRYPTED_FILE_HPP

#include <array>
#include <cstddef>
#include <cstdint>

#include "crypto/cipher.hpp"
#include "crypto/types.hpp"

inline constexpr std::array<char, 8> CRYPTO_FILE_MAGIC   = {'C', 'A', 'P', 'I', 'O', 'E', 'N', 'C'};
inline constexpr std::uint16_t CRYPTO_FILE_VERSION       = 1;
inline constexpr std::size_t CRYPTO_HEADER_FIELDS_SIZE   = 40;
inline constexpr std::uint64_t CRYPTO_SIZE_IN_PROGRESS     = UINT64_MAX;

struct CryptoFileHeader {
    std::uint16_t version     = CRYPTO_FILE_VERSION;
    CryptoAlgorithm algorithm{};
    std::uint32_t block_size  = 0;
    CryptoFileId file_id{};
    std::uint64_t plain_size = 0;
};

std::size_t cryptoHeaderSize(const CryptoAlgorithmInfo &algorithm);
CryptoBytes cryptoEncodeHeader(const CryptoFileHeader &header, CryptoCipher &cipher);
CryptoFileHeader cryptoParseHeader(const std::uint8_t *data, std::size_t len);
void cryptoVerifyHeader(const std::uint8_t *data, CryptoCipher &cipher);

std::uint64_t cryptoBlockCount(std::uint64_t plain_size, std::uint32_t block_size);
std::uint64_t cryptoBlockOffset(std::uint64_t index, std::uint32_t block_size,
                                const CryptoAlgorithmInfo &algorithm);
std::uint64_t cryptoEncryptedFileSize(std::uint64_t plain_size, std::uint32_t block_size,
                                      const CryptoAlgorithmInfo &algorithm);

#endif