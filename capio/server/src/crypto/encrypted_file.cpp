#include "crypto/encrypted_file.hpp"

#include <algorithm>
#include <cstring>
#include <string>

std::size_t cryptoHeaderSize(const CryptoAlgorithmInfo &algorithm) {
    return CRYPTO_HEADER_FIELDS_SIZE + algorithm.nonce_size + algorithm.tag_size;
}

CryptoBytes cryptoEncodeHeader(const CryptoFileHeader &header, CryptoCipher &cipher) {
    CryptoBytes out(cryptoHeaderSize(cipher.info()));
    std::memcpy(out.data(), CRYPTO_FILE_MAGIC.data(), CRYPTO_FILE_MAGIC.size());
    std::memcpy(out.data() + 8, &header.version, sizeof(header.version));
    std::memcpy(out.data() + 10, &header.algorithm, sizeof(header.algorithm));
    std::memcpy(out.data() + 12, &header.block_size, sizeof(header.block_size));
    std::memcpy(out.data() + 16, header.file_id.data(), header.file_id.size());
    std::memcpy(out.data() + 32, &header.plain_size, sizeof(header.plain_size));
    cipher.authenticate(out.data(), CRYPTO_HEADER_FIELDS_SIZE,
                        out.data() + CRYPTO_HEADER_FIELDS_SIZE);
    return out;
}

CryptoFileHeader cryptoParseHeader(const std::uint8_t *data, const std::size_t len) {
    if (len < CRYPTO_HEADER_FIELDS_SIZE ||
        !std::equal(CRYPTO_FILE_MAGIC.begin(), CRYPTO_FILE_MAGIC.end(), data)) {
        throw CryptoError("not an encrypted CAPIO file");
    }
    CryptoFileHeader header;
    std::memcpy(&header.version, data + 8, sizeof(header.version));
    if (header.version != CRYPTO_FILE_VERSION) {
        throw CryptoError("unsupported encrypted file version " + std::to_string(header.version));
    }
    std::memcpy(&header.algorithm, data + 10, sizeof(header.algorithm));
    std::memcpy(&header.block_size, data + 12, sizeof(header.block_size));
    std::memcpy(header.file_id.data(), data + 16, header.file_id.size());
    std::memcpy(&header.plain_size, data + 32, sizeof(header.plain_size));

    const CryptoAlgorithmInfo &algorithm = cryptoAlgorithmInfo(header.algorithm);
    if (header.block_size < CRYPTO_MIN_BLOCK_SIZE || header.block_size > CRYPTO_MAX_BLOCK_SIZE ||
        len < cryptoHeaderSize(algorithm)) {
        throw CryptoIntegrityError("encrypted file header is invalid");
    }
    return header;
}

void cryptoVerifyHeader(const std::uint8_t *data, CryptoCipher &cipher) {
    cipher.verify(data, CRYPTO_HEADER_FIELDS_SIZE, data + CRYPTO_HEADER_FIELDS_SIZE);
}

std::uint64_t cryptoBlockCount(const std::uint64_t plain_size, const std::uint32_t block_size) {
    if (plain_size == 0) {
        return 1;
    }
    return (plain_size + block_size - 1) / block_size;
}

std::uint64_t cryptoBlockOffset(const std::uint64_t index, const std::uint32_t block_size,
                                const CryptoAlgorithmInfo &algorithm) {
    const std::uint64_t encrypted_block = block_size + algorithm.nonce_size + algorithm.tag_size;
    return cryptoHeaderSize(algorithm) + index * encrypted_block;
}

std::uint64_t cryptoEncryptedFileSize(const std::uint64_t plain_size,
                                      const std::uint32_t block_size,
                                      const CryptoAlgorithmInfo &algorithm) {
    const std::uint64_t overhead = algorithm.nonce_size + algorithm.tag_size;
    return cryptoHeaderSize(algorithm) + plain_size +
           cryptoBlockCount(plain_size, block_size) * overhead;
}