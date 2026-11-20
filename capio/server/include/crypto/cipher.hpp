#ifndef CAPIO_CRYPTO_CIPHER_HPP
#define CAPIO_CRYPTO_CIPHER_HPP

#include <cstddef>
#include <cstdint>

#include <openssl/types.h>

#include "crypto/types.hpp"

class CryptoCipher {
public:
    CryptoCipher(const CryptoAlgorithmInfo &info, const CryptoBytes &key,
                 const CryptoFileId &file_id);
    ~CryptoCipher();

    CryptoCipher(const CryptoCipher &)            = delete;
    CryptoCipher &operator=(const CryptoCipher &) = delete;

    const CryptoAlgorithmInfo &info() const { return _info; }
    std::size_t overhead() const { return _info.nonce_size + _info.tag_size; }

    void encryptBlock(std::uint64_t index, const std::uint8_t *in, std::size_t len,
                      std::uint8_t *out);
    void decryptBlock(std::uint64_t index, const std::uint8_t *in, std::size_t len,
                      std::uint8_t *out);

private:
    void _start(bool encrypt, const std::uint8_t *nonce, std::uint64_t index);

    const CryptoAlgorithmInfo &_info;
    CryptoBytes _key;
    CryptoFileId _file_id;
    EVP_CIPHER *_cipher  = nullptr;
    EVP_CIPHER_CTX *_ctx = nullptr;
};

#endif