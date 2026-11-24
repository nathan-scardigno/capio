#ifndef CAPIO_CRYPTO_CIPHER_HPP
#define CAPIO_CRYPTO_CIPHER_HPP

#include <cstddef>
#include <cstdint>

#include <openssl/types.h>

#include "crypto/types.hpp"

class CryptoCipher {
public:
    CryptoCipher(const CryptoAlgorithmInfo &info, const CryptoMasterKey &master,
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

    void authenticate(const std::uint8_t *data, std::size_t len, std::uint8_t *out);
    void verify(const std::uint8_t *data, std::size_t len, const std::uint8_t *in);

private:
    void _start(bool encrypt, const std::uint8_t *nonce, const std::uint8_t *aad,
                std::size_t aad_len);
    void _encrypt(const std::uint8_t *aad, std::size_t aad_len, const std::uint8_t *in,
                  std::size_t len, std::uint8_t *out);
    void _decrypt(const std::uint8_t *aad, std::size_t aad_len, const std::uint8_t *in,
                  std::size_t len, std::uint8_t *out);

    const CryptoAlgorithmInfo &_info;
    CryptoBytes _key;
    CryptoFileId _file_id;
    EVP_CIPHER *_cipher  = nullptr;
    EVP_CIPHER_CTX *_ctx = nullptr;
};

#endif