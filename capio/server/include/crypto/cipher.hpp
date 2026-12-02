#ifndef CAPIO_CRYPTO_CIPHER_HPP
#define CAPIO_CRYPTO_CIPHER_HPP

#include <cstddef>
#include <cstdint>

#include <openssl/types.h>

#include "crypto/types.hpp"

/** AEAD cipher bound to one file */
class CryptoCipher {
public:

    /** Derive the file key and prepare the OpenSSL cipher */
    CryptoCipher(const CryptoAlgorithmInfo &info, const CryptoMasterKey &master,
                 const CryptoFileId &file_id);
    ~CryptoCipher();

    CryptoCipher(const CryptoCipher &)            = delete;
    CryptoCipher &operator=(const CryptoCipher &) = delete;

    const CryptoAlgorithmInfo &info() const { return _info; }

    /** Bytes added to every block (nonce + tag) */
    std::size_t overhead() const { return _info.nonce_size + _info.tag_size; }

    /**
     * @brief Encrypt a block as nonce | ciphertext | tag, bound to file id and index
     * @param index Block index
     * @param in Plaintext
     * @param len Plaintext size
     * @param out Output buffer of len + overhead() bytes
     */
    void encryptBlock(std::uint64_t index, const std::uint8_t *in, std::size_t len,
                      std::uint8_t *out);

    /**
     * @brief Decrypt and verify a block
     * @param index Block index
     * @param in Encrypted block
     * @param len Encrypted block size
     * @param out Output buffer of len - overhead() bytes
     */
    void decryptBlock(std::uint64_t index, const std::uint8_t *in, std::size_t len,
                      std::uint8_t *out);
    /**
     * @brief Authenticate data (GMAC), used for the header
     * @param data Data to authenticate
     * @param len Data size
     * @param out Output buffer of overhead() bytes (nonce | tag)
     */
    void authenticate(const std::uint8_t *data, std::size_t len, std::uint8_t *out);
    /**
     * @brief Check a GMAC written by authenticate()
     * @param data Authenticated data
     * @param len Data size
     * @param in Nonce | tag
     */
    void verify(const std::uint8_t *data, std::size_t len, const std::uint8_t *in);

private:
    /**
     * @brief Prepare the OpenSSL context
     * @param encrypt True to encrypt, false to decrypt
     * @param nonce Nonce of the message
     * @param aad Additional authenticated data (file id | index for a block, fields for the header)
     * @param aad_len AAD size
     */
    void _start(bool encrypt, const std::uint8_t *nonce, const std::uint8_t *aad,
                std::size_t aad_len);
    /**
     * @brief Encrypt with a random nonce and write nonce | ciphertext | tag
     * With len = 0 nothing is encrypted and out is nonce | tag (GMAC over the AAD)
     * @param aad Additional authenticated data
     * @param aad_len AAD size
     * @param in Plaintext or nullptr if len = 0
     * @param len Plaintext size
     * @param out Output buffer of len + overhead() bytes
     */
    void _encrypt(const std::uint8_t *aad, std::size_t aad_len, const std::uint8_t *in,
                  std::size_t len, std::uint8_t *out);
    /**
     * @brief Decrypt nonce | ciphertext | tag and verify the tag
     * With len = overhead() only the tag over the AAD is checked (GMAC)
     * @param aad Additional authenticated data, rebuilt by the caller
     * @param aad_len AAD size
     * @param in Encrypted message
     * @param len Encrypted message size
     * @param out Output buffer of len - overhead() bytes, or nullptr if that is 0
     */
    void _decrypt(const std::uint8_t *aad, std::size_t aad_len, const std::uint8_t *in,
                  std::size_t len, std::uint8_t *out);

    const CryptoAlgorithmInfo &_info;
    CryptoBytes _key;
    CryptoFileId _file_id;
    EVP_CIPHER *_cipher  = nullptr;
    EVP_CIPHER_CTX *_ctx = nullptr;
};

#endif