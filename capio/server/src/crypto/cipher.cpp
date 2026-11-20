#include "crypto/cipher.hpp"

#include <array>
#include <cstring>
#include <string>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

static constexpr std::size_t CRYPTO_BLOCK_AAD_SIZE = CRYPTO_FILE_ID_SIZE + 8;

static std::array<std::uint8_t, CRYPTO_BLOCK_AAD_SIZE> cryptoBlockAad(const CryptoFileId &file_id,
                                                                     const std::uint64_t index) {
    std::array<std::uint8_t, CRYPTO_BLOCK_AAD_SIZE> aad{};
    std::memcpy(aad.data(), file_id.data(), file_id.size());
    for (std::size_t i = 0; i < 8; ++i) {
        aad[CRYPTO_FILE_ID_SIZE + i] = static_cast<std::uint8_t>(index >> (8 * i));
    }
    return aad;
}

CryptoCipher::CryptoCipher(const CryptoAlgorithmInfo &info, const CryptoBytes &key,
                           const CryptoFileId &file_id)
    : _info(info), _key(key), _file_id(file_id) {
    if (_key.size() != _info.key_size) {
        throw CryptoError("wrong key size for " + std::string(_info.name));
    }
    _cipher = EVP_CIPHER_fetch(nullptr, std::string(_info.openssl_name).c_str(), nullptr);
    if (_cipher == nullptr) {
        throw CryptoUnsupportedAlgorithm("OpenSSL does not provide " +
                                         std::string(_info.openssl_name));
    }
    _ctx = EVP_CIPHER_CTX_new();
    if (_ctx == nullptr) {
        EVP_CIPHER_free(_cipher);
        throw CryptoError("OpenSSL EVP_CIPHER_CTX_new failed");
    }
}

CryptoCipher::~CryptoCipher() {
    OPENSSL_cleanse(_key.data(), _key.size());
    EVP_CIPHER_CTX_free(_ctx);
    EVP_CIPHER_free(_cipher);
}

void CryptoCipher::_start(const bool encrypt, const std::uint8_t *nonce,
                          const std::uint64_t index) {
    const auto aad = cryptoBlockAad(_file_id, index);
    const int enc  = encrypt ? 1 : 0;
    int written    = 0;
    if (EVP_CipherInit_ex2(_ctx, _cipher, nullptr, nullptr, enc, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(_ctx, EVP_CTRL_AEAD_SET_IVLEN, static_cast<int>(_info.nonce_size),
                            nullptr) != 1 ||
        EVP_CipherInit_ex2(_ctx, nullptr, _key.data(), nonce, enc, nullptr) != 1 ||
        EVP_CipherUpdate(_ctx, nullptr, &written, aad.data(), static_cast<int>(aad.size())) != 1) {
        throw CryptoError("OpenSSL cipher setup failed");
    }
}

void CryptoCipher::encryptBlock(const std::uint64_t index, const std::uint8_t *in,
                                const std::size_t len, std::uint8_t *out) {
    if (len > CRYPTO_MAX_BLOCK_SIZE) {
        throw CryptoError("block too large");
    }
    std::uint8_t *nonce = out;
    std::uint8_t *ciphertext = out + _info.nonce_size;
    std::uint8_t *tag = ciphertext + len;

    if (RAND_bytes(nonce, static_cast<int>(_info.nonce_size)) != 1) {
        throw CryptoError("OpenSSL RAND_bytes failed");
    }
    _start(true, nonce, index);

    int written = 0;
    if ((len > 0 &&
         EVP_EncryptUpdate(_ctx, ciphertext, &written, in, static_cast<int>(len)) != 1) ||
        EVP_EncryptFinal_ex(_ctx, ciphertext + written, &written) != 1 ||
        EVP_CIPHER_CTX_ctrl(_ctx, EVP_CTRL_AEAD_GET_TAG, static_cast<int>(_info.tag_size), tag) !=
            1) {
        throw CryptoError("OpenSSL encryption failed");
    }
}

void CryptoCipher::decryptBlock(const std::uint64_t index, const std::uint8_t *in,
                                const std::size_t len, std::uint8_t *out) {
    if (len < overhead() || len - overhead() > CRYPTO_MAX_BLOCK_SIZE) {
        throw CryptoIntegrityError("encrypted block has an invalid size");
    }
    const std::size_t plain_len = len - overhead();
    const std::uint8_t *nonce = in;
    const std::uint8_t *ciphertext = in + _info.nonce_size;
    const std::uint8_t *tag = ciphertext + plain_len;

    _start(false, nonce, index);

    int written = 0;
    if ((plain_len > 0 && EVP_DecryptUpdate(_ctx, out, &written, ciphertext,
                                            static_cast<int>(plain_len)) != 1) ||
        EVP_CIPHER_CTX_ctrl(_ctx, EVP_CTRL_AEAD_SET_TAG, static_cast<int>(_info.tag_size),
                            const_cast<std::uint8_t *>(tag)) != 1) {
        throw CryptoError("OpenSSL decryption failed");
    }
    if (EVP_DecryptFinal_ex(_ctx, out + written, &written) != 1) {
        OPENSSL_cleanse(out, plain_len);
        throw CryptoIntegrityError("block " + std::to_string(index) + " failed authentication");
    }
}