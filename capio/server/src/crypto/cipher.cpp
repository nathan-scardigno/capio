#include "crypto/cipher.hpp"

#include <array>
#include <cstring>
#include <string>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

static constexpr std::size_t CRYPTO_BLOCK_AAD_SIZE = CRYPTO_FILE_ID_SIZE + sizeof(std::uint64_t);

static std::array<std::uint8_t, CRYPTO_BLOCK_AAD_SIZE> cryptoBlockAad(const CryptoFileId &file_id,
                                                                     const std::uint64_t index) {
    std::array<std::uint8_t, CRYPTO_BLOCK_AAD_SIZE> aad{};
    std::memcpy(aad.data(), file_id.data(), file_id.size());
    std::memcpy(aad.data() + CRYPTO_FILE_ID_SIZE, &index, sizeof(index));
    return aad;
}

static void cryptoDeriveFileKey(const CryptoMasterKey &master, const CryptoFileId &file_id,
                                const CryptoAlgorithmInfo &algorithm, CryptoBytes &file_key) {
    EVP_KDF *kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
    if (kdf == nullptr) {
        throw CryptoError("OpenSSL does not provide HKDF");
    }
    EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (ctx == nullptr) {
        throw CryptoError("OpenSSL EVP_KDF_CTX_new failed");
    }

    std::string digest = "SHA256";
    std::string info   = "capio-file-key-v1:" + std::string(algorithm.name);
    const OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest.data(), 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
                                          const_cast<std::uint8_t *>(master.data()), master.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
                                          const_cast<std::uint8_t *>(file_id.data()),
                                          file_id.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info.data(), info.size()),
        OSSL_PARAM_construct_end(),
    };

    const int result = EVP_KDF_derive(ctx, file_key.data(), file_key.size(), params);
    EVP_KDF_CTX_free(ctx);
    if (result != 1) {
        OPENSSL_cleanse(file_key.data(), file_key.size());
        throw CryptoError("OpenSSL HKDF derivation failed");
    }
}

CryptoCipher::CryptoCipher(const CryptoAlgorithmInfo &info, const CryptoMasterKey &master,
                           const CryptoFileId &file_id)
    : _info(info), _key(info.key_size), _file_id(file_id) {
    _cipher = EVP_CIPHER_fetch(nullptr, std::string(_info.name).c_str(), nullptr);
    if (_cipher == nullptr) {
        throw CryptoUnsupportedAlgorithm("OpenSSL does not provide " + std::string(_info.name));
    }
    _ctx = EVP_CIPHER_CTX_new();
    if (_ctx == nullptr) {
        EVP_CIPHER_free(_cipher);
        throw CryptoError("OpenSSL EVP_CIPHER_CTX_new failed");
    }
    try {
        cryptoDeriveFileKey(master, file_id, _info, _key);
    } catch (...) {
        EVP_CIPHER_CTX_free(_ctx);
        EVP_CIPHER_free(_cipher);
        throw;
    }
}

CryptoCipher::~CryptoCipher() {
    OPENSSL_cleanse(_key.data(), _key.size());
    EVP_CIPHER_CTX_free(_ctx);
    EVP_CIPHER_free(_cipher);
}

void CryptoCipher::encryptBlock(const std::uint64_t index, const std::uint8_t *in,
                                const std::size_t len, std::uint8_t *out) {
    const auto aad = cryptoBlockAad(_file_id, index);
    _encrypt(aad.data(), aad.size(), in, len, out);
}

void CryptoCipher::decryptBlock(const std::uint64_t index, const std::uint8_t *in,
                                const std::size_t len, std::uint8_t *out) {
    const auto aad = cryptoBlockAad(_file_id, index);
    _decrypt(aad.data(), aad.size(), in, len, out);
}

void CryptoCipher::authenticate(const std::uint8_t *data, const std::size_t len,
                                std::uint8_t *out) {
    _encrypt(data, len, nullptr, 0, out);
}

void CryptoCipher::verify(const std::uint8_t *data, const std::size_t len,
                          const std::uint8_t *in) {
    _decrypt(data, len, in, overhead(), nullptr);
}

void CryptoCipher::_start(const bool encrypt, const std::uint8_t *nonce, const std::uint8_t *aad,
                          const std::size_t aad_len) {
    const int enc = encrypt ? 1 : 0;
    int written = 0;
    if (EVP_CipherInit_ex2(_ctx, _cipher, nullptr, nullptr, enc, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(_ctx, EVP_CTRL_AEAD_SET_IVLEN, static_cast<int>(_info.nonce_size),
                            nullptr) != 1 ||
        EVP_CipherInit_ex2(_ctx, nullptr, _key.data(), nonce, enc, nullptr) != 1 ||
        EVP_CipherUpdate(_ctx, nullptr, &written, aad, static_cast<int>(aad_len)) != 1) {
        throw CryptoError("OpenSSL cipher setup failed");
    }
}

void CryptoCipher::_encrypt(const std::uint8_t *aad, const std::size_t aad_len,
                            const std::uint8_t *in, const std::size_t len, std::uint8_t *out) {
    if (len > CRYPTO_MAX_BLOCK_SIZE) {
        throw CryptoError("block too large");
    }
    std::uint8_t *nonce = out;
    std::uint8_t *ciphertext = out + _info.nonce_size;
    std::uint8_t *tag = ciphertext + len;

    if (RAND_bytes(nonce, static_cast<int>(_info.nonce_size)) != 1) {
        throw CryptoError("OpenSSL RAND_bytes failed");
    }
    _start(true, nonce, aad, aad_len);

    int written = 0;
    if ((len > 0 &&
         EVP_EncryptUpdate(_ctx, ciphertext, &written, in, static_cast<int>(len)) != 1) ||
        EVP_EncryptFinal_ex(_ctx, ciphertext + written, &written) != 1 ||
        EVP_CIPHER_CTX_ctrl(_ctx, EVP_CTRL_AEAD_GET_TAG, static_cast<int>(_info.tag_size), tag) !=
            1) {
        throw CryptoError("OpenSSL encryption failed");
    }
}

void CryptoCipher::_decrypt(const std::uint8_t *aad, const std::size_t aad_len,
                            const std::uint8_t *in, const std::size_t len, std::uint8_t *out) {
    if (len < overhead() || len - overhead() > CRYPTO_MAX_BLOCK_SIZE) {
        throw CryptoIntegrityError("encrypted block has an invalid size");
    }
    const std::size_t plain_len = len - overhead();
    const std::uint8_t *nonce = in;
    const std::uint8_t *ciphertext = in + _info.nonce_size;
    const std::uint8_t *tag = ciphertext + plain_len;

    _start(false, nonce, aad, aad_len);

    int written = 0;
    if ((plain_len > 0 && EVP_DecryptUpdate(_ctx, out, &written, ciphertext,
                                            static_cast<int>(plain_len)) != 1) ||
        EVP_CIPHER_CTX_ctrl(_ctx, EVP_CTRL_AEAD_SET_TAG, static_cast<int>(_info.tag_size),
                            const_cast<std::uint8_t *>(tag)) != 1) {
        throw CryptoError("OpenSSL decryption failed");
    }
    if (EVP_DecryptFinal_ex(_ctx, out + written, &written) != 1) {
        if (plain_len > 0) {
            OPENSSL_cleanse(out, plain_len);
        }
        throw CryptoIntegrityError("data failed authentication");
    }
}