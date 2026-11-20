#include "crypto/cipher.hpp"

#include <gtest/gtest.h>

// The default configuration uses AES-256-GCM with 4 KiB blocks
TEST(CryptoCipherTest, DefaultConfig) {
    const CryptoConfig config = cryptoDefaultConfig();
    EXPECT_EQ(config.algorithm, "AES-256-GCM");
    EXPECT_EQ(config.block_size, CRYPTO_DEFAULT_BLOCK_SIZE);
}

// Looking up an algorithm by name or by id returns the same table entry,
// with the expected key, nonce and tag sizes
TEST(CryptoCipherTest, LookupByNameAndId) {
    const CryptoAlgorithmInfo &by_name = cryptoAlgorithmInfo("AES-256-GCM");
    const CryptoAlgorithmInfo &by_id   = cryptoAlgorithmInfo(CryptoAlgorithm::AES_256_GCM);
    EXPECT_EQ(&by_name, &by_id);
    EXPECT_EQ(by_name.key_size, 32U);
    EXPECT_EQ(by_name.nonce_size, 12U);
    EXPECT_EQ(by_name.tag_size, 16U);
}

// Unknown algorithm names and ids are rejected with CryptoUnsupportedAlgorithm
TEST(CryptoCipherTest, UnknownAlgorithmThrows) {
    EXPECT_THROW(cryptoAlgorithmInfo("ROT13"), CryptoUnsupportedAlgorithm);
    EXPECT_THROW(cryptoAlgorithmInfo(static_cast<CryptoAlgorithm>(0)), CryptoUnsupportedAlgorithm);
}

// Encrypting and then decrypting a block returns the original data
TEST(CryptoCipherTest, BlockRoundTrip) {
    const CryptoAlgorithmInfo &aes = cryptoAlgorithmInfo(CryptoAlgorithm::AES_256_GCM);
    CryptoCipher cipher(aes, CryptoBytes(32, 0x01), CryptoFileId{1});
    const CryptoBytes plain(1000, 0xAB);
    CryptoBytes encrypted(plain.size() + cipher.overhead());
    CryptoBytes decrypted(plain.size());

    cipher.encryptBlock(0, plain.data(), plain.size(), encrypted.data());
    cipher.decryptBlock(0, encrypted.data(), encrypted.size(), decrypted.data());
    EXPECT_EQ(decrypted, plain);
}

// An empty block can be encrypted and decrypted (used for empty files)
TEST(CryptoCipherTest, EmptyBlockRoundTrip) {
    const CryptoAlgorithmInfo &aes = cryptoAlgorithmInfo(CryptoAlgorithm::AES_256_GCM);
    CryptoCipher cipher(aes, CryptoBytes(32, 0x01), CryptoFileId{1});
    CryptoBytes encrypted(cipher.overhead());

    cipher.encryptBlock(0, nullptr, 0, encrypted.data());
    EXPECT_NO_THROW(cipher.decryptBlock(0, encrypted.data(), encrypted.size(), nullptr));
}

// Encrypting the same data twice gives different output
TEST(CryptoCipherTest, SameDataEncryptsDifferently) {
    const CryptoAlgorithmInfo &aes = cryptoAlgorithmInfo(CryptoAlgorithm::AES_256_GCM);
    CryptoCipher cipher(aes, CryptoBytes(32, 0x01), CryptoFileId{1});
    const CryptoBytes plain(100, 0xAB);
    CryptoBytes first(plain.size() + cipher.overhead());
    CryptoBytes second(plain.size() + cipher.overhead());

    cipher.encryptBlock(0, plain.data(), plain.size(), first.data());
    cipher.encryptBlock(0, plain.data(), plain.size(), second.data());
    EXPECT_NE(first, second);
}

// Changing one bit of the encrypted data or of the tag is detected
TEST(CryptoCipherTest, TamperedBlockIsRejected) {
    const CryptoAlgorithmInfo &aes = cryptoAlgorithmInfo(CryptoAlgorithm::AES_256_GCM);
    CryptoCipher cipher(aes, CryptoBytes(32, 0x01), CryptoFileId{1});
    const CryptoBytes plain(100, 0xAB);
    CryptoBytes encrypted(plain.size() + cipher.overhead());
    CryptoBytes decrypted(plain.size());
    cipher.encryptBlock(0, plain.data(), plain.size(), encrypted.data());

    CryptoBytes bad_data = encrypted;
    bad_data[aes.nonce_size + 10] ^= 0x01;
    EXPECT_THROW(cipher.decryptBlock(0, bad_data.data(), bad_data.size(), decrypted.data()),
                 CryptoIntegrityError);

    CryptoBytes bad_tag = encrypted;
    bad_tag.back() ^= 0x01;
    EXPECT_THROW(cipher.decryptBlock(0, bad_tag.data(), bad_tag.size(), decrypted.data()),
                 CryptoIntegrityError);
}

// A block decrypted with another index, file id or key is rejected
TEST(CryptoCipherTest, WrongIndexFileIdOrKeyIsRejected) {
    const CryptoAlgorithmInfo &aes = cryptoAlgorithmInfo(CryptoAlgorithm::AES_256_GCM);
    CryptoCipher cipher(aes, CryptoBytes(32, 0x01), CryptoFileId{1});
    const CryptoBytes plain(100, 0xAB);
    CryptoBytes encrypted(plain.size() + cipher.overhead());
    CryptoBytes decrypted(plain.size());
    cipher.encryptBlock(5, plain.data(), plain.size(), encrypted.data());

    EXPECT_THROW(cipher.decryptBlock(6, encrypted.data(), encrypted.size(), decrypted.data()),
                 CryptoIntegrityError);

    CryptoCipher other_file(aes, CryptoBytes(32, 0x01), CryptoFileId{2});
    EXPECT_THROW(other_file.decryptBlock(5, encrypted.data(), encrypted.size(), decrypted.data()),
                 CryptoIntegrityError);

    CryptoCipher other_key(aes, CryptoBytes(32, 0x02), CryptoFileId{1});
    EXPECT_THROW(other_key.decryptBlock(5, encrypted.data(), encrypted.size(), decrypted.data()),
                 CryptoIntegrityError);
}

// Invalid parameters are rejected wrong key size, block shorter than nonce and tag
TEST(CryptoCipherTest, InvalidParametersAreRejected) {
    const CryptoAlgorithmInfo &aes = cryptoAlgorithmInfo(CryptoAlgorithm::AES_256_GCM);
    EXPECT_THROW(CryptoCipher(aes, CryptoBytes(16, 0x01), CryptoFileId{1}), CryptoError);

    CryptoCipher cipher(aes, CryptoBytes(32, 0x01), CryptoFileId{1});
    CryptoBytes too_short(cipher.overhead() - 1);
    EXPECT_THROW(cipher.decryptBlock(0, too_short.data(), too_short.size(), nullptr),
                 CryptoIntegrityError);
}