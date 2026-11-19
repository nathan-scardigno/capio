#ifdef CAPIO_ENCRYPTION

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

#endif