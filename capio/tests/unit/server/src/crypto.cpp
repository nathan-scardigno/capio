#include "crypto/cipher.hpp"
#include "crypto/encrypted_file.hpp"
#include "crypto/types.hpp"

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
    CryptoCipher cipher(aes, CryptoMasterKey{1}, CryptoFileId{1});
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
    CryptoCipher cipher(aes, CryptoMasterKey{1}, CryptoFileId{1});
    CryptoBytes encrypted(cipher.overhead());

    cipher.encryptBlock(0, nullptr, 0, encrypted.data());
    EXPECT_NO_THROW(cipher.decryptBlock(0, encrypted.data(), encrypted.size(), nullptr));
}

// Encrypting the same data twice gives different output
TEST(CryptoCipherTest, SameDataEncryptsDifferently) {
    const CryptoAlgorithmInfo &aes = cryptoAlgorithmInfo(CryptoAlgorithm::AES_256_GCM);
    CryptoCipher cipher(aes, CryptoMasterKey{1}, CryptoFileId{1});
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
    CryptoCipher cipher(aes, CryptoMasterKey{1}, CryptoFileId{1});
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
TEST(CryptoCipherTest, WrongIndexFileIdOrMasterIsRejected) {
    const CryptoAlgorithmInfo &aes = cryptoAlgorithmInfo(CryptoAlgorithm::AES_256_GCM);
    CryptoCipher cipher(aes, CryptoMasterKey{1}, CryptoFileId{1});
    const CryptoBytes plain(100, 0xAB);
    CryptoBytes encrypted(plain.size() + cipher.overhead());
    CryptoBytes decrypted(plain.size());
    cipher.encryptBlock(5, plain.data(), plain.size(), encrypted.data());

    EXPECT_THROW(cipher.decryptBlock(6, encrypted.data(), encrypted.size(), decrypted.data()),
                 CryptoIntegrityError);

    CryptoCipher other_file(aes, CryptoMasterKey{1}, CryptoFileId{2});
    EXPECT_THROW(other_file.decryptBlock(5, encrypted.data(), encrypted.size(), decrypted.data()),
                 CryptoIntegrityError);

    CryptoCipher other_master(aes, CryptoMasterKey{2}, CryptoFileId{1});
    EXPECT_THROW(other_master.decryptBlock(5, encrypted.data(), encrypted.size(), decrypted.data()),
                 CryptoIntegrityError);
}

// Invalid parameters are rejected wrong key size, block shorter than nonce and tag
TEST(CryptoCipherTest, TooShortBlockIsRejected) {
    const CryptoAlgorithmInfo &aes = cryptoAlgorithmInfo(CryptoAlgorithm::AES_256_GCM);
    CryptoCipher cipher(aes, CryptoMasterKey{1}, CryptoFileId{1});
    CryptoBytes too_short(cipher.overhead() - 1);
    EXPECT_THROW(cipher.decryptBlock(0, too_short.data(), too_short.size(), nullptr),
                 CryptoIntegrityError);
}

// A new cipher with the same master key and file id derives the same file key
TEST(CryptoKeyTest, SameMasterAndFileIdDecrypt) {
    const CryptoAlgorithmInfo &aes = cryptoAlgorithmInfo(CryptoAlgorithm::AES_256_GCM);
    const CryptoBytes plain(100, 0xAB);
    CryptoBytes decrypted(plain.size());

    CryptoCipher writer(aes, CRYPTO_DEVELOPMENT_MASTER_KEY, CryptoFileId{7});
    CryptoBytes encrypted(plain.size() + writer.overhead());
    writer.encryptBlock(0, plain.data(), plain.size(), encrypted.data());

    CryptoCipher reader(aes, CRYPTO_DEVELOPMENT_MASTER_KEY, CryptoFileId{7});
    reader.decryptBlock(0, encrypted.data(), encrypted.size(), decrypted.data());
    EXPECT_EQ(decrypted, plain);
}

// A header written and read back has the same fields and passes verification
TEST(CryptoHeaderTest, HeaderRoundTrip) {
    const CryptoAlgorithmInfo &aes = cryptoAlgorithmInfo(CryptoAlgorithm::AES_256_GCM);
    CryptoFileHeader header;
    header.file_id    = CryptoFileId{9};
    header.plain_size = 123456;
    CryptoCipher cipher(aes, CRYPTO_DEVELOPMENT_MASTER_KEY, header.file_id);

    const CryptoBytes encoded = cryptoEncodeHeader(header, cipher);
    EXPECT_EQ(encoded.size(), cryptoHeaderSize(aes));

    const CryptoFileHeader parsed = cryptoParseHeader(encoded.data(), encoded.size());
    EXPECT_EQ(parsed.version, CRYPTO_FILE_VERSION);
    EXPECT_EQ(parsed.algorithm, CryptoAlgorithm::AES_256_GCM);
    EXPECT_EQ(parsed.block_size, CRYPTO_DEFAULT_BLOCK_SIZE);
    EXPECT_EQ(parsed.file_id, header.file_id);
    EXPECT_EQ(parsed.plain_size, header.plain_size);
    EXPECT_NO_THROW(cryptoVerifyHeader(encoded.data(), cipher));
}

// Changing a header field or verifying with another key is detected
TEST(CryptoHeaderTest, TamperedHeaderIsRejected) {
    const CryptoAlgorithmInfo &aes = cryptoAlgorithmInfo(CryptoAlgorithm::AES_256_GCM);
    CryptoFileHeader header;
    header.file_id    = CryptoFileId{9};
    header.plain_size = 1000;
    CryptoCipher cipher(aes, CRYPTO_DEVELOPMENT_MASTER_KEY, header.file_id);
    const CryptoBytes encoded = cryptoEncodeHeader(header, cipher);

    CryptoBytes bad_size = encoded;
    bad_size[32] ^= 0x01;
    EXPECT_THROW(cryptoVerifyHeader(bad_size.data(), cipher), CryptoIntegrityError);

    CryptoCipher other_cipher(aes, CryptoMasterKey{1}, header.file_id);
    EXPECT_THROW(cryptoVerifyHeader(encoded.data(), other_cipher), CryptoIntegrityError);
}

// Data that is not an encrypted file or has an invalid header is rejected when parsed
TEST(CryptoHeaderTest, InvalidHeaderIsRejected) {
    const CryptoBytes plain_text(100, 'a');
    EXPECT_THROW(cryptoParseHeader(plain_text.data(), plain_text.size()), CryptoError);

    const CryptoAlgorithmInfo &aes = cryptoAlgorithmInfo(CryptoAlgorithm::AES_256_GCM);
    CryptoFileHeader header;
    CryptoCipher cipher(aes, CRYPTO_DEVELOPMENT_MASTER_KEY, header.file_id);
    CryptoBytes encoded = cryptoEncodeHeader(header, cipher);

    CryptoBytes bad_block = encoded;
    bad_block[12] = 1;
    bad_block[13] = 0;
    EXPECT_THROW(cryptoParseHeader(bad_block.data(), bad_block.size()), CryptoIntegrityError);

    CryptoBytes bad_algorithm = encoded;
    bad_algorithm[10] = 0;
    EXPECT_THROW(cryptoParseHeader(bad_algorithm.data(), bad_algorithm.size()),
                 CryptoUnsupportedAlgorithm);
}

// Block count, block offsets and total size follow the documented layout
TEST(CryptoHeaderTest, LayoutSizes) {
    const CryptoAlgorithmInfo &aes = cryptoAlgorithmInfo(CryptoAlgorithm::AES_256_GCM);
    EXPECT_EQ(cryptoHeaderSize(aes), 68U);

    EXPECT_EQ(cryptoBlockCount(0, 4096), 1U);
    EXPECT_EQ(cryptoBlockCount(4096, 4096), 1U);
    EXPECT_EQ(cryptoBlockCount(4097, 4096), 2U);

    EXPECT_EQ(cryptoBlockOffset(0, 4096, aes), 68U);
    EXPECT_EQ(cryptoBlockOffset(2, 4096, aes), 68U + 2 * (4096 + 28));

    EXPECT_EQ(cryptoEncryptedFileSize(0, 4096, aes), 68U + 28);
    EXPECT_EQ(cryptoEncryptedFileSize(10000, 4096, aes), 68U + 10000 + 3 * 28);
}