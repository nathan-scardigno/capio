#include "crypto/cipher.hpp"
#include "crypto/encrypted_file.hpp"
#include "crypto/types.hpp"
#include "crypto/crypto_file_io.hpp"
#include "storage/capio_crypto_file.hpp"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <future>
#include <iterator>
#include <string>
#include <tuple>
#include <vector>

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
    header.algorithm  = CryptoAlgorithm::AES_256_GCM;
    header.block_size = CRYPTO_DEFAULT_BLOCK_SIZE;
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
    header.algorithm  = CryptoAlgorithm::AES_256_GCM;
    header.block_size = CRYPTO_DEFAULT_BLOCK_SIZE;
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
    header.algorithm  = CryptoAlgorithm::AES_256_GCM;
    header.block_size = CRYPTO_DEFAULT_BLOCK_SIZE;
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

// Files of several sizes are written with several declared block sizes and read back unchanged;
// the reader takes the block size from the header and the file on disk matches the layout.
TEST(CryptoFileTest, WriteThenReadAll) {
    const std::filesystem::path path =
        std::filesystem::temp_directory_path() / "capio_crypto_round_trip";
    CryptoConfig config = cryptoDefaultConfig();
    const CryptoAlgorithmInfo &algorithm = cryptoAlgorithmInfo(config.algorithm);
    for (const std::uint32_t block_size :
         {CRYPTO_MIN_BLOCK_SIZE, CRYPTO_DEFAULT_BLOCK_SIZE, 65536U}) {
        config.block_size = block_size;
        for (const std::uint64_t size : {0U, 1U, 4096U, 4097U, 3U * 4096 + 5}) {
            CryptoBytes plain(size);
            for (std::uint64_t i = 0; i < size; i++) {
                plain[i] = static_cast<std::uint8_t>(i);
            }
            cryptoWriteFile(path, plain.data(), plain.size(), config,
                            CRYPTO_DEVELOPMENT_MASTER_KEY);
            EXPECT_EQ(std::filesystem::file_size(path),
                      cryptoEncryptedFileSize(size, block_size, algorithm));

            CryptoFileReader reader(path, CRYPTO_DEVELOPMENT_MASTER_KEY);
            EXPECT_EQ(reader.header().algorithm, algorithm.id);
            EXPECT_EQ(reader.header().block_size, block_size);
            EXPECT_EQ(reader.header().plain_size, size);
            EXPECT_EQ(reader.readAll(), plain);
        }
    }
    std::filesystem::remove(path);
}

// An invalid block size or an unknown algorithm is rejected and no file is created.
TEST(CryptoFileTest, InvalidConfigIsRejected) {
    const std::filesystem::path path =
        std::filesystem::temp_directory_path() / "capio_crypto_invalid_config";
    const CryptoBytes plain(10, 0x42);
    CryptoConfig config = cryptoDefaultConfig();
    config.block_size   = 100;
    EXPECT_THROW(cryptoWriteFile(path, plain.data(), plain.size(), config,
                                 CRYPTO_DEVELOPMENT_MASTER_KEY),
                 CryptoError);
    config           = cryptoDefaultConfig();
    config.algorithm = "ROT13";
    EXPECT_THROW(cryptoWriteFile(path, plain.data(), plain.size(), config,
                                 CRYPTO_DEVELOPMENT_MASTER_KEY),
                 CryptoUnsupportedAlgorithm);
    EXPECT_FALSE(std::filesystem::exists(path));
}

// The file on disk does not contain the plaintext, and no temporary file is left behind.
TEST(CryptoFileTest, FileDoesNotContainPlaintext) {
    const std::filesystem::path dir =
        std::filesystem::temp_directory_path() / "capio_crypto_no_plaintext";
    std::filesystem::create_directories(dir);
    const std::filesystem::path path = dir / "data";
    const std::string secret(10000, 'S');
    cryptoWriteFile(path, reinterpret_cast<const std::uint8_t *>(secret.data()), secret.size(),
                    cryptoDefaultConfig(), CRYPTO_DEVELOPMENT_MASTER_KEY);

    std::ifstream in(path, std::ios::binary);
    const std::string on_disk((std::istreambuf_iterator<char>(in)),
                              std::istreambuf_iterator<char>());
    EXPECT_EQ(on_disk.find(std::string(16, 'S')), std::string::npos);
    EXPECT_EQ(std::distance(std::filesystem::directory_iterator(dir),
                            std::filesystem::directory_iterator()),
              1);
    std::filesystem::remove_all(dir);
}

// A single block can be read and decrypted without reading the rest of the file,
// and an index past the last block is rejected.
TEST(CryptoFileTest, ReadSingleBlock) {
    const std::filesystem::path path =
        std::filesystem::temp_directory_path() / "capio_crypto_single_block";
    CryptoBytes plain(3 * 4096 + 5);
    for (std::size_t i = 0; i < plain.size(); i++) {
        plain[i] = static_cast<std::uint8_t>(i / 4096 + 1);
    }
    cryptoWriteFile(path, plain.data(), plain.size(), cryptoDefaultConfig(),
                    CRYPTO_DEVELOPMENT_MASTER_KEY);

    CryptoFileReader reader(path, CRYPTO_DEVELOPMENT_MASTER_KEY);
    EXPECT_EQ(reader.blockCount(), 4U);
    EXPECT_EQ(reader.blockPlainSize(3), 5U);

    CryptoBytes block(4096);
    reader.readBlock(2, block.data());
    EXPECT_TRUE(std::equal(block.begin(), block.end(), plain.begin() + 2 * 4096));
    EXPECT_THROW(reader.readBlock(4, block.data()), CryptoError);
    std::filesystem::remove(path);
}

// Opening a file with a different master key fails on the header.
TEST(CryptoFileTest, WrongMasterIsRejected) {
    const std::filesystem::path path =
        std::filesystem::temp_directory_path() / "capio_crypto_wrong_master";
    const CryptoBytes plain(1000, 0x42);
    cryptoWriteFile(path, plain.data(), plain.size(), cryptoDefaultConfig(),
                    CRYPTO_DEVELOPMENT_MASTER_KEY);
    EXPECT_THROW(CryptoFileReader(path, CryptoMasterKey{1}), CryptoIntegrityError);
    std::filesystem::remove(path);
}

// Changing one byte of a block makes only that block fail; the other blocks still decrypt.
TEST(CryptoFileTest, TamperedBlockIsRejected) {
    const std::filesystem::path path =
        std::filesystem::temp_directory_path() / "capio_crypto_tampered";
    const CryptoConfig config            = cryptoDefaultConfig();
    const CryptoAlgorithmInfo &algorithm = cryptoAlgorithmInfo(config.algorithm);
    const CryptoBytes plain(2 * 4096, 0x42);
    cryptoWriteFile(path, plain.data(), plain.size(), config,
                    CRYPTO_DEVELOPMENT_MASTER_KEY);

    std::fstream file(path, std::ios::in | std::ios::out | std::ios::binary);
    const auto position =
        static_cast<std::streamoff>(cryptoBlockOffset(1, config.block_size, algorithm) + 20);
    file.seekg(position);
    const char byte = static_cast<char>(file.get());
    file.seekp(position);
    file.put(static_cast<char>(byte ^ 0x01));
    file.close();

    CryptoFileReader reader(path, CRYPTO_DEVELOPMENT_MASTER_KEY);
    CryptoBytes block(4096);
    EXPECT_NO_THROW(reader.readBlock(0, block.data()));
    EXPECT_THROW(reader.readBlock(1, block.data()), CryptoIntegrityError);
    EXPECT_THROW(reader.readAll(), CryptoIntegrityError);
    std::filesystem::remove(path);
}

// A file shorter than its header says is rejected when opened.
TEST(CryptoFileTest, TruncatedFileIsRejected) {
    const std::filesystem::path path =
        std::filesystem::temp_directory_path() / "capio_crypto_truncated";
    const CryptoBytes plain(5000, 0x42);
    cryptoWriteFile(path, plain.data(), plain.size(), cryptoDefaultConfig(),
                    CRYPTO_DEVELOPMENT_MASTER_KEY);
    std::filesystem::resize_file(path, std::filesystem::file_size(path) - 1);
    EXPECT_THROW(CryptoFileReader(path, CRYPTO_DEVELOPMENT_MASTER_KEY), CryptoIntegrityError);
    std::filesystem::remove(path);
}

// Swapping two encrypted blocks on disk is detected, because each block is bound to its index.
TEST(CryptoFileTest, SwappedBlocksAreRejected) {
    const std::filesystem::path path =
        std::filesystem::temp_directory_path() / "capio_crypto_swapped";
    const CryptoConfig config            = cryptoDefaultConfig();
    const CryptoAlgorithmInfo &algorithm = cryptoAlgorithmInfo(config.algorithm);
    CryptoBytes plain(2 * 4096, 0x01);
    std::fill(plain.begin() + 4096, plain.end(), 0x02);
    cryptoWriteFile(path, plain.data(), plain.size(), config,
                    CRYPTO_DEVELOPMENT_MASTER_KEY);

    std::ifstream in(path, std::ios::binary);
    std::string bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();
    const std::size_t first  = cryptoBlockOffset(0, config.block_size, algorithm);
    const std::size_t second = cryptoBlockOffset(1, config.block_size, algorithm);
    std::swap_ranges(bytes.begin() + first, bytes.begin() + second, bytes.begin() + second);
    std::ofstream(path, std::ios::binary) << bytes;

    CryptoFileReader reader(path, CRYPTO_DEVELOPMENT_MASTER_KEY);
    CryptoBytes block(4096);
    EXPECT_THROW(reader.readBlock(0, block.data()), CryptoIntegrityError);
    EXPECT_THROW(reader.readBlock(1, block.data()), CryptoIntegrityError);
    std::filesystem::remove(path);
}

// Plain files and missing files are not recognized as encrypted; encrypted files are.
TEST(CryptoFileTest, NotEncryptedFileIsDetected) {
    const std::filesystem::path plain_path =
        std::filesystem::temp_directory_path() / "capio_crypto_plain.txt";
    const std::filesystem::path encrypted_path =
        std::filesystem::temp_directory_path() / "capio_crypto_encrypted";
    std::ofstream(plain_path) << std::string(100, 'a');
    const CryptoBytes plain(10, 0x42);
    cryptoWriteFile(encrypted_path, plain.data(), plain.size(), cryptoDefaultConfig(),
                    CRYPTO_DEVELOPMENT_MASTER_KEY);

    EXPECT_FALSE(cryptoIsEncryptedFile(plain_path));
    EXPECT_FALSE(cryptoIsEncryptedFile(plain_path.string() + ".missing"));
    EXPECT_TRUE(cryptoIsEncryptedFile(encrypted_path));
    EXPECT_THROW(CryptoFileReader(plain_path, CRYPTO_DEVELOPMENT_MASTER_KEY), CryptoError);
    std::filesystem::remove(plain_path);
    std::filesystem::remove(encrypted_path);
}

// Blocks written in reverse order produce the same file as a sequential write
TEST(CryptoWriterTest, BlocksOutOfOrder) {
    const std::filesystem::path path =
        std::filesystem::temp_directory_path() / "capio_crypto_out_of_order";
    CryptoBytes plain(2 * 4096 + 100);
    for (std::size_t i = 0; i < plain.size(); i++) {
        plain[i] = static_cast<std::uint8_t>(i / 4096 + 1);
    }
    CryptoFileWriter writer(path, cryptoDefaultConfig(), CRYPTO_DEVELOPMENT_MASTER_KEY);
    writer.writeBlock(2, plain.data() + 2 * 4096, 100);
    writer.writeBlock(1, plain.data() + 4096, 4096);
    writer.writeBlock(0, plain.data(), 4096);
    writer.finish(plain.size());

    CryptoFileReader reader(path, CRYPTO_DEVELOPMENT_MASTER_KEY);
    EXPECT_EQ(reader.readAll(), plain);
    std::filesystem::remove(path);
}

// A block written partially and then rewritten complete keeps only the final data
TEST(CryptoWriterTest, PartialBlockIsRewritten) {
    const std::filesystem::path path =
        std::filesystem::temp_directory_path() / "capio_crypto_partial_block";
    CryptoBytes plain(4096 + 10, 0x02);
    const CryptoBytes partial(1000, 0x01);
    CryptoFileWriter writer(path, cryptoDefaultConfig(), CRYPTO_DEVELOPMENT_MASTER_KEY);
    writer.writeBlock(0, partial.data(), partial.size());
    writer.writeBlock(1, plain.data() + 4096, 10);
    writer.writeBlock(0, plain.data(), 4096);
    writer.finish(plain.size());

    CryptoFileReader reader(path, CRYPTO_DEVELOPMENT_MASTER_KEY);
    EXPECT_EQ(reader.readAll(), plain);
    std::filesystem::remove(path);
}

// finish() with a missing or incomplete block fails and leaves no file behind
TEST(CryptoWriterTest, IncompleteFileIsRejected) {
    const std::filesystem::path dir =
        std::filesystem::temp_directory_path() / "capio_crypto_incomplete";
    std::filesystem::create_directories(dir);
    const CryptoBytes plain(2 * 4096, 0x42);
    CryptoFileWriter writer(dir / "data", cryptoDefaultConfig(), CRYPTO_DEVELOPMENT_MASTER_KEY);
    writer.writeBlock(0, plain.data(), 4096);
    writer.writeBlock(1, plain.data(), 100);
    EXPECT_THROW(writer.finish(plain.size()), CryptoError);
    EXPECT_THROW(writer.writeBlock(1, plain.data(), 4096), CryptoError);
    EXPECT_TRUE(std::filesystem::is_empty(dir));
    std::filesystem::remove_all(dir);
}

// A writer destroyed without finish() leaves neither the file nor the temporary file
TEST(CryptoWriterTest, UnfinishedWriterLeavesNothing) {
    const std::filesystem::path dir =
        std::filesystem::temp_directory_path() / "capio_crypto_unfinished";
    std::filesystem::create_directories(dir);
    const CryptoBytes plain(5000, 0x42);
    {
        CryptoFileWriter writer(dir / "data", cryptoDefaultConfig(),
                                CRYPTO_DEVELOPMENT_MASTER_KEY);
        writer.writeBlock(0, plain.data(), 4096);
        EXPECT_THROW(writer.writeBlock(1, plain.data(), 5000), CryptoError);
    }
    EXPECT_TRUE(std::filesystem::is_empty(dir));
    std::filesystem::remove_all(dir);
}

// Data arrives in chunks not aligned to blocks, as from a producer: every block touched by a
// chunk is written again with what has arrived so far, and the final file is correct
TEST(CryptoWriterTest, ChunkedProducer) {
    const std::filesystem::path path =
        std::filesystem::temp_directory_path() / "capio_crypto_chunked";
    CryptoConfig config = cryptoDefaultConfig();
    config.block_size   = 512;
    CryptoBytes plain(5 * 512 + 77);
    for (std::size_t i = 0; i < plain.size(); i++) {
        plain[i] = static_cast<std::uint8_t>(i * 7);
    }

    CryptoFileWriter writer(path, config, CRYPTO_DEVELOPMENT_MASTER_KEY);
    std::size_t received = 0;
    while (received < plain.size()) {
        const std::size_t chunk = std::min<std::size_t>(300, plain.size() - received);
        const std::uint64_t first = received / config.block_size;
        received += chunk;
        const std::uint64_t last = (received - 1) / config.block_size;
        for (std::uint64_t i = first; i <= last; i++) {
            const std::size_t start = i * config.block_size;
            const std::size_t len   = std::min<std::size_t>(config.block_size, received - start);
            writer.writeBlock(i, plain.data() + start, len);
        }
    }
    writer.finish(plain.size());

    CryptoFileReader reader(path, CRYPTO_DEVELOPMENT_MASTER_KEY);
    EXPECT_EQ(reader.header().block_size, 512U);
    EXPECT_EQ(reader.readAll(), plain);
    std::filesystem::remove(path);
}

// Blocks reach the disk while the file is being written
TEST(CryptoWriterTest, BlocksReachDiskBeforeFinish) {
    const std::filesystem::path dir =
        std::filesystem::temp_directory_path() / "capio_crypto_streaming";
    std::filesystem::create_directories(dir);
    const std::filesystem::path path = dir / "data";
    const CryptoBytes plain(2 * 4096, 0x42);
    const CryptoAlgorithmInfo &aes = cryptoAlgorithmInfo(CryptoAlgorithm::AES_256_GCM);

    CryptoFileWriter writer(path, cryptoDefaultConfig(), CRYPTO_DEVELOPMENT_MASTER_KEY);
    writer.writeBlock(0, plain.data(), 4096);
    EXPECT_GE(std::filesystem::file_size(path), cryptoBlockOffset(1, 4096, aes));
    EXPECT_TRUE(cryptoIsEncryptedFile(path));
    EXPECT_THROW(CryptoFileReader(path, CRYPTO_DEVELOPMENT_MASTER_KEY), CryptoError);

    writer.writeBlock(1, plain.data() + 4096, 4096);
    writer.finish(plain.size());
    CryptoFileReader reader(path, CRYPTO_DEVELOPMENT_MASTER_KEY);
    EXPECT_EQ(reader.readAll(), plain);
    std::filesystem::remove_all(dir);
}

// A region written again after being encrypted ends up with the new data
TEST(CryptoWriterTest, OverwrittenBlockKeepsNewData) {
    const std::filesystem::path path =
        std::filesystem::temp_directory_path() / "capio_crypto_overwritten";
    CryptoBytes plain(3 * 4096, 0x01);
    CryptoFileWriter writer(path, cryptoDefaultConfig(), CRYPTO_DEVELOPMENT_MASTER_KEY);
    for (std::uint64_t i = 0; i < 3; i++) {
        writer.writeBlock(i, plain.data() + i * 4096, 4096);
    }
    std::fill(plain.begin() + 4096 + 100, plain.begin() + 4096 + 200, 0x09);
    writer.writeBlock(1, plain.data() + 4096, 4096);
    writer.finish(plain.size());

    CryptoFileReader reader(path, CRYPTO_DEVELOPMENT_MASTER_KEY);
    EXPECT_EQ(reader.readAll(), plain);
    std::filesystem::remove(path);
}

// An empty file is one empty block, after finish() the writer refuses further use
TEST(CryptoWriterTest, EmptyFileAndFinishOnce) {
    const std::filesystem::path path =
        std::filesystem::temp_directory_path() / "capio_crypto_writer_empty";
    const CryptoAlgorithmInfo &aes = cryptoAlgorithmInfo(CryptoAlgorithm::AES_256_GCM);
    CryptoFileWriter writer(path, cryptoDefaultConfig(), CRYPTO_DEVELOPMENT_MASTER_KEY);
    writer.writeBlock(0, nullptr, 0);
    writer.finish(0);
    EXPECT_THROW(writer.finish(0), CryptoError);
    EXPECT_THROW(writer.writeBlock(0, nullptr, 0), CryptoError);

    EXPECT_EQ(std::filesystem::file_size(path), cryptoEncryptedFileSize(0, 4096, aes));
    CryptoFileReader reader(path, CRYPTO_DEVELOPMENT_MASTER_KEY);
    EXPECT_TRUE(reader.readAll().empty());
    std::filesystem::remove(path);
}

// A file that shrinks before finish(), blocks written past the new end are dropped
TEST(CryptoWriterTest, BlocksPastTheEndAreDropped) {
    const std::filesystem::path path =
        std::filesystem::temp_directory_path() / "capio_crypto_shrunk";
    const CryptoAlgorithmInfo &aes = cryptoAlgorithmInfo(CryptoAlgorithm::AES_256_GCM);
    const CryptoBytes plain(3 * 4096, 0x42);
    CryptoFileWriter writer(path, cryptoDefaultConfig(), CRYPTO_DEVELOPMENT_MASTER_KEY);
    for (std::uint64_t i = 0; i < 3; i++) {
        writer.writeBlock(i, plain.data() + i * 4096, 4096);
    }
    writer.writeBlock(1, plain.data() + 4096, 50);
    writer.finish(4096 + 50);

    EXPECT_EQ(std::filesystem::file_size(path), cryptoEncryptedFileSize(4096 + 50, 4096, aes));
    CryptoFileReader reader(path, CRYPTO_DEVELOPMENT_MASTER_KEY);
    EXPECT_EQ(reader.readAll(), CryptoBytes(4096 + 50, 0x42));
    std::filesystem::remove(path);
}

// A range of bytes is read from the blocks that cover it: inside one block, across two
// blocks, up to the end of the file, a range past the end is rejected
TEST(CryptoReaderTest, ReadRange) {
    const std::filesystem::path path =
        std::filesystem::temp_directory_path() / "capio_crypto_range";
    CryptoBytes plain(3 * 4096 + 500);
    for (std::size_t i = 0; i < plain.size(); i++) {
        plain[i] = static_cast<std::uint8_t>(i * 13);
    }
    cryptoWriteFile(path, plain.data(), plain.size(), cryptoDefaultConfig(),
                    CRYPTO_DEVELOPMENT_MASTER_KEY);
    CryptoFileReader reader(path, CRYPTO_DEVELOPMENT_MASTER_KEY);

    CryptoBytes out(300);
    reader.readRange(10, 100, out.data());
    EXPECT_TRUE(std::equal(out.begin(), out.begin() + 100, plain.begin() + 10));
    reader.readRange(4000, 300, out.data());
    EXPECT_TRUE(std::equal(out.begin(), out.end(), plain.begin() + 4000));
    reader.readRange(plain.size() - 100, 100, out.data());
    EXPECT_TRUE(std::equal(out.begin(), out.begin() + 100, plain.end() - 100));
    EXPECT_NO_THROW(reader.readRange(plain.size(), 0, out.data()));
    EXPECT_THROW(reader.readRange(plain.size() - 50, 100, out.data()), CryptoError);
    std::filesystem::remove(path);
}

// The CAPIO-CL alias of an algorithm finds the same table entry as its OpenSSL name
TEST(CryptoConfigTest, AliasLookup) {
    EXPECT_EQ(&cryptoAlgorithmInfo("aes-256"), &cryptoAlgorithmInfo("AES-256-GCM"));
    EXPECT_THROW(cryptoAlgorithmInfo(""), CryptoUnsupportedAlgorithm);
}

// Values read from CAPIO-CL become a configuration with the OpenSSL name; invalid ones are rejected
TEST(CryptoConfigTest, MakeConfig) {
    const CryptoConfig config = cryptoMakeConfig("aes-256", 65536);
    EXPECT_EQ(config.algorithm, "AES-256-GCM");
    EXPECT_EQ(config.block_size, 65536U);
    EXPECT_THROW(cryptoMakeConfig("ROT13", 4096), CryptoUnsupportedAlgorithm);
    EXPECT_THROW(cryptoMakeConfig("aes-256", 0), CryptoError);
    EXPECT_THROW(cryptoMakeConfig("aes-256", -4096), CryptoError);
    EXPECT_THROW(cryptoMakeConfig("aes-256", 1L << 40), CryptoError);
}

// A hexadecimal key decodes to its bytes; wrong length or digits are rejected
TEST(CryptoConfigTest, ParseMasterKey) {
    const std::string hex = "000102030405060708090a0b0c0d0e0f101112131415161718191A1B1C1D1E1F";
    EXPECT_EQ(cryptoParseMasterKey(hex), CRYPTO_DEVELOPMENT_MASTER_KEY);
    EXPECT_THROW(cryptoParseMasterKey(""), CryptoError);
    EXPECT_THROW(cryptoParseMasterKey(hex.substr(2)), CryptoError);
    EXPECT_THROW(cryptoParseMasterKey(hex.substr(0, 62) + "zz"), CryptoError);
}

// Writes through the queue are encrypted as they complete blocks; dump publishes the whole file
TEST(CapioCryptoFileTest, WritesEncryptedCopy) {
    const std::filesystem::path dir = std::filesystem::temp_directory_path() / "capio_crypto_file_a";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const std::filesystem::path path = dir / "out.dat";

    CryptoConfig config;
    config.block_size = 512;
    CapioCryptoFile file(0, 1, config, CRYPTO_DEVELOPMENT_MASTER_KEY);
    file.setPath(path);
    file.createBuffer(path, true);
    SPSCQueue queue("crypto_queue_a", CAPIO_CACHE_LINES_DEFAULT, CAPIO_CACHE_LINE_SIZE_DEFAULT,
                    "test_wf");

    CryptoBytes data(5000);
    for (std::size_t i = 0; i < data.size(); i++) {
        data[i] = static_cast<std::uint8_t>(i * 13);
    }
    for (off64_t offset = 0; offset < static_cast<off64_t>(data.size()); offset += 300) {
        const off64_t end = std::min<off64_t>(offset + 300, data.size());
        if (end > file.getBufSize()) {
            file.expandBuffer(end);
        }
        queue.write(reinterpret_cast<const char *>(data.data() + offset), end - offset);
        file.read(queue, offset, end - offset);
        file.insertSector(offset, end);
    }
    {
        std::promise<void> idle;
        cryptoEncryptionMonitor().submit([&idle] { idle.set_value(); });
        idle.get_future().wait();
    }
    EXPECT_TRUE(cryptoIsEncryptedFile(path));
    EXPECT_THROW(CryptoFileReader(path, CRYPTO_DEVELOPMENT_MASTER_KEY), CryptoError);

    file.dump();
    {
        std::promise<void> idle;
        cryptoEncryptionMonitor().submit([&idle] { idle.set_value(); });
        idle.get_future().wait();
    }
    ASSERT_TRUE(cryptoIsEncryptedFile(path));
    CryptoFileReader reader(path, CRYPTO_DEVELOPMENT_MASTER_KEY);
    EXPECT_EQ(reader.header().block_size, 512U);
    EXPECT_EQ(reader.readAll(), data);
    std::filesystem::remove_all(dir);
}

// Holes are encrypted as zeros, and data overwritten after its block was encrypted is kept
TEST(CapioCryptoFileTest, HolesAndOverwrites) {
    const std::filesystem::path dir = std::filesystem::temp_directory_path() / "capio_crypto_file_b";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const std::filesystem::path path = dir / "out.dat";

    CryptoConfig config;
    config.block_size = 512;
    CapioCryptoFile file(0, 1, config, CRYPTO_DEVELOPMENT_MASTER_KEY);
    file.setPath(path);
    file.createBuffer(path, true);
    SPSCQueue queue("crypto_queue_b", CAPIO_CACHE_LINES_DEFAULT, CAPIO_CACHE_LINE_SIZE_DEFAULT,
                    "test_wf");

    CryptoBytes expected(1700, 0);
    const std::vector<std::tuple<off64_t, off64_t, std::uint8_t>> writes = {
        {0, 600, 'a'}, {1500, 1700, 'b'}, {100, 200, 'c'}};
    for (const auto &[offset, end, value] : writes) {
        if (end > file.getBufSize()) {
            file.expandBuffer(end);
        }
        const CryptoBytes chunk(end - offset, value);
        std::fill(expected.begin() + offset, expected.begin() + end, value);
        queue.write(reinterpret_cast<const char *>(chunk.data()), end - offset);
        file.read(queue, offset, end - offset);
        file.insertSector(offset, end);
    }

    file.dump();
    {
        std::promise<void> idle;
        cryptoEncryptionMonitor().submit([&idle] { idle.set_value(); });
        idle.get_future().wait();
    }
    CryptoFileReader reader(path, CRYPTO_DEVELOPMENT_MASTER_KEY);
    EXPECT_EQ(reader.readAll(), expected);
    std::filesystem::remove_all(dir);
}

// A second dump publishes the data written after the first one
TEST(CapioCryptoFileTest, SecondDumpPublishesNewData) {
    const std::filesystem::path dir = std::filesystem::temp_directory_path() / "capio_crypto_file_c";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const std::filesystem::path path = dir / "out.dat";

    CryptoConfig config;
    config.block_size = 512;
    CapioCryptoFile file(0, 1, config, CRYPTO_DEVELOPMENT_MASTER_KEY);
    file.setPath(path);
    file.createBuffer(path, true);
    SPSCQueue queue("crypto_queue_c", CAPIO_CACHE_LINES_DEFAULT, CAPIO_CACHE_LINE_SIZE_DEFAULT,
                    "test_wf");

    const CryptoBytes data(1200, 'x');
    file.expandBuffer(600);
    queue.write(reinterpret_cast<const char *>(data.data()), 600);
    file.read(queue, 0, 600);
    file.insertSector(0, 600);
    file.dump();
    {
        std::promise<void> idle;
        cryptoEncryptionMonitor().submit([&idle] { idle.set_value(); });
        idle.get_future().wait();
    }
    EXPECT_EQ(CryptoFileReader(path, CRYPTO_DEVELOPMENT_MASTER_KEY).header().plain_size, 600U);

    file.expandBuffer(1200);
    queue.write(reinterpret_cast<const char *>(data.data()), 600);
    file.read(queue, 600, 600);
    file.insertSector(600, 1200);
    file.dump();
    {
        std::promise<void> idle;
        cryptoEncryptionMonitor().submit([&idle] { idle.set_value(); });
        idle.get_future().wait();
    }
    EXPECT_EQ(CryptoFileReader(path, CRYPTO_DEVELOPMENT_MASTER_KEY).readAll(), data);
    std::filesystem::remove_all(dir);
}

// A file deleted before its dump leaves neither the encrypted file nor a temporary file
TEST(CapioCryptoFileTest, DeletedBeforeDumpLeavesNothing) {
    const std::filesystem::path dir = std::filesystem::temp_directory_path() / "capio_crypto_file_d";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const std::filesystem::path path = dir / "out.dat";
    {
        CryptoConfig config;
        config.block_size = 512;
        CapioCryptoFile file(0, 1, config, CRYPTO_DEVELOPMENT_MASTER_KEY);
        file.setPath(path);
        file.createBuffer(path, true);
        SPSCQueue queue("crypto_queue_d", CAPIO_CACHE_LINES_DEFAULT,
                        CAPIO_CACHE_LINE_SIZE_DEFAULT, "test_wf");
        const CryptoBytes data(2000, 'z');
        file.expandBuffer(2000);
        queue.write(reinterpret_cast<const char *>(data.data()), 2000);
        file.read(queue, 0, 2000);
        file.insertSector(0, 2000);
    }
    {
        std::promise<void> idle;
        cryptoEncryptionMonitor().submit([&idle] { idle.set_value(); });
        idle.get_future().wait();
    }
    EXPECT_TRUE(std::filesystem::is_empty(dir));
    std::filesystem::remove_all(dir);
}

// An encrypted file on the file system is decrypted into memory and committed; a wrong key is refused
TEST(CapioCryptoFileTest, LoadEncrypted) {
    const std::filesystem::path dir = std::filesystem::temp_directory_path() / "capio_crypto_file_e";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const std::filesystem::path path = dir / "in.dat";

    CryptoConfig config;
    config.block_size = 512;
    CryptoBytes data(3000);
    for (std::size_t i = 0; i < data.size(); i++) {
        data[i] = static_cast<std::uint8_t>(i * 7);
    }
    cryptoWriteFile(path, data.data(), data.size(), config, CRYPTO_DEVELOPMENT_MASTER_KEY);

    CapioCryptoFile file(0, 1, config, CRYPTO_DEVELOPMENT_MASTER_KEY);
    file.setPath(path);
    file.createBuffer(path, true);
    file.loadEncrypted();
    {
        std::promise<void> idle;
        cryptoDecryptionMonitor().submit([&idle] { idle.set_value(); });
        idle.get_future().wait();
    }
    EXPECT_TRUE(file.isCommitted());
    EXPECT_EQ(file.getSectorEnd(0), 3000);
    CryptoBytes loaded(data.size());
    file.copyData(0, reinterpret_cast<char *>(loaded.data()), static_cast<off64_t>(data.size()));
    EXPECT_EQ(loaded, data);

    CryptoMasterKey wrong = CRYPTO_DEVELOPMENT_MASTER_KEY;
    wrong[0] ^= 1;
    CapioCryptoFile other(0, 1, config, wrong);
    other.setPath(path);
    other.createBuffer(path, true);
    EXPECT_THROW(other.loadEncrypted(), CryptoIntegrityError);
    std::filesystem::remove_all(dir);
}