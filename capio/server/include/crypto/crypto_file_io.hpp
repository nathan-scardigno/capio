#ifndef CAPIO_CRYPTO_FILE_IO_HPP
#define CAPIO_CRYPTO_FILE_IO_HPP

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include "crypto/cipher.hpp"
#include "crypto/encrypted_file.hpp"
#include "crypto/types.hpp"

void cryptoWriteFile(const std::filesystem::path &path, const std::uint8_t *data,
                     std::uint64_t size, const CryptoConfig &config,
                     const CryptoMasterKey &master);
bool cryptoIsEncryptedFile(const std::filesystem::path &path);

class CryptoFileWriter {
    std::filesystem::path _path;
    std::string _tmp;
    int _fd = -1;
    CryptoFileHeader _header;
    std::unique_ptr<CryptoCipher> _cipher;
    CryptoBytes _block;
    std::vector<std::int64_t> _written;

public:
    CryptoFileWriter(const std::filesystem::path &path, const CryptoConfig &config,
                     const CryptoMasterKey &master);
    ~CryptoFileWriter();

    CryptoFileWriter(const CryptoFileWriter &)            = delete;
    CryptoFileWriter &operator=(const CryptoFileWriter &) = delete;

    std::uint32_t blockSize() const { return _header.block_size; }
    void writeBlock(std::uint64_t index, const std::uint8_t *data, std::size_t len);
    void finish(std::uint64_t plain_size);
};

class CryptoFileReader {
    int _fd = -1;
    CryptoFileHeader _header;
    std::unique_ptr<CryptoCipher> _cipher;

public:
    CryptoFileReader(const std::filesystem::path &path, const CryptoMasterKey &master);
    ~CryptoFileReader();

    CryptoFileReader(const CryptoFileReader &)            = delete;
    CryptoFileReader &operator=(const CryptoFileReader &) = delete;

    const CryptoFileHeader &header() const { return _header; }
    std::uint64_t blockCount() const;
    std::size_t blockPlainSize(std::uint64_t index) const;
    void readBlock(std::uint64_t index, std::uint8_t *out);
    void readRange(std::uint64_t offset, std::size_t len, std::uint8_t *out);
    CryptoBytes readAll();
};

#endif