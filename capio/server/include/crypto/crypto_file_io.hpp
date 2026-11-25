#ifndef CAPIO_CRYPTO_FILE_IO_HPP
#define CAPIO_CRYPTO_FILE_IO_HPP

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>

#include "crypto/cipher.hpp"
#include "crypto/encrypted_file.hpp"
#include "crypto/types.hpp"

void cryptoWriteFile(const std::filesystem::path &path, const std::uint8_t *data,
                     std::uint64_t size, const CryptoConfig &config,
                     const CryptoMasterKey &master);
bool cryptoIsEncryptedFile(const std::filesystem::path &path);

class CryptoFileReader {
public:
    CryptoFileReader(const std::filesystem::path &path, const CryptoMasterKey &master);
    ~CryptoFileReader();

    CryptoFileReader(const CryptoFileReader &)            = delete;
    CryptoFileReader &operator=(const CryptoFileReader &) = delete;

    const CryptoFileHeader &header() const { return _header; }
    std::uint64_t blockCount() const;
    std::size_t blockPlainSize(std::uint64_t index) const;
    void readBlock(std::uint64_t index, std::uint8_t *out);
    CryptoBytes readAll();

private:
    int _fd = -1;
    CryptoFileHeader _header;
    std::unique_ptr<CryptoCipher> _cipher;
};

#endif