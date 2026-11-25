#include "crypto/crypto_file_io.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <string>

#include <fcntl.h>
#include <openssl/rand.h>
#include <sys/stat.h>
#include <unistd.h>

static void cryptoWriteAll(const int fd, const std::uint8_t *data, std::size_t len) {
    while (len > 0) {
        const ssize_t written = write(fd, data, len);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw CryptoError(std::string("write failed: ") + std::strerror(errno));
        }
        data += written;
        len -= static_cast<std::size_t>(written);
    }
}

static void cryptoReadExact(const int fd, std::uint8_t *data, std::size_t len,
                            std::uint64_t offset) {
    while (len > 0) {
        const ssize_t got = pread(fd, data, len, static_cast<off_t>(offset));
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw CryptoError(std::string("read failed: ") + std::strerror(errno));
        }
        if (got == 0) {
            throw CryptoIntegrityError("encrypted file is truncated");
        }
        data += got;
        len -= static_cast<std::size_t>(got);
        offset += static_cast<std::uint64_t>(got);
    }
}

void cryptoWriteFile(const std::filesystem::path &path, const std::uint8_t *data,
                     const std::uint64_t size, const CryptoConfig &config,
                     const CryptoMasterKey &master) {
    const CryptoAlgorithmInfo &algorithm = cryptoAlgorithmInfo(config.algorithm);
    if (config.block_size < CRYPTO_MIN_BLOCK_SIZE || config.block_size > CRYPTO_MAX_BLOCK_SIZE) {
        throw CryptoError("invalid block size " + std::to_string(config.block_size));
    }

    CryptoFileHeader header;
    header.algorithm  = algorithm.id;
    header.block_size = config.block_size;
    header.plain_size = size;
    if (RAND_bytes(header.file_id.data(), static_cast<int>(header.file_id.size())) != 1) {
        throw CryptoError("cannot generate file id");
    }
    CryptoCipher cipher(algorithm, master, header.file_id);
    const CryptoBytes encoded_header = cryptoEncodeHeader(header, cipher);

    std::string tmp = path.string() + ".tmpXXXXXX";
    const int fd    = mkstemp(tmp.data());
    if (fd < 0) {
        throw CryptoError("cannot create " + tmp + ": " + std::strerror(errno));
    }
    try {
        cryptoWriteAll(fd, encoded_header.data(), encoded_header.size());
        CryptoBytes block(config.block_size + cipher.overhead());
        for (std::uint64_t i = 0; i < cryptoBlockCount(size, config.block_size); i++) {
            const std::uint64_t start = i * config.block_size;
            const std::size_t len     = std::min<std::uint64_t>(config.block_size, size - start);
            cipher.encryptBlock(i, data + start, len, block.data());
            cryptoWriteAll(fd, block.data(), len + cipher.overhead());
        }
        if (fsync(fd) != 0) {
            throw CryptoError(std::string("fsync failed: ") + std::strerror(errno));
        }
    } catch (...) {
        close(fd);
        unlink(tmp.c_str());
        throw;
    }
    if (close(fd) != 0 || rename(tmp.c_str(), path.c_str()) != 0) {
        const std::string error = std::strerror(errno);
        unlink(tmp.c_str());
        throw CryptoError("cannot write " + path.string() + ": " + error);
    }
}

bool cryptoIsEncryptedFile(const std::filesystem::path &path) {
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    std::array<char, 8> magic{};
    const bool encrypted = read(fd, magic.data(), magic.size()) ==
                               static_cast<ssize_t>(magic.size()) &&
                           magic == CRYPTO_FILE_MAGIC;
    close(fd);
    return encrypted;
}

CryptoFileReader::CryptoFileReader(const std::filesystem::path &path,
                                   const CryptoMasterKey &master) {
    _fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (_fd < 0) {
        throw CryptoError("cannot open " + path.string() + ": " + std::strerror(errno));
    }
    try {
        std::array<std::uint8_t, CRYPTO_HEADER_FIELDS_SIZE> fields{};
        cryptoReadExact(_fd, fields.data(), fields.size(), 0);
        _header = cryptoParseHeader(fields.data(), fields.size());

        const CryptoAlgorithmInfo &algorithm = cryptoAlgorithmInfo(_header.algorithm);
        _cipher = std::make_unique<CryptoCipher>(algorithm, master, _header.file_id);

        CryptoBytes encoded_header(cryptoHeaderSize(algorithm));
        cryptoReadExact(_fd, encoded_header.data(), encoded_header.size(), 0);
        cryptoVerifyHeader(encoded_header.data(), *_cipher);

        struct stat st {};
        if (fstat(_fd, &st) != 0 ||
            static_cast<std::uint64_t>(st.st_size) !=
                cryptoEncryptedFileSize(_header.plain_size, _header.block_size, algorithm)) {
            throw CryptoIntegrityError("encrypted file has the wrong size");
        }
    } catch (...) {
        close(_fd);
        throw;
    }
}

CryptoFileReader::~CryptoFileReader() { close(_fd); }

std::uint64_t CryptoFileReader::blockCount() const {
    return cryptoBlockCount(_header.plain_size, _header.block_size);
}

std::size_t CryptoFileReader::blockPlainSize(const std::uint64_t index) const {
    if (index >= blockCount()) {
        throw CryptoError("block index " + std::to_string(index) + " is out of range");
    }
    if (index + 1 < blockCount()) {
        return _header.block_size;
    }
    return _header.plain_size - index * _header.block_size;
}

void CryptoFileReader::readBlock(const std::uint64_t index, std::uint8_t *out) {
    const std::size_t len = blockPlainSize(index) + _cipher->overhead();
    CryptoBytes encrypted(len);
    cryptoReadExact(_fd, encrypted.data(), len,
                    cryptoBlockOffset(index, _header.block_size, _cipher->info()));
    _cipher->decryptBlock(index, encrypted.data(), len, out);
}

CryptoBytes CryptoFileReader::readAll() {
    CryptoBytes out(_header.plain_size);
    for (std::uint64_t i = 0; i < blockCount(); i++) {
        readBlock(i, out.data() + i * _header.block_size);
    }
    return out;
}