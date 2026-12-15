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

static void cryptoWriteAllAt(const int fd, const std::uint8_t *data, std::size_t len,
                             std::uint64_t offset) {
    while (len > 0) {
        const ssize_t written = pwrite(fd, data, len, static_cast<off_t>(offset));
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw CryptoError(std::string("write failed: ") + std::strerror(errno));
        }
        data += written;
        len -= static_cast<std::size_t>(written);
        offset += static_cast<std::uint64_t>(written);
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

CryptoFileWriter::CryptoFileWriter(const std::filesystem::path &path, const CryptoConfig &config,
                                   const CryptoMasterKey &master)
    : _path(path) {
    const CryptoAlgorithmInfo &algorithm = cryptoAlgorithmInfo(config.algorithm);
    if (config.block_size < CRYPTO_MIN_BLOCK_SIZE || config.block_size > CRYPTO_MAX_BLOCK_SIZE) {
        throw CryptoError("invalid block size " + std::to_string(config.block_size));
    }
    _header.algorithm  = algorithm.id;
    _header.block_size = config.block_size;
    if (RAND_bytes(_header.file_id.data(), static_cast<int>(_header.file_id.size())) != 1) {
        throw CryptoError("cannot generate file id");
    }
    _cipher = std::make_unique<CryptoCipher>(algorithm, master, _header.file_id);
    _block.resize(config.block_size + _cipher->overhead());

    _fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (_fd < 0) {
        throw CryptoError("cannot create " + path.string() + ": " + std::strerror(errno));
    }
    try {
        _header.plain_size               = CRYPTO_SIZE_IN_PROGRESS;
        const CryptoBytes encoded_header = cryptoEncodeHeader(_header, *_cipher);
        cryptoWriteAllAt(_fd, encoded_header.data(), encoded_header.size(), 0);
    } catch (...) {
        close(_fd);
        _fd = -1;
        unlink(path.c_str());
        throw;
    }
}

CryptoFileWriter::~CryptoFileWriter() {
    if (_fd >= 0) {
        close(_fd);
        unlink(_path.c_str());
    }
}

void CryptoFileWriter::writeBlock(const std::uint64_t index, const std::uint8_t *data,
                                  const std::size_t len) {
    if (_fd < 0) {
        throw CryptoError("encrypted file already finished");
    }
    if (len > _header.block_size) {
        throw CryptoError("block larger than the block size");
    }
    _cipher->encryptBlock(index, data, len, _block.data());
    cryptoWriteAllAt(_fd, _block.data(), len + _cipher->overhead(),
                     cryptoBlockOffset(index, _header.block_size, _cipher->info()));
    if (index >= _written.size()) {
        _written.resize(index + 1, -1);
    }
    _written[index] = static_cast<std::int64_t>(len);
}

void CryptoFileWriter::finish(const std::uint64_t plain_size) {
    if (_fd < 0) {
        throw CryptoError("encrypted file already finished");
    }
    try {
        const std::uint64_t count = cryptoBlockCount(plain_size, _header.block_size);
        for (std::uint64_t i = 0; i < count; i++) {
            const std::uint64_t expected =
                i + 1 < count ? _header.block_size : plain_size - i * _header.block_size;
            if (i >= _written.size() || _written[i] != static_cast<std::int64_t>(expected)) {
                throw CryptoError("block " + std::to_string(i) + " is missing or incomplete");
            }
        }
        _header.plain_size                = plain_size;
        const CryptoBytes encoded_header = cryptoEncodeHeader(_header, *_cipher);
        cryptoWriteAllAt(_fd, encoded_header.data(), encoded_header.size(), 0);

        const std::uint64_t size =
            cryptoEncryptedFileSize(plain_size, _header.block_size, _cipher->info());
        if (ftruncate(_fd, static_cast<off_t>(size)) != 0 || fsync(_fd) != 0) {
            throw CryptoError(std::string("cannot sync encrypted file: ") + std::strerror(errno));
        }
    } catch (...) {
        close(_fd);
        _fd = -1;
        unlink(_path.c_str());
        throw;
    }
    const int closed = close(_fd);
    _fd              = -1;
    if (closed != 0) {
        const std::string error = std::strerror(errno);
        unlink(_path.c_str());
        throw CryptoError("cannot write " + _path.string() + ": " + error);
    }
}

void cryptoWriteFile(const std::filesystem::path &path, const std::uint8_t *data,
                     const std::uint64_t size, const CryptoConfig &config,
                     const CryptoMasterKey &master) {
    CryptoFileWriter writer(path, config, master);
    for (std::uint64_t i = 0; i < cryptoBlockCount(size, config.block_size); i++) {
        const std::uint64_t start = i * config.block_size;
        const std::size_t len     = std::min<std::uint64_t>(config.block_size, size - start);
        writer.writeBlock(i, data + start, len);
    }
    writer.finish(size);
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
        if (_header.plain_size == CRYPTO_SIZE_IN_PROGRESS) {
            throw CryptoError("encrypted file is still being written");
        }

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

void CryptoFileReader::readRange(const std::uint64_t offset, const std::size_t len,
                                 std::uint8_t *out) {
    if (offset > _header.plain_size || len > _header.plain_size - offset) {
        throw CryptoError("range past the end of the file");
    }
    if (len == 0) {
        return;
    }
    const std::uint64_t first = offset / _header.block_size;
    const std::uint64_t last  = (offset + len - 1) / _header.block_size;
    CryptoBytes block(_header.block_size);
    for (std::uint64_t i = first; i <= last; i++) {
        readBlock(i, block.data());
        const std::uint64_t block_start = i * _header.block_size;
        const std::uint64_t from        = std::max(offset, block_start);
        const std::uint64_t to =
            std::min<std::uint64_t>(offset + len, block_start + blockPlainSize(i));
        std::memcpy(out + (from - offset), block.data() + (from - block_start), to - from);
    }
}

CryptoBytes CryptoFileReader::readAll() {
    CryptoBytes out(_header.plain_size);
    for (std::uint64_t i = 0; i < blockCount(); i++) {
        readBlock(i, out.data() + i * _header.block_size);
    }
    return out;
}