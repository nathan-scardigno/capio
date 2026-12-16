#include "storage/capio_crypto_file.hpp"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <utility>

#include "calf/StdOutLogger.h"
#include "calf/StlLogger.h"

#include "crypto/encrypted_file.hpp"
#include "utils/capiocl_adapter.hpp"
#include "utils/fs_root.hpp"
#include "utils/thread_manager.hpp"

CryptoMonitor::CryptoMonitor() {
    const TerminationSignalMasker masker;
    _thread = std::thread([this] { _run(); });
}

CryptoMonitor::~CryptoMonitor() { stop(); }

void CryptoMonitor::_run() {
    while (true) {
        std::function<void()> job;
        {
            std::unique_lock lock(_mutex);
            _cv.wait(lock, [this] { return !_jobs.empty() || _stop; });
            if (_jobs.empty()) {
                return;
            }
            job = std::move(_jobs.front());
            _jobs.pop_front();
            _busy = true;
        }
        job();
        job = nullptr;
        {
            std::lock_guard lock(_mutex);
            _busy = false;
        }
        _cv.notify_all();
    }
}

void CryptoMonitor::submit(std::function<void()> job) {
    bool queued = false;
    {
        std::lock_guard lock(_mutex);
        if (!_stop) {
            _jobs.push_back(std::move(job));
            queued = true;
        }
    }
    if (!queued) {
        job();
        return;
    }
    _cv.notify_all();
}

void CryptoMonitor::waitIdle() {
    std::unique_lock lock(_mutex);
    _cv.wait(lock, [this] { return _jobs.empty() && !_busy; });
}

void CryptoMonitor::stop() {
    {
        std::lock_guard lock(_mutex);
        _stop = true;
    }
    _cv.notify_all();
    if (_thread.joinable() && _thread.get_id() != std::this_thread::get_id()) {
        _thread.join();
    }
}

CryptoMonitor &cryptoEncryptionMonitor() {
    static auto *monitor = new CryptoMonitor();
    return *monitor;
}

CryptoMonitor &cryptoDecryptionMonitor() {
    static auto *monitor = new CryptoMonitor();
    return *monitor;
}

CryptoMasterKey cryptoMasterKeyFor(const std::filesystem::path &path) {
    std::string key = CapioCLEngine::get().getCryptoConfig(path).getKey();
    if (key.empty()) {
        if (const char *fallback = std::getenv("CAPIO_SECRET_KEY")) {
            key = fallback;
        }
    }
    if (key.empty()) {
        throw CryptoError("no encryption key for " + path.string());
    }
    return cryptoParseMasterKey(key);
}

CapioCryptoFile::CapioCryptoFile(const off64_t init_size, const unsigned int n_close_expected,
                                 CryptoConfig config, const CryptoMasterKey &master)
    : CapioFile(false, false, init_size, n_close_expected),
      _state(std::make_shared<SharedState>()) {
    _state->config = std::move(config);
    _state->master = master;
}

CapioCryptoFile::~CapioCryptoFile() {
    std::unique_lock lock(_state->mutex);
    _state->cancelled = true;
    _state->cv.wait(lock, [this] { return _state->pending == 0; });
}

void CapioCryptoFile::loadEncrypted() {
    START_LOG(gettid(), "call()");
    const auto source        = fs_root().real(path());
    auto reader              = std::make_unique<CryptoFileReader>(source, _state->master);
    const auto size          = static_cast<off64_t>(reader->header().plain_size);
    const auto count         = reader->blockCount();
    const off64_t block_size = reader->header().block_size;
    if (getBufSize() < size) {
        expandBuffer(size);
    }
    {
        std::lock_guard lock(_state->mutex);
        _state->reader     = std::move(reader);
        _state->decrypting = count;
        _state->failed     = false;
        _state->loaded     = true;
        _state->pending += count;
    }

    for (std::uint64_t i = 0; i < count; i++) {
        cryptoDecryptionMonitor().submit([this, state = _state, i, block_size, source] {
            bool cancelled;
            {
                std::lock_guard lock(state->mutex);
                cancelled = state->cancelled;
            }
            if (!cancelled) {
                try {
                    const off64_t start = static_cast<off64_t>(i) * block_size;
                    const auto length   = state->reader->blockPlainSize(i);
                    if (length > 0) {
                        state->reader->readBlock(
                            i, reinterpret_cast<std::uint8_t *>(getBuffer() + start));
                        insertSector(start, start + static_cast<off64_t>(length));
                    }
                } catch (const std::exception &exception) {
                    // TODO: the open fails; a specific error (EIO) needs a new reply
                    CALF_PRINT_COLOR(CALF_CLI_LEVEL_ERROR, "Could not decrypt block %lu of %s: %s",
                                     static_cast<unsigned long>(i), source.c_str(),
                                     exception.what());
                    std::lock_guard lock(state->mutex);
                    state->failed = true;
                }
            }
            std::lock_guard lock(state->mutex);
            if (--state->decrypting == 0) {
                state->reader.reset();
                if (!state->cancelled && !state->failed) {
                    setCommitted();
                }
            }
            state->pending--;
            state->cv.notify_all();
        });
    }
}

bool CapioCryptoFile::waitLoaded() {
    std::unique_lock lock(_state->mutex);
    _state->cv.wait(lock, [this] { return _state->decrypting == 0; });
    return !_state->failed;
}

CryptoBytes CapioCryptoFile::_copyBlock(const std::uint64_t index, const off64_t size) const {
    const off64_t block_size  = _state->config.block_size;
    const off64_t block_start = static_cast<off64_t>(index) * block_size;
    const off64_t block_end   = std::min(block_start + block_size, size);
    CryptoBytes data(block_end - block_start, 0);
    for (const auto &[sector_start, sector_end] : getSectors()) {
        const off64_t from = std::max(sector_start, block_start);
        const off64_t to   = std::min(sector_end, block_end);
        if (from < to) {
            std::memcpy(data.data() + (from - block_start), getBuffer() + from, to - from);
        }
    }
    return data;
}

bool CapioCryptoFile::_blockComplete(const std::uint64_t index, const off64_t offset,
                                     const off64_t end) const {
    const off64_t block_size = _state->config.block_size;
    const off64_t block_end  = static_cast<off64_t>(index + 1) * block_size;
    off64_t covered          = static_cast<off64_t>(index) * block_size;
    while (covered < block_end) {
        off64_t next = covered;
        if (offset <= covered && covered < end) {
            next = end;
        }
        if (const off64_t sector_end = getSectorEnd(covered);
            sector_end != CAPIO_SECTOR_NOT_FOUND && sector_end > next) {
            next = sector_end;
        }
        if (next == covered) {
            return false;
        }
        covered = next;
    }
    return true;
}

void CapioCryptoFile::_submitBlock(const std::uint64_t index, CryptoBytes data,
                                   const std::filesystem::path &target) const {
    cryptoEncryptionMonitor().submit([state = _state, index, data = std::move(data), target] {
        try {
            if (!state->writer) {
                state->writer =
                    std::make_unique<CryptoFileWriter>(target, state->config, state->master);
            }
            state->writer->writeBlock(index, data.data(), data.size());
        } catch (const std::exception &exception) {
            state->writer.reset();
            CALF_PRINT_COLOR(CALF_CLI_LEVEL_ERROR, "Could not encrypt block %lu of %s: %s",
                             static_cast<unsigned long>(index), target.c_str(), exception.what());
        }
    });
}

void CapioCryptoFile::readFromQueue(SPSCQueue &queue, const size_t offset,
                                    const long int num_bytes) const {
    START_LOG(gettid(), "call(offset=%zu, num_bytes=%ld)", offset, num_bytes);
    CapioFile::readFromQueue(queue, offset, num_bytes);
    if (num_bytes <= 0 || remoteHome()) {
        return;
    }
    {
        std::lock_guard lock(_state->mutex);
        _state->loaded = false;
    }

    const off64_t start      = static_cast<off64_t>(offset);
    const off64_t end        = start + num_bytes;
    const off64_t block_size = _state->config.block_size;
    const auto target        = fs_root().real(path());

    std::lock_guard lock(_mutex_blocks);
    for (auto i = static_cast<std::uint64_t>(start / block_size);
         i <= static_cast<std::uint64_t>((end - 1) / block_size); i++) {
        if (_submitted.size() <= i) {
            _submitted.resize(i + 1, false);
        }
        _submitted[i] = false;
        if (_blockComplete(i, start, end)) {
            const auto first = getBuffer() + i * block_size;
            _submitBlock(i, CryptoBytes(first, first + block_size), target);
            _submitted[i] = true;
        }
    }
}

void CapioCryptoFile::dump() {
    START_LOG(gettid(), "call()");
    if (remoteHome()) {
        return;
    }
    {
        std::lock_guard lock(_state->mutex);
        if (_state->loaded) {
            return;
        }
    }

    const off64_t size  = getFileSize();
    const auto target   = fs_root().real(path());
    const auto n_blocks = cryptoBlockCount(size, _state->config.block_size);

    std::vector<std::uint64_t> missing;
    {
        std::lock_guard lock(_mutex_blocks);
        for (std::uint64_t i = 0; i < n_blocks; i++) {
            if (i + 1 == n_blocks || i >= _submitted.size() || !_submitted[i]) {
                missing.push_back(i);
            }
        }
        _submitted.clear();
    }
    {
        std::lock_guard lock(_state->mutex);
        _state->pending += missing.size();
    }

    for (const auto i : missing) {
        cryptoEncryptionMonitor().submit([this, state = _state, i, size, target] {
            bool cancelled;
            {
                std::lock_guard lock(state->mutex);
                cancelled = state->cancelled;
            }
            try {
                if (cancelled) {
                    state->writer.reset();
                } else {
                    if (!state->writer) {
                        state->writer = std::make_unique<CryptoFileWriter>(target, state->config,
                                                                           state->master);
                    }
                    const CryptoBytes data = _copyBlock(i, size);
                    state->writer->writeBlock(i, data.data(), data.size());
                }
            } catch (const std::exception &exception) {
                state->writer.reset();
                CALF_PRINT_COLOR(CALF_CLI_LEVEL_ERROR, "Could not encrypt block %lu of %s: %s",
                                 static_cast<unsigned long>(i), target.c_str(), exception.what());
            }
            std::lock_guard lock(state->mutex);
            state->pending--;
            state->cv.notify_all();
        });
    }

    cryptoEncryptionMonitor().submit([state = _state, size, target] {
        try {
            if (state->writer) {
                state->writer->finish(size);
            }
        } catch (const std::exception &exception) {
            CALF_PRINT_COLOR(CALF_CLI_LEVEL_ERROR, "Could not write encrypted file %s: %s",
                             target.c_str(), exception.what());
        }
        state->writer.reset();
    });
}