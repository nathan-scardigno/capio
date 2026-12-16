#ifndef CAPIO_SERVER_CAPIO_CRYPTO_FILE_HPP
#define CAPIO_SERVER_CAPIO_CRYPTO_FILE_HPP

#include <condition_variable>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include "crypto/crypto_file_io.hpp"
#include "crypto/types.hpp"
#include "storage/capio_file.hpp"

class CryptoMonitor {
    std::mutex _mutex;
    std::condition_variable _cv;
    std::deque<std::function<void()>> _jobs;
    bool _busy = false;
    bool _stop = false;
    std::thread _thread;

    void _run();

  public:
    CryptoMonitor();
    ~CryptoMonitor();

    CryptoMonitor(const CryptoMonitor &)            = delete;
    CryptoMonitor &operator=(const CryptoMonitor &) = delete;

    void submit(std::function<void()> job);
    void waitIdle();
    void stop();
};

CryptoMonitor &cryptoEncryptionMonitor();
CryptoMonitor &cryptoDecryptionMonitor();

CryptoMasterKey cryptoMasterKeyFor(const std::filesystem::path &path);

class CapioCryptoFile final : public CapioFile {
    struct SharedState {
        CryptoConfig config;
        CryptoMasterKey master;
        std::unique_ptr<CryptoFileWriter> writer;
        std::unique_ptr<CryptoFileReader> reader;
        std::mutex mutex;
        std::condition_variable cv;
        std::uint64_t pending    = 0;
        std::uint64_t decrypting = 0;
        bool cancelled           = false;
        bool failed              = false;
        bool loaded              = false;
    };

    std::shared_ptr<SharedState> _state;

    mutable std::mutex _mutex_blocks;
    mutable std::vector<bool> _submitted;

    [[nodiscard]] bool _blockComplete(std::uint64_t index, off64_t offset, off64_t end) const;
    [[nodiscard]] CryptoBytes _copyBlock(std::uint64_t index, off64_t size) const;
    void _submitBlock(std::uint64_t index, CryptoBytes data,
                      const std::filesystem::path &target) const;

  public:
    CapioCryptoFile(off64_t init_size, unsigned int n_close_expected, CryptoConfig config,
                    const CryptoMasterKey &master);
    ~CapioCryptoFile() override;

    void loadEncrypted();
    bool waitLoaded();
    void readFromQueue(SPSCQueue &queue, size_t offset, long int num_bytes) const override;
    void dump() override;
};

#endif