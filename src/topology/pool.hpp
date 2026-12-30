#pragma once

#include "config/config.hpp"

#include <atomic>
#include <future>

namespace flayer {
struct PoolUpdate {
    std::shared_ptr<const Mesh> mesh;
    std::string envelope;
};
std::shared_ptr<const Mesh> load_pool(const Config& cfg);
bool pool_https_supported();
int pool_command(int argc, char** argv);
class PoolDownload {
public:
    ~PoolDownload();
    void start(const Config&);
    bool pending() const { return fetch_.valid(); }
    bool ready() const;
    PoolUpdate finish() { return fetch_.get(); }

private:
    std::atomic<bool> stop_{};
    std::future<PoolUpdate> fetch_;
};
void store_pool(const Config&, const PoolUpdate&);
} // namespace flayer
