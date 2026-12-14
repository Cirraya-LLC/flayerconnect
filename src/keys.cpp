#include "keys.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <stdexcept>
#include <system_error>

namespace flayer {
namespace {
struct File {
    int fd;
    ~File() {
        if (fd >= 0)
            ::close(fd);
    }
};
} // namespace

std::string key_id(std::span<const unsigned char> key) {
    std::array<unsigned char, 16> fingerprint{};
    crypto_generichash(fingerprint.data(), fingerprint.size(), key.data(), key.size(), nullptr, 0);
    std::array<char, 33> hex{};
    sodium_bin2hex(hex.data(), hex.size(), fingerprint.data(), fingerprint.size());
    return hex.data();
}

void create_private_file(const std::filesystem::path& path, std::span<const unsigned char> key) {
    File file{::open(path.c_str(), O_WRONLY | O_CLOEXEC | O_CREAT | O_EXCL, 0600)};
    if (file.fd < 0)
        throw std::system_error(errno, std::generic_category(), "create key");
    if (::write(file.fd, key.data(), key.size()) != static_cast<ssize_t>(key.size()) ||
        ::fsync(file.fd) != 0) {
        ::unlink(path.c_str());
        throw std::runtime_error("could not write the entire key");
    }
}
void read_key(const std::filesystem::path& path, std::span<unsigned char> key) {
    File file{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    struct stat st{};
    if (file.fd < 0 || ::fstat(file.fd, &st) != 0 || !S_ISREG(st.st_mode) || (st.st_mode & 0077) ||
        st.st_size != static_cast<off_t>(key.size()))
        throw std::runtime_error("expected a private " + std::to_string(key.size()) +
                                 "-byte key file (mode 0600)");
    if (::read(file.fd, key.data(), key.size()) != static_cast<ssize_t>(key.size()))
        throw std::runtime_error("cannot read key");
}
} // namespace flayer
