#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    if (argc != 4 || std::strcmp(argv[1], "-config") != 0
        || std::strcmp(argv[2], "/check/dnscrypt-proxy.toml") != 0
        || std::strcmp(argv[3], "-check") != 0 || ::geteuid() == 0)
        return 1;
    const int fd = ::open(argv[2], O_RDONLY);
    if (fd < 0)
        return 2;
    char config[64]{};
    const ssize_t count = ::read(fd, config, sizeof(config));
    ::close(fd);
    int inheritedFd = -1;
    if (count <= 0 || std::sscanf(config, "valid = 1\nfd = %d", &inheritedFd) != 1)
        return 3;
    if (::fcntl(inheritedFd, F_GETFD) != -1 || errno != EBADF)
        return 8;
    const int writable = ::open("/check/unexpected", O_CREAT | O_WRONLY, 0600);
    if (writable >= 0) {
        ::close(writable);
        return 9;
    }
    if (::socket(AF_INET, SOCK_STREAM, 0) >= 0 || errno != EPERM)
        return 4;
    if (::access("/etc/passwd", F_OK) == 0)
        return 5;
    const int cache = ::open("/check/cache.txt", O_RDONLY);
    if (cache < 0)
        return 6;
    char bytes[6]{};
    const ssize_t size = ::read(cache, bytes, sizeof(bytes));
    ::close(cache);
    return size == 5 && std::memcmp(bytes, "cache", 5) == 0 ? 0 : 7;
}
