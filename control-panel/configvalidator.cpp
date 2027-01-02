#include "configvalidator.h"
#include "configcheckfilter.h"

#include <QSet>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <grp.h>
#include <linux/memfd.h>
#include <limits>
#include <pwd.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <vector>

namespace {
class Snapshots
{
public:
    ~Snapshots() { for (int fd : m_fds) ::close(fd); }

    int create(const QByteArray &contents)
    {
#ifdef SYS_memfd_create
        const int fd = static_cast<int>(::syscall(SYS_memfd_create, "dns-control-check",
                                                  MFD_CLOEXEC | MFD_ALLOW_SEALING));
        if (fd < 0)
            return -1;
        if (fd < 3) {
            ::close(fd);
            return -1;
        }
        m_fds.push_back(fd);
        qsizetype written = 0;
        while (written < contents.size()) {
            const ssize_t count = ::write(fd, contents.constData() + written, contents.size() - written);
            if (count < 0 && errno == EINTR)
                continue;
            if (count <= 0)
                return -1;
            written += count;
        }
        return seal(fd) ? fd : -1;
#else
        Q_UNUSED(contents);
        return -1;
#endif
    }

    int filter()
    {
#ifdef SYS_memfd_create
        const int fd = static_cast<int>(::syscall(SYS_memfd_create, "dns-control-filter",
                                                  MFD_CLOEXEC | MFD_ALLOW_SEALING));
        if (fd < 0)
            return -1;
        if (fd < 3) {
            ::close(fd);
            return -1;
        }
        m_fds.push_back(fd);
        return ConfigCheckFilter::writeTo(fd) && seal(fd) ? fd : -1;
#else
        return -1;
#endif
    }

    const std::vector<int> &fds() const { return m_fds; }

private:
    static bool seal(int fd)
    {
        return ::fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) == 0
            && ::lseek(fd, 0, SEEK_SET) == 0;
    }
    std::vector<int> m_fds;
};

bool secureRootPath(const char *path, bool directory)
{
    struct stat info {};
    return ::lstat(path, &info) == 0 && (directory ? S_ISDIR(info.st_mode) : S_ISREG(info.st_mode))
        && info.st_uid == 0 && (info.st_mode & 0022) == 0
        && (directory || ((info.st_mode & 0111) != 0 && (info.st_mode & 06000) == 0));
}

bool validName(const QString &name)
{
    if (name.isEmpty() || name.size() > 200 || name == QLatin1String(".") || name == QLatin1String(".."))
        return false;
    for (QChar c : name) {
        if (!((c >= QLatin1Char('a') && c <= QLatin1Char('z'))
              || (c >= QLatin1Char('A') && c <= QLatin1Char('Z'))
              || (c >= QLatin1Char('0') && c <= QLatin1Char('9'))
              || c == QLatin1Char('-') || c == QLatin1Char('_') || c == QLatin1Char('.')))
            return false;
    }
    return true;
}

bool addSystemLibrary(std::vector<QByteArray> &args, const char *path)
{
    struct stat info {};
    if (::lstat(path, &info) != 0)
        return errno == ENOENT;
    if (S_ISDIR(info.st_mode)) {
        args.emplace_back("--ro-bind");
        args.emplace_back(path);
        args.emplace_back(path);
        return true;
    }
    if (!S_ISLNK(info.st_mode))
        return false;
    char target[4096];
    const ssize_t size = ::readlink(path, target, sizeof(target));
    if (size <= 0 || static_cast<size_t>(size) >= sizeof(target))
        return false;
    args.emplace_back("--symlink");
    args.emplace_back(target, size);
    args.emplace_back(path);
    return true;
}

bool limitResources()
{
    const rlim_t addressSpace = sizeof(rlim_t) >= 8
        ? static_cast<rlim_t>(4ULL * 1024 * 1024 * 1024)
        : static_cast<rlim_t>(2ULL * 1024 * 1024 * 1024);
    const rlimit address{addressSpace, addressSpace};
    const rlimit cpu{20, 20};
    const rlimit processes{64, 64};
    const rlimit core{0, 0};
    return ::setrlimit(RLIMIT_AS, &address) == 0
        && ::setrlimit(RLIMIT_CPU, &cpu) == 0
        && ::setrlimit(RLIMIT_NPROC, &processes) == 0
        && ::setrlimit(RLIMIT_CORE, &core) == 0;
}

bool closeUnexpectedOnExec()
{
#if defined(SYS_close_range)
    constexpr unsigned int closeRangeCloexec = 1U << 2;
    if (::syscall(SYS_close_range, 3U, std::numeric_limits<unsigned int>::max(),
                  closeRangeCloexec) == 0)
        return true;
#endif
    rlimit limit {};
    if (::getrlimit(RLIMIT_NOFILE, &limit) != 0 || limit.rlim_cur == RLIM_INFINITY
        || limit.rlim_cur > static_cast<rlim_t>(std::numeric_limits<int>::max()))
        return false;
    for (rlim_t fd = 3; fd < limit.rlim_cur; ++fd) {
        const int flags = ::fcntl(static_cast<int>(fd), F_GETFD);
        if (flags >= 0 && ::fcntl(static_cast<int>(fd), F_SETFD, flags | FD_CLOEXEC) != 0)
            return false;
        if (flags < 0 && errno != EBADF)
            return false;
    }
    return true;
}

void addFile(std::vector<QByteArray> &args, int fd, const QByteArray &path, bool executable)
{
    args.emplace_back("--perms");
    args.emplace_back(executable ? "0555" : "0444");
    args.emplace_back("--ro-bind-data");
    args.push_back(QByteArray::number(fd));
    args.push_back(path);
}
}

bool ConfigValidator::check(const QByteArray &executable, const QByteArray &config,
                            const QList<InputFile> &files)
{
    if (executable.isEmpty() || executable.size() > 256LL * 1024 * 1024
        || config.isEmpty() || config.size() > 1024 * 1024 || files.size() > 32
        || !secureRootPath("/", true) || !secureRootPath("/usr", true) || !secureRootPath("/usr/bin", true)
        || !secureRootPath("/usr/bin/bwrap", false))
        return false;
    QSet<QString> names{QStringLiteral("dnscrypt-proxy"), QStringLiteral("dnscrypt-proxy.toml")};
    qint64 total = 0;
    for (const auto &file : files) {
        total += file.second.size();
        if (!validName(file.first) || names.contains(file.first)
            || file.second.size() > 8 * 1024 * 1024 || total > 32 * 1024 * 1024)
            return false;
        names.insert(file.first);
    }
    uid_t uid = ::geteuid();
    gid_t gid = ::getegid();
    if (uid == 0) {
        const passwd *nobody = ::getpwnam("nobody");
        if (!nobody || nobody->pw_uid == 0 || nobody->pw_gid == 0)
            return false;
        uid = nobody->pw_uid;
        gid = nobody->pw_gid;
    }
    Snapshots snapshots;
    const int binaryFd = snapshots.create(executable);
    const int configFd = snapshots.create(config);
    const int filterFd = snapshots.filter();
    if (binaryFd < 0 || configFd < 0 || filterFd < 0)
        return false;
    std::vector<QByteArray> args{
        "/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session",
        "--clearenv", "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "HOME", "/nonexistent",
        "--ro-bind", "/usr", "/usr"
    };
    if (!addSystemLibrary(args, "/lib") || !addSystemLibrary(args, "/lib64"))
        return false;
    args.insert(args.end(), {"--dir", "/etc", "--proc", "/proc", "--dir", "/check"});
    addFile(args, binaryFd, "/check/dnscrypt-proxy", true);
    addFile(args, configFd, "/check/dnscrypt-proxy.toml", false);
    for (const auto &file : files) {
        const int fd = snapshots.create(file.second);
        if (fd < 0)
            return false;
        addFile(args, fd, QByteArray("/check/") + file.first.toLatin1(), false);
    }
    args.insert(args.end(), {"--remount-ro", "/", "--remount-ro", "/proc",
                             "--seccomp", QByteArray::number(filterFd), "--chdir", "/check",
                             "--", "/check/dnscrypt-proxy", "-config",
                             "/check/dnscrypt-proxy.toml", "-check"});
    std::vector<char *> argv;
    argv.reserve(args.size() + 1);
    for (auto &arg : args)
        argv.push_back(arg.data());
    argv.push_back(nullptr);
    const pid_t pid = ::fork();
    if (pid < 0)
        return false;
    if (pid == 0) {
        if (::prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || ::getppid() == 1)
            _exit(125);
        const int nullFd = ::open("/dev/null", O_RDWR | O_CLOEXEC);
        if (nullFd < 0 || ::dup2(nullFd, STDIN_FILENO) < 0
            || ::dup2(nullFd, STDOUT_FILENO) < 0 || ::dup2(nullFd, STDERR_FILENO) < 0
            || !closeUnexpectedOnExec() || !limitResources())
            _exit(125);
        if (::geteuid() == 0 && (::setgroups(0, nullptr) != 0
            || ::setresgid(gid, gid, gid) != 0 || ::setresuid(uid, uid, uid) != 0))
            _exit(125);
        if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
            _exit(125);
        for (int fd : snapshots.fds()) {
            if (::fcntl(fd, F_SETFD, 0) != 0)
                _exit(125);
        }
        char *const env[] = {nullptr};
        ::execve("/usr/bin/bwrap", argv.data(), env);
        _exit(125);
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    int status = 0;
    while (true) {
        const pid_t result = ::waitpid(pid, &status, WNOHANG);
        if (result == pid)
            return WIFEXITED(status) && WEXITSTATUS(status) == 0;
        if (result < 0 && errno != EINTR)
            return false;
        if (std::chrono::steady_clock::now() >= deadline) {
            ::kill(pid, SIGKILL);
            while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
            return false;
        }
        const timespec delay{0, 50000000};
        ::nanosleep(&delay, nullptr);
    }
}
