#include "configtransaction.h"

#include <QCryptographicHash>
#include <QFile>
#include <QScopeGuard>

#include <cerrno>
#include <fcntl.h>
#include <linux/fs.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>

namespace {
constexpr const char *configName = "dnscrypt-proxy.toml";
constexpr const char *backupName = "dnscrypt-proxy.toml.control-panel.backup";
constexpr const char *pendingName = ".dns-control-panel-config.pending";
constexpr qsizetype maxSize = 1024 * 1024;

struct Snapshot {
    QByteArray bytes;
    struct stat info {};
};

bool validDigest(const QByteArray &digest)
{
    if (digest.size() != 64)
        return false;
    for (char c : digest) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    }
    return true;
}

QByteArray digest(const QByteArray &bytes)
{
    return QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex();
}

bool sameIdentity(const struct stat &a, const struct stat &b)
{
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

bool unchanged(const struct stat &a, const struct stat &b)
{
    return sameIdentity(a, b) && a.st_mode == b.st_mode && a.st_uid == b.st_uid
        && a.st_gid == b.st_gid && a.st_nlink == b.st_nlink && a.st_size == b.st_size
        && a.st_mtim.tv_sec == b.st_mtim.tv_sec && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec
        && a.st_ctim.tv_sec == b.st_ctim.tv_sec && a.st_ctim.tv_nsec == b.st_ctim.tv_nsec;
}

bool safeFile(int fd, struct stat &info)
{
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != ::geteuid()
        || info.st_gid != ::getegid() || info.st_nlink != 1
        || (info.st_mode & 07777) != 0600 || info.st_size <= 0 || info.st_size > maxSize)
        return false;
    errno = 0;
    const ssize_t attributes = ::flistxattr(fd, nullptr, 0);
    return attributes == 0 || (attributes < 0 && errno == ENOTSUP);
}

bool readAt(int directory, const char *name, Snapshot &snapshot)
{
    const int fd = ::openat(directory, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return false;
    const auto closeFd = qScopeGuard([fd] { ::close(fd); });
    struct stat before {}, after {}, current {};
    if (!safeFile(fd, before))
        return false;
    QByteArray bytes;
    char buffer[8192];
    while (true) {
        const ssize_t n = ::read(fd, buffer, sizeof(buffer));
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 || bytes.size() + n > maxSize)
            return false;
        if (n == 0)
            break;
        bytes.append(buffer, n);
    }
    if (bytes.size() != before.st_size || !safeFile(fd, after)
        || !unchanged(before, after)
        || ::fstatat(directory, name, &current, AT_SYMLINK_NOFOLLOW) != 0
        || !unchanged(after, current))
        return false;
    snapshot = {bytes, after};
    return true;
}

bool matchesAt(int directory, const char *name, const Snapshot &expected)
{
    Snapshot current;
    return readAt(directory, name, current) && sameIdentity(current.info, expected.info)
        && current.bytes == expected.bytes;
}

bool absentAt(int directory, const char *name)
{
    struct stat info {};
    return ::fstatat(directory, name, &info, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT;
}

bool writeNew(int directory, const char *name, const QByteArray &bytes, Snapshot &snapshot)
{
    const int fd = ::openat(directory, name,
                            O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return false;
    const auto closeFd = qScopeGuard([fd] { ::close(fd); });
    qsizetype written = 0;
    while (written < bytes.size()) {
        const ssize_t n = ::write(fd, bytes.constData() + written, bytes.size() - written);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        written += n;
    }
    struct stat info {};
    if (::fchmod(fd, 0600) != 0 || ::fsync(fd) != 0 || !safeFile(fd, info))
        return false;
    snapshot = {bytes, info};
    return true;
}

bool exchange(int directory, const char *a, const char *b)
{
#ifdef SYS_renameat2
    return ::syscall(SYS_renameat2, directory, a, directory, b, RENAME_EXCHANGE) == 0;
#else
    Q_UNUSED(directory);
    Q_UNUSED(a);
    Q_UNUSED(b);
    return false;
#endif
}

int openDirectory(const QString &directory)
{
    const int fd = ::open(QFile::encodeName(directory).constData(),
                          O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    struct stat info {};
    if (::fstat(fd, &info) != 0 || !S_ISDIR(info.st_mode) || info.st_uid != ::geteuid()
        || (info.st_mode & 0022) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}
}

ConfigTransaction::Result ConfigTransaction::apply(const QString &directory,
                                                   const QByteArray &expectedCurrent,
                                                   const QByteArray &replacement)
{
    if (!validDigest(expectedCurrent) || replacement.isEmpty() || replacement.size() > maxSize)
        return Result::Unsafe;
    const int dir = openDirectory(directory);
    if (dir < 0)
        return Result::Unsafe;
    const auto closeDir = qScopeGuard([dir] { ::close(dir); });
    Snapshot original;
    if (!readAt(dir, configName, original))
        return Result::Unsafe;
    if (digest(original.bytes) != expectedCurrent)
        return Result::Stale;
    if (!absentAt(dir, pendingName))
        return Result::RecoveryRequired;
    Snapshot backup;
    if (absentAt(dir, backupName)) {
        if (!writeNew(dir, backupName, original.bytes, backup) || ::fsync(dir) != 0)
            return Result::RecoveryRequired;
    } else if (!readAt(dir, backupName, backup) || backup.bytes != original.bytes) {
        return Result::BackupConflict;
    }
    Snapshot staged;
    if (!writeNew(dir, pendingName, replacement, staged))
        return Result::RecoveryRequired;
    if (::fsync(dir) != 0 || !matchesAt(dir, configName, original)
        || !matchesAt(dir, backupName, backup) || !matchesAt(dir, pendingName, staged))
        return Result::RecoveryRequired;
    if (!exchange(dir, configName, pendingName))
        return matchesAt(dir, pendingName, staged) && ::unlinkat(dir, pendingName, 0) == 0
                && ::fsync(dir) == 0
            ? Result::IoError : Result::RecoveryRequired;
    if (!matchesAt(dir, configName, staged) || !matchesAt(dir, pendingName, original)
        || !matchesAt(dir, backupName, backup))
        return Result::RecoveryRequired;
    if (::fsync(dir) != 0 || !matchesAt(dir, pendingName, original)
        || ::unlinkat(dir, pendingName, 0) != 0 || ::fsync(dir) != 0)
        return Result::RecoveryRequired;
    if (!matchesAt(dir, configName, staged) || !matchesAt(dir, backupName, backup))
        return Result::RecoveryRequired;
    return Result::Ok;
}

ConfigTransaction::Result ConfigTransaction::restore(const QString &directory,
                                                     const QByteArray &expectedCurrent,
                                                     const QByteArray &expectedBackup)
{
    if (!validDigest(expectedCurrent) || !validDigest(expectedBackup))
        return Result::Unsafe;
    const int dir = openDirectory(directory);
    if (dir < 0)
        return Result::Unsafe;
    const auto closeDir = qScopeGuard([dir] { ::close(dir); });
    Snapshot original, backup;
    if (!readAt(dir, configName, original) || !readAt(dir, backupName, backup))
        return Result::Unsafe;
    if (digest(original.bytes) != expectedCurrent || digest(backup.bytes) != expectedBackup)
        return Result::Stale;
    if (!absentAt(dir, pendingName))
        return Result::RecoveryRequired;
    if (!matchesAt(dir, configName, original) || !matchesAt(dir, backupName, backup))
        return Result::Stale;
    if (!exchange(dir, configName, backupName))
        return Result::IoError;
    if (!matchesAt(dir, configName, backup) || !matchesAt(dir, backupName, original)
        || ::fsync(dir) != 0 || !matchesAt(dir, configName, backup)
        || !matchesAt(dir, backupName, original))
        return Result::RecoveryRequired;
    return Result::Ok;
}
