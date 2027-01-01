#include "integrationbackup.h"
#include <QDir>
#include <QFile>
#include <QJsonDocument>

#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace IntegrationBackup {
namespace {
constexpr qsizetype maxBackupSize = 262144;

class ScopedFd
{
public:
    explicit ScopedFd(int fd = -1) : m_fd(fd) {}
    ~ScopedFd() { if (m_fd >= 0) ::close(m_fd); }
    int get() const { return m_fd; }
    void reset(int fd) { if (m_fd >= 0) ::close(m_fd); m_fd = fd; }
    int close() { const int fd = m_fd; m_fd = -1; return ::close(fd); }
    ScopedFd(const ScopedFd &) = delete;
    ScopedFd &operator=(const ScopedFd &) = delete;

private:
    int m_fd;
};

Result directory(const QString &appDataPath, bool create, ScopedFd &result)
{
    if (appDataPath.isEmpty())
        return Result::IoError;
    if (create && !QDir().mkpath(appDataPath))
        return Result::IoError;
    const QByteArray native = QFile::encodeName(appDataPath);
    ScopedFd parent(::open(native.constData(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (parent.get() < 0)
        return errno == ENOENT && !create ? Result::NotFound : Result::IoError;
    if (create) {
        if (::mkdirat(parent.get(), "integration", 0700) == 0) {
            if (::fsync(parent.get()) != 0)
                return Result::IoError;
        } else if (errno != EEXIST) {
            return Result::IoError;
        }
    }
    const int fd = ::openat(parent.get(), "integration", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT && !create ? Result::NotFound : Result::Invalid;
    result.reset(fd);
    struct stat info {};
    if (::fstat(fd, &info) != 0 || !S_ISDIR(info.st_mode)
        || info.st_uid != ::geteuid() || (info.st_mode & 0077) != 0)
        return Result::Invalid;
    return Result::Ok;
}

bool valid(const QJsonObject &object)
{
    if (object.value(QStringLiteral("version")).toInt(-1) != 1
        || !object.value(QStringLiteral("api_url")).isString()
        || object.value(QStringLiteral("api_url")).toString().isEmpty()
        || !object.value(QStringLiteral("endpoint")).isString()
        || object.value(QStringLiteral("endpoint")).toString().isEmpty()
        || !object.value(QStringLiteral("upstream_dns")).isArray())
        return false;
    for (const auto &value : object.value(QStringLiteral("upstream_dns")).toArray()) {
        if (!value.isString())
            return false;
    }
    return true;
}
}

Result save(const QString &appDataPath, const QString &apiUrl, const QString &endpoint,
            const QJsonArray &upstreams)
{
    const QJsonObject backup{{QStringLiteral("version"), 1},
                             {QStringLiteral("api_url"), apiUrl},
                             {QStringLiteral("endpoint"), endpoint},
                             {QStringLiteral("upstream_dns"), upstreams}};
    if (!valid(backup))
        return Result::Invalid;
    const QByteArray bytes = QJsonDocument(backup).toJson(QJsonDocument::Compact);
    if (bytes.size() > maxBackupSize)
        return Result::Invalid;
    ScopedFd dir;
    const Result result = directory(appDataPath, true, dir);
    if (result != Result::Ok)
        return result;
    const int fd = ::openat(dir.get(), "upstreams.json",
                            O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return errno == EEXIST ? Result::AlreadyExists : Result::IoError;
    ScopedFd file(fd);
    struct stat info {};
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != ::geteuid()
        || (info.st_mode & 0077) != 0)
        return Result::IoError;
    qsizetype written = 0;
    while (written < bytes.size()) {
        const ssize_t count = ::write(fd, bytes.constData() + written, bytes.size() - written);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return Result::IoError;
        written += count;
    }
    return ::fsync(fd) == 0 && file.close() == 0 && ::fsync(dir.get()) == 0
               ? Result::Ok : Result::IoError;
}

Result load(const QString &appDataPath, QJsonObject *backup)
{
    if (!backup)
        return Result::Invalid;
    ScopedFd dir;
    const Result result = directory(appDataPath, false, dir);
    if (result != Result::Ok)
        return result;
    const int fd = ::openat(dir.get(), "upstreams.json", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return errno == ENOENT ? Result::NotFound : Result::IoError;
    QFile file;
    if (!file.open(fd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        ::close(fd);
        return Result::IoError;
    }
    struct stat info {};
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != ::geteuid()
        || (info.st_mode & 0077) != 0 || info.st_size < 0 || info.st_size > maxBackupSize)
        return Result::Invalid;
    const QByteArray data = file.read(maxBackupSize + 1);
    if (file.error() != QFileDevice::NoError || data.size() > maxBackupSize)
        return Result::IoError;
    QJsonParseError error;
    const QJsonDocument document = QJsonDocument::fromJson(data, &error);
    if (error.error != QJsonParseError::NoError || !document.isObject() || !valid(document.object()))
        return Result::Invalid;
    *backup = document.object();
    return Result::Ok;
}

Result remove(const QString &appDataPath)
{
    ScopedFd dir;
    const Result result = directory(appDataPath, false, dir);
    if (result != Result::Ok)
        return result;
    if (::unlinkat(dir.get(), "upstreams.json", 0) != 0 || ::fsync(dir.get()) != 0)
        return Result::IoError;
    return Result::Ok;
}
}
