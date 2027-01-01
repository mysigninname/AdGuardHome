#include "configdraftio.h"

#include <QFile>
#include <QStringDecoder>

#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace ConfigDraftIO {
Result read(const QString &path, QString *contents)
{
    if (path.isEmpty() || path.contains(QChar::Null) || !contents)
        return Result::InvalidFile;
    const QByteArray encodedPath = QFile::encodeName(path);
    const int fd = ::open(encodedPath.constData(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return Result::InvalidFile;
    struct stat info;
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)) {
        ::close(fd);
        return Result::InvalidFile;
    }

    QByteArray bytes;
    char buffer[8192];
    Result result = Result::Ok;
    while (true) {
        const ssize_t count = ::read(fd, buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EINTR)
                continue;
            result = Result::IoError;
            break;
        }
        if (count == 0)
            break;
        if (bytes.size() + count > maxBytes) {
            result = Result::TooLarge;
            break;
        }
        bytes.append(buffer, count);
    }
    if (::close(fd) != 0 && result == Result::Ok)
        result = Result::IoError;
    if (result != Result::Ok)
        return result;

    QStringDecoder decoder(QStringDecoder::Utf8);
    const QString decoded = decoder.decode(bytes);
    if (decoder.hasError() || decoded.contains(QChar::Null))
        return Result::InvalidEncoding;
    *contents = decoded;
    return Result::Ok;
}

Result writeNew(const QString &path, const QString &contents)
{
    if (path.isEmpty() || path.contains(QChar::Null))
        return Result::IoError;
    const QByteArray bytes = contents.toUtf8();
    if (bytes.size() > maxBytes)
        return Result::TooLarge;
    const QByteArray encodedPath = QFile::encodeName(path);
    const int fd = ::open(encodedPath.constData(),
                          O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return errno == EEXIST ? Result::AlreadyExists : Result::IoError;

    struct stat info;
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)
        || info.st_uid != ::geteuid() || (info.st_mode & 0077) != 0) {
        ::close(fd);
        return Result::IncompleteWrite;
    }

    qsizetype written = 0;
    bool ok = true;
    while (written < bytes.size()) {
        const ssize_t count = ::write(fd, bytes.constData() + written, bytes.size() - written);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0) {
            ok = false;
            break;
        }
        written += count;
    }
    if (ok && ::fsync(fd) != 0)
        ok = false;
    if (::close(fd) != 0)
        ok = false;
    return ok ? Result::Ok : Result::IncompleteWrite;
}
}
