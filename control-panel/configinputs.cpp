#include "configinputs.h"

#include <QFile>
#include <QSet>

#include <toml++/toml.hpp>

#include <cerrno>
#include <fcntl.h>
#include <optional>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

namespace {
bool validName(const QByteArray &name)
{
    if (name.isEmpty() || name.size() > 190 || name == "." || name == "..")
        return false;
    for (char c : name) {
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
              || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'))
            return false;
    }
    return name != "dnscrypt-proxy" && name != "dnscrypt-proxy.toml";
}

bool sameFile(const struct stat &a, const struct stat &b)
{
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_mode == b.st_mode
        && a.st_uid == b.st_uid && a.st_gid == b.st_gid && a.st_nlink == b.st_nlink
        && a.st_size == b.st_size && a.st_mtim.tv_sec == b.st_mtim.tv_sec
        && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec && a.st_ctim.tv_sec == b.st_ctim.tv_sec
        && a.st_ctim.tv_nsec == b.st_ctim.tv_nsec;
}

bool readInput(int directory, const QByteArray &name, QByteArray &contents)
{
    const int fd = ::openat(directory, name.constData(),
                            O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return false;
    QFile file;
    if (!file.open(fd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        ::close(fd);
        return false;
    }
    struct stat before {}, after {}, current {};
    if (::fstat(fd, &before) != 0 || !S_ISREG(before.st_mode) || before.st_uid != ::geteuid()
        || before.st_nlink != 1 || (before.st_mode & 0022) != 0 || (before.st_mode & 0004) == 0
        || before.st_size <= 0 || before.st_size > 8 * 1024 * 1024)
        return false;
    errno = 0;
    if (::fgetxattr(fd, "system.posix_acl_access", nullptr, 0) >= 0
        || (errno != ENODATA && errno != ENOTSUP))
        return false;
    contents = file.read(before.st_size + 1);
    return file.error() == QFileDevice::NoError && contents.size() == before.st_size
        && ::fstat(fd, &after) == 0 && sameFile(before, after)
        && ::fstatat(directory, name.constData(), &current, AT_SYMLINK_NOFOLLOW) == 0
        && sameFile(after, current);
}
}

bool ConfigInputs::snapshot(const QByteArray &config, const QString &directory,
                            QList<ConfigValidator::InputFile> *files)
{
    if (!files || config.isEmpty() || config.size() > 1024 * 1024)
        return false;
    toml::table document;
    try {
        document = toml::parse(std::string_view(config.constData(), config.size()));
    } catch (const toml::parse_error &) {
        return false;
    }
    QList<QByteArray> names;
    QSet<QByteArray> unique;
    if (const auto *sourcesNode = document.get("sources")) {
        const auto *sources = sourcesNode->as_table();
        if (!sources)
            return false;
        for (const auto &[key, source] : *sources) {
            Q_UNUSED(key);
            const auto *table = source.as_table();
            const auto *cache = table ? table->get("cache_file") : nullptr;
            const auto value = cache ? cache->value<std::string>() : std::nullopt;
            if (!value)
                return false;
            const QByteArray name(value->data(), static_cast<qsizetype>(value->size()));
            const QByteArray signature = name + ".minisig2";
            if (!validName(name) || !validName(signature)
                || unique.contains(name) || unique.contains(signature) || names.size() > 30)
                return false;
            unique.insert(name);
            unique.insert(signature);
            names.append(name);
            names.append(signature);
        }
    }
    const int dir = ::open(QFile::encodeName(directory).constData(),
                           O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dir < 0)
        return false;
    QList<ConfigValidator::InputFile> result;
    qint64 total = 0;
    bool ok = true;
    for (const auto &name : names) {
        QByteArray contents;
        if (!readInput(dir, name, contents) || (total += contents.size()) > 32 * 1024 * 1024) {
            ok = false;
            break;
        }
        result.append({QString::fromLatin1(name), contents});
    }
    if (::close(dir) != 0)
        ok = false;
    if (ok)
        *files = result;
    return ok;
}
