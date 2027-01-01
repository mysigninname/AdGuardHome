#include "archiveinspect.h"

#include <QByteArray>
#include <QCryptographicHash>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QStringList>
#include <QSysInfo>

#include <archive.h>
#include <archive_entry.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

#include <memory>

namespace {
constexpr qint64 maxArchiveSize = 1024LL * 1024 * 1024;
constexpr qint64 maxExpandedSize = 1024LL * 1024 * 1024;
constexpr int maxEntries = 10000;

ArchiveInspection failure(const QString &message)
{
    ArchiveInspection result;
    result.error = message;
    return result;
}

bool safePath(const QByteArray &path)
{
    if (path.isEmpty() || path.size() > 4096 || path.startsWith('/') || path.contains('\\'))
        return false;
    for (char c : path) {
        if (static_cast<unsigned char>(c) < 32 || c == 127)
            return false;
    }
    return !path.split('/').contains(QByteArrayLiteral(".."));
}

quint16 read16(const QByteArray &data, int offset, bool little)
{
    const auto a = static_cast<quint8>(data.at(offset));
    const auto b = static_cast<quint8>(data.at(offset + 1));
    return little ? quint16(a | (b << 8)) : quint16((a << 8) | b);
}

quint32 read32(const QByteArray &data, int offset, bool little)
{
    const quint16 a = read16(data, offset, little);
    const quint16 b = read16(data, offset + 2, little);
    return little ? quint32(a | (quint32(b) << 16)) : quint32((quint32(a) << 16) | b);
}

QString elfArchitecture(const QByteArray &header)
{
    if (header.size() < 52 || header.left(4) != QByteArray("\x7f" "ELF", 4))
        return {};
    const quint8 elfClass = static_cast<quint8>(header.at(4));
    const quint8 endian = static_cast<quint8>(header.at(5));
    const quint8 osAbi = static_cast<quint8>(header.at(7));
    if ((elfClass != 1 && elfClass != 2) || (endian != 1 && endian != 2)
        || header.at(6) != 1 || (osAbi != 0 && osAbi != 3)
        || (elfClass == 2 && header.size() < 64))
        return {};
    const bool little = endian == 1;
    if ((read16(header, 16, little) != 2 && read16(header, 16, little) != 3)
        || read32(header, 20, little) != 1
        || read16(header, elfClass == 1 ? 40 : 52, little) != (elfClass == 1 ? 52 : 64))
        return {};

    switch (read16(header, 18, little)) {
    case 3: return elfClass == 1 && little ? QStringLiteral("i386") : QString();
    case 62: return elfClass == 2 && little ? QStringLiteral("x86_64") : QString();
    case 40: return elfClass == 1 ? QStringLiteral("arm") : QString();
    case 183: return elfClass == 2 ? QStringLiteral("arm64") : QString();
    case 8: return elfClass == 1 ? (little ? QStringLiteral("mipsel") : QStringLiteral("mips"))
                                : (little ? QStringLiteral("mips64el") : QStringLiteral("mips64"));
    case 21: return elfClass == 2 ? (little ? QStringLiteral("ppc64le") : QStringLiteral("ppc64"))
                                  : QString();
    case 22: return elfClass == 2 && !little ? QStringLiteral("s390x") : QString();
    case 243: return elfClass == 2 && little ? QStringLiteral("riscv64") : QString();
    case 258: return elfClass == 2 && little ? QStringLiteral("loong64") : QString();
    default: return {};
    }
}

bool unchanged(const struct stat &before, const struct stat &after)
{
    return before.st_dev == after.st_dev && before.st_ino == after.st_ino
        && before.st_size == after.st_size
        && before.st_mtim.tv_sec == after.st_mtim.tv_sec
        && before.st_mtim.tv_nsec == after.st_mtim.tv_nsec
        && before.st_ctim.tv_sec == after.st_ctim.tv_sec
        && before.st_ctim.tv_nsec == after.st_ctim.tv_nsec;
}

bool hashAndCheckGzip(QFile &file, QByteArray &digest)
{
    struct InflateState {
        z_stream stream{};
        bool initialized = false;
        ~InflateState() { if (initialized) inflateEnd(&stream); }
    } state;

    QCryptographicHash hash(QCryptographicHash::Sha256);
    bool first = true;
    bool gzip = false;
    bool complete = false;
    qint64 expanded = 0;
    while (true) {
        QByteArray input = file.read(32768);
        if (input.isEmpty()) {
            if (file.error() != QFileDevice::NoError)
                return false;
            break;
        }
        hash.addData(input);
        if (first) {
            first = false;
            gzip = input.size() >= 2 && static_cast<quint8>(input.at(0)) == 0x1f
                && static_cast<quint8>(input.at(1)) == 0x8b;
            if (gzip) {
                if (inflateInit2(&state.stream, 15 + 16) != Z_OK)
                    return false;
                state.initialized = true;
            }
        }
        if (!gzip)
            continue;
        if (complete)
            return false;
        state.stream.next_in = reinterpret_cast<Bytef *>(input.data());
        state.stream.avail_in = static_cast<uInt>(input.size());
        while (state.stream.avail_in > 0) {
            unsigned char output[32768];
            const uInt inputBefore = state.stream.avail_in;
            state.stream.next_out = output;
            state.stream.avail_out = sizeof(output);
            const int status = inflate(&state.stream, Z_NO_FLUSH);
            expanded += sizeof(output) - state.stream.avail_out;
            if (expanded > maxExpandedSize)
                return false;
            if (status == Z_STREAM_END) {
                complete = true;
                if (state.stream.avail_in != 0)
                    return false;
                break;
            }
            if (status != Z_OK || (state.stream.avail_in == inputBefore
                                   && state.stream.avail_out == sizeof(output)))
                return false;
        }
    }
    if (gzip && !complete)
        return false;
    digest = hash.result().toHex();
    return file.seek(0);
}
}

ArchiveInspection inspectArchive(const QString &path, ServiceId service, const QString &hostArchitecture)
{
    const QByteArray nativePath = QFile::encodeName(path);
    const int fd = ::open(nativePath.constData(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return failure(QStringLiteral("Cannot open the selected regular file. Symbolic links are not accepted."));
    QFile file;
    if (!file.open(fd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        ::close(fd);
        return failure(QStringLiteral("Cannot read the selected file."));
    }
    return inspectArchiveFile(file, service, hostArchitecture, path);
}

ArchiveInspection inspectArchiveFile(QFile &file, ServiceId service,
                                     const QString &hostArchitecture, const QString &fileName)
{
    const int fd = file.handle();
    struct stat before {};
    if (::fstat(fd, &before) != 0 || !S_ISREG(before.st_mode) || before.st_size <= 0
        || before.st_size > maxArchiveSize)
        return failure(QStringLiteral("Select a regular, nonempty archive no larger than 1 GiB."));

    QByteArray digest;
    if (!hashAndCheckGzip(file, digest))
        return failure(QStringLiteral("The archive could not be read, is damaged, or exceeds inspection limits."));

    using ArchivePtr = std::unique_ptr<struct archive, decltype(&archive_read_free)>;
    ArchivePtr reader(archive_read_new(), &archive_read_free);
    if (!reader || archive_read_support_filter_gzip(reader.get()) != ARCHIVE_OK
        || archive_read_support_format_tar(reader.get()) != ARCHIVE_OK
        || archive_read_open_fd(reader.get(), fd, 32768) != ARCHIVE_OK)
        return failure(QStringLiteral("Cannot open the archive as a supported tar or tar.gz file."));

    const QByteArray executable = service == ServiceId::AdGuardHome
                                      ? QByteArrayLiteral("AdGuardHome") : QByteArrayLiteral("dnscrypt-proxy");
    int entries = 0;
    int matches = 0;
    qint64 expanded = 0;
    QByteArray header;
    struct archive_entry *entry = nullptr;
    int next = ARCHIVE_OK;
    while ((next = archive_read_next_header(reader.get(), &entry)) == ARCHIVE_OK) {
        if (++entries > maxEntries)
            return failure(QStringLiteral("Archive contains too many entries."));
        const char *entryName = archive_entry_pathname(entry);
        const QByteArray name = entryName ? QByteArray(entryName) : QByteArray();
        if (!safePath(name))
            return failure(QStringLiteral("Archive contains an unsafe entry path."));
        const bool candidate = name.split('/').last() == executable;
        if (candidate) {
            if (++matches != 1 || archive_entry_filetype(entry) != AE_IFREG
                || archive_entry_symlink(entry) || archive_entry_hardlink(entry))
                return failure(QStringLiteral("Archive contains an ambiguous or non-regular executable."));
        }
        char buffer[32768];
        la_ssize_t n;
        while ((n = archive_read_data(reader.get(), buffer, sizeof(buffer))) > 0) {
            expanded += n;
            if (expanded > maxExpandedSize)
                return failure(QStringLiteral("Archive expands beyond the 1 GiB inspection limit."));
            if (candidate && header.size() < 64)
                header.append(buffer, qMin<int>(64 - header.size(), static_cast<int>(n)));
        }
        if (n < 0)
            return failure(QStringLiteral("Archive data is damaged or could not be read."));
    }
    if (next != ARCHIVE_EOF)
        return failure(QStringLiteral("Archive is damaged or has an unsupported format."));
    if (matches != 1)
        return failure(QStringLiteral("The selected software's executable was not found in the archive."));

    const QString architecture = elfArchitecture(header);
    if (architecture.isEmpty())
        return failure(QStringLiteral("The executable does not have a supported Linux ELF header."));
    struct stat after {};
    if (::fstat(fd, &after) != 0 || !unchanged(before, after))
        return failure(QStringLiteral("The archive changed during inspection. Select it again."));

    ArchiveInspection result;
    result.ok = true;
    result.architecture = architecture;
    result.hostArchitecture = hostArchitecture;
    result.cpuTypeMatches = architecture == hostArchitecture
        && ((static_cast<quint8>(header.at(5)) == 1) == (QSysInfo::ByteOrder == QSysInfo::LittleEndian));
    result.sha256 = QString::fromLatin1(digest);
    if (service == ServiceId::DnscryptProxy) {
        const auto match = QRegularExpression(
            QStringLiteral("^dnscrypt-proxy-linux_[A-Za-z0-9_]+-([0-9]+\\.[0-9]+\\.[0-9]+(?:[-.][A-Za-z0-9.]+)?)\\.tar(?:\\.gz)?$"))
                               .match(QFileInfo(fileName).fileName());
        if (match.hasMatch())
            result.version = match.captured(1);
    }
    return result;
}
