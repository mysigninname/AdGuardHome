#include "signatureverify.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QTemporaryFile>
#include <QStringDecoder>

#include <archive.h>
#include <archive_entry.h>
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <memory>

QString archiveSha256(const QString &archivePath)
{
    QFile file(archivePath);
    if (!file.open(QIODevice::ReadOnly))
        return {};
    QCryptographicHash hash(QCryptographicHash::Sha256);
    if (!hash.addData(&file) || file.error() != QFileDevice::NoError)
        return {};
    return QString::fromLatin1(hash.result().toHex());
}

QString minisignExecutable()
{
    const QString appDir = qEnvironmentVariable("APPDIR");
    if (!appDir.isEmpty()) {
        const QString bundled = QDir(appDir).filePath(QStringLiteral("bin/minisign"));
        if (QFileInfo(bundled).isExecutable())
            return bundled;
    }
    return QStringLiteral("/usr/bin/minisign");
}

namespace {
// Published in the dnscrypt-proxy installation guide as the previous release key.
const QString dnscryptReleaseKey =
    QStringLiteral("RWTk1xXqcTODeYttYMCMLo0YJHaFEHn7a3akqHlb/7QvIQXHVPxKbjB5");
constexpr qint64 maxArchiveSize = 1024LL * 1024 * 1024;
constexpr qint64 maxSignatureSize = 65536;

bool openUnlinked(QTemporaryFile &file)
{
    if (!file.open() || ::unlink(QFile::encodeName(file.fileName()).constData()) != 0)
        return false;
    file.setAutoRemove(false);
    return true;
}

bool snapshotFile(const QString &path, QTemporaryFile &snapshot, qint64 sizeLimit,
                  const QString &expectedSha256)
{
    const QByteArray nativePath = QFile::encodeName(path);
    const int fd = ::open(nativePath.constData(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return false;
    QFile source;
    if (!source.open(fd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        ::close(fd);
        return false;
    }
    struct stat before {};
    if (::fstat(fd, &before) != 0 || !S_ISREG(before.st_mode)
        || before.st_size <= 0 || before.st_size > sizeLimit)
        return false;
    if (!openUnlinked(snapshot))
        return false;

    QCryptographicHash hash(QCryptographicHash::Sha256);
    qint64 copied = 0;
    while (true) {
        const QByteArray chunk = source.read(32768);
        if (chunk.isEmpty()) {
            if (source.error() != QFileDevice::NoError)
                return false;
            break;
        }
        copied += chunk.size();
        if (copied > sizeLimit || snapshot.write(chunk) != chunk.size())
            return false;
        hash.addData(chunk);
    }
    struct stat after {};
    if (::fstat(fd, &after) != 0 || copied != before.st_size || after.st_size != before.st_size
        || after.st_mtim.tv_sec != before.st_mtim.tv_sec
        || after.st_mtim.tv_nsec != before.st_mtim.tv_nsec
        || after.st_ctim.tv_sec != before.st_ctim.tv_sec
        || after.st_ctim.tv_nsec != before.st_ctim.tv_nsec || !snapshot.flush())
        return false;
    return expectedSha256.isEmpty()
        || QString::fromLatin1(hash.result().toHex()) == expectedSha256;
}

QString descriptorPath(const QFileDevice &file)
{
    return QStringLiteral("/proc/%1/fd/%2").arg(QCoreApplication::applicationPid()).arg(file.handle());
}

bool readAdguardEntries(QTemporaryFile &archiveSnapshot, QTemporaryFile &binary,
                        QTemporaryFile &signature, bool &signatureFound)
{
    if (!archiveSnapshot.seek(0) || !openUnlinked(binary) || !openUnlinked(signature))
        return false;
    using ArchivePtr = std::unique_ptr<struct archive, decltype(&archive_read_free)>;
    ArchivePtr reader(archive_read_new(), &archive_read_free);
    if (!reader || archive_read_support_filter_gzip(reader.get()) != ARCHIVE_OK
        || archive_read_support_format_tar(reader.get()) != ARCHIVE_OK
        || archive_read_open_fd(reader.get(), archiveSnapshot.handle(), 32768) != ARCHIVE_OK)
        return false;

    QByteArray binaryPath;
    QByteArray signaturePath;
    int binaries = 0;
    int signatures = 0;
    int entries = 0;
    struct archive_entry *entry = nullptr;
    int next;
    while ((next = archive_read_next_header(reader.get(), &entry)) == ARCHIVE_OK) {
        if (++entries > 10000)
            return false;
        const char *entryName = archive_entry_pathname(entry);
        const QByteArray name = entryName ? QByteArray(entryName) : QByteArray();
        const QByteArray base = name.split('/').last();
        const bool isBinary = base == QByteArrayLiteral("AdGuardHome");
        const bool isSignature = base == QByteArrayLiteral("AdGuardHome.sig");
        if (!isBinary && !isSignature) {
            if (archive_read_data_skip(reader.get()) != ARCHIVE_OK)
                return false;
            continue;
        }
        if (archive_entry_filetype(entry) != AE_IFREG
            || archive_entry_symlink(entry) || archive_entry_hardlink(entry))
            return false;
        if (isBinary) {
            if (++binaries != 1)
                return false;
            binaryPath = name;
        } else {
            if (++signatures != 1)
                return false;
            signaturePath = name;
        }
        QTemporaryFile &target = isBinary ? binary : signature;
        const qint64 limit = isBinary ? maxArchiveSize : maxSignatureSize;
        qint64 total = 0;
        char buffer[32768];
        la_ssize_t n;
        while ((n = archive_read_data(reader.get(), buffer, sizeof(buffer))) > 0) {
            total += n;
            if (total > limit || target.write(buffer, n) != n)
                return false;
        }
        if (n < 0 || total == 0 || !target.flush())
            return false;
    }
    if (next != ARCHIVE_EOF || binaries != 1)
        return false;
    signatureFound = signatures == 1;
    return !signatureFound || signaturePath == binaryPath + QByteArrayLiteral(".sig");
}

bool writeAdguardKeyring(QTemporaryFile &keyring)
{
    QFile key(QStringLiteral(":/dns-control-panel/adguard-release-key.asc"));
    if (!key.open(QIODevice::ReadOnly))
        return false;
    bool inBody = false;
    QByteArray encoded;
    while (!key.atEnd()) {
        const QByteArray line = key.readLine().trimmed();
        if (!inBody) {
            if (line.isEmpty())
                inBody = true;
        } else if (line.startsWith('=') || line.startsWith('-')) {
            break;
        } else {
            encoded.append(line);
        }
    }
    const QByteArray decoded = QByteArray::fromBase64(encoded, QByteArray::AbortOnBase64DecodingErrors);
    return !decoded.isEmpty() && openUnlinked(keyring)
        && keyring.write(decoded) == decoded.size() && keyring.flush();
}

SignatureStatus runVerifier(const QString &path, const QStringList &arguments)
{
    QProcess verifier;
    verifier.setStandardInputFile(QProcess::nullDevice());
    verifier.setStandardOutputFile(QProcess::nullDevice());
    verifier.setStandardErrorFile(QProcess::nullDevice());
    verifier.start(path, arguments);
    if (!verifier.waitForStarted(5000))
        return SignatureStatus::Error;
    if (!verifier.waitForFinished(60000)) {
        verifier.kill();
        verifier.waitForFinished();
        return SignatureStatus::Error;
    }
    if (verifier.exitStatus() != QProcess::NormalExit)
        return SignatureStatus::Error;
    return verifier.exitCode() == 0 ? SignatureStatus::Verified : SignatureStatus::Failed;
}
}

bool snapshotInspectedArchive(const QString &path, const QString &expectedSha256,
                              QTemporaryFile &snapshot)
{
    return expectedSha256.size() == 64
        && snapshotFile(path, snapshot, maxArchiveSize, expectedSha256);
}

bool readDnscryptSample(const QString &archivePath, const QString &expectedSha256, QString &sample)
{
    QTemporaryFile snapshot;
    return snapshotInspectedArchive(archivePath, expectedSha256, snapshot)
        && readDnscryptSampleFile(snapshot, sample);
}

bool readDnscryptSampleFile(QFile &snapshot, QString &sample)
{
    if (!snapshot.seek(0))
        return false;
    using ArchivePtr = std::unique_ptr<struct archive, decltype(&archive_read_free)>;
    ArchivePtr reader(archive_read_new(), &archive_read_free);
    if (!reader || archive_read_support_filter_gzip(reader.get()) != ARCHIVE_OK
        || archive_read_support_format_tar(reader.get()) != ARCHIVE_OK
        || archive_read_open_fd(reader.get(), snapshot.handle(), 32768) != ARCHIVE_OK)
        return false;
    QByteArray contents;
    int matches = 0;
    int entries = 0;
    archive_entry *entry = nullptr;
    int result;
    while ((result = archive_read_next_header(reader.get(), &entry)) == ARCHIVE_OK) {
        if (++entries > 10000)
            return false;
        const char *name = archive_entry_pathname(entry);
        const QByteArray path = name ? QByteArray(name) : QByteArray();
        if (path.isEmpty() || path.startsWith('/') || path.split('/').contains(".."))
            return false;
        if (path.split('/').last() != QByteArrayLiteral("example-dnscrypt-proxy.toml")) {
            if (archive_read_data_skip(reader.get()) != ARCHIVE_OK)
                return false;
            continue;
        }
        if (++matches != 1 || archive_entry_filetype(entry) != AE_IFREG
            || archive_entry_symlink(entry) || archive_entry_hardlink(entry)
            || archive_entry_size(entry) <= 0 || archive_entry_size(entry) > 1024 * 1024)
            return false;
        char buffer[8192];
        la_ssize_t count;
        while ((count = archive_read_data(reader.get(), buffer, sizeof(buffer))) > 0) {
            if (contents.size() + count > 1024 * 1024)
                return false;
            contents.append(buffer, count);
        }
        if (count < 0)
            return false;
    }
    if (result != ARCHIVE_EOF || matches != 1 || contents.isEmpty())
        return false;
    QStringDecoder decoder(QStringDecoder::Utf8);
    const QString decoded = decoder.decode(contents);
    if (decoder.hasError() || decoded.contains(QChar::Null))
        return false;
    sample = decoded;
    return true;
}

SignatureStatus verifyDnscryptSignature(const QString &archivePath, const QString &expectedSha256,
                                       const QString &minisignPath)
{
    const QString signaturePath = archivePath + QStringLiteral(".minisig");
    const QByteArray nativePath = QFile::encodeName(signaturePath);
    struct stat signatureStat {};
    if (::lstat(nativePath.constData(), &signatureStat) != 0)
        return errno == ENOENT ? SignatureStatus::NotFound : SignatureStatus::Error;
    if (!S_ISREG(signatureStat.st_mode))
        return SignatureStatus::Error;
    if (!QFileInfo(minisignPath).isExecutable())
        return SignatureStatus::ToolUnavailable;
    if (expectedSha256.size() != 64)
        return SignatureStatus::Error;

    QTemporaryFile archiveSnapshot;
    QTemporaryFile signatureSnapshot;
    if (!snapshotFile(archivePath, archiveSnapshot, maxArchiveSize, expectedSha256)
        || !snapshotFile(signaturePath, signatureSnapshot, maxSignatureSize, {}))
        return SignatureStatus::Error;

    return runVerifier(minisignPath, {QStringLiteral("-Vm"), descriptorPath(archiveSnapshot),
                                     QStringLiteral("-x"), descriptorPath(signatureSnapshot),
                                     QStringLiteral("-P"), dnscryptReleaseKey});
}

SignatureStatus verifyAdguardSignature(const QString &archivePath, const QString &expectedSha256,
                                       const QString &gpgvPath)
{
    if (!QFileInfo(gpgvPath).isExecutable())
        return SignatureStatus::ToolUnavailable;
    if (expectedSha256.size() != 64)
        return SignatureStatus::Error;
    QTemporaryFile archiveSnapshot;
    QTemporaryFile binary;
    QTemporaryFile signature;
    bool signatureFound = false;
    if (!snapshotFile(archivePath, archiveSnapshot, maxArchiveSize, expectedSha256)
        || !readAdguardEntries(archiveSnapshot, binary, signature, signatureFound))
        return SignatureStatus::Error;
    if (!signatureFound)
        return SignatureStatus::NotFound;
    QTemporaryFile keyring;
    if (!writeAdguardKeyring(keyring))
        return SignatureStatus::Error;
    return runVerifier(gpgvPath, {QStringLiteral("--homedir"), QStringLiteral("/dev/null"),
                                 QStringLiteral("--keyring"), descriptorPath(keyring),
                                 descriptorPath(signature), descriptorPath(binary)});
}

QString signatureStatusName(SignatureStatus status)
{
    switch (status) {
    case SignatureStatus::NotApplicable: return QStringLiteral("not-applicable");
    case SignatureStatus::NotFound: return QStringLiteral("not-found");
    case SignatureStatus::ToolUnavailable: return QStringLiteral("tool-unavailable");
    case SignatureStatus::Verified: return QStringLiteral("verified");
    case SignatureStatus::Failed: return QStringLiteral("failed");
    case SignatureStatus::Error: return QStringLiteral("error");
    }
    return QStringLiteral("error");
}
