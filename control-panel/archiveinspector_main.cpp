#include "archiveinspect.h"
#include "signatureverify.h"

#include <QCoreApplication>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSysInfo>
#include <QTemporaryFile>
#include <archive.h>
#include <archive_entry.h>
#include <cstdio>
#include <memory>

namespace {
bool outputDnscryptExecutable(const QString &path, const QString &digest)
{
    QTemporaryFile snapshot;
    if (!snapshotInspectedArchive(path, digest, snapshot) || !snapshot.seek(0))
        return false;
    const auto report = inspectArchiveFile(snapshot, ServiceId::DnscryptProxy,
                                           QSysInfo::currentCpuArchitecture());
    if (!report.ok || !report.cpuTypeMatches || report.sha256 != digest || !snapshot.seek(0))
        return false;
    using ArchivePtr = std::unique_ptr<struct archive, decltype(&archive_read_free)>;
    ArchivePtr reader(archive_read_new(), &archive_read_free);
    if (!reader || archive_read_support_filter_gzip(reader.get()) != ARCHIVE_OK
        || archive_read_support_format_tar(reader.get()) != ARCHIVE_OK
        || archive_read_open_fd(reader.get(), snapshot.handle(), 32768) != ARCHIVE_OK)
        return false;
    QTemporaryFile binary;
    if (!binary.open())
        return false;
    int matches = 0;
    qint64 size = 0;
    archive_entry *entry = nullptr;
    int result;
    while ((result = archive_read_next_header(reader.get(), &entry)) == ARCHIVE_OK) {
        const char *name = archive_entry_pathname(entry);
        const QByteArray basename = name ? QByteArray(name).split('/').last() : QByteArray();
        if (basename != QByteArrayLiteral("dnscrypt-proxy")) {
            if (archive_read_data_skip(reader.get()) != ARCHIVE_OK)
                return false;
            continue;
        }
        if (++matches != 1 || archive_entry_filetype(entry) != AE_IFREG
            || archive_entry_symlink(entry) || archive_entry_hardlink(entry)
            || archive_entry_size(entry) <= 0 || archive_entry_size(entry) > 256LL * 1024 * 1024)
            return false;
        char buffer[32768];
        la_ssize_t count;
        while ((count = archive_read_data(reader.get(), buffer, sizeof(buffer))) > 0) {
            size += count;
            if (size > 256LL * 1024 * 1024 || binary.write(buffer, count) != count)
                return false;
        }
        if (count < 0 || size != archive_entry_size(entry))
            return false;
    }
    if (result != ARCHIVE_EOF || matches != 1 || !binary.flush() || !binary.seek(0))
        return false;
    while (!binary.atEnd()) {
        const QByteArray data = binary.read(32768);
        if (data.isEmpty() || std::fwrite(data.constData(), 1, data.size(), stdout)
                                  != static_cast<size_t>(data.size()))
            return false;
    }
    return binary.error() == QFileDevice::NoError && std::fflush(stdout) == 0;
}
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    const QStringList args = app.arguments();
    if (args.size() == 4 && args.at(1) == QLatin1String("dnscrypt-executable"))
        return outputDnscryptExecutable(args.at(2), args.at(3)) ? 0 : 1;
    if (args.size() == 4 && args.at(1) == QLatin1String("dnscrypt-sample")) {
        QString sample;
        const bool ok = readDnscryptSample(args.at(2), args.at(3), sample);
        const QByteArray output = QJsonDocument(QJsonObject{
            {QStringLiteral("ok"), ok}, {QStringLiteral("sample"), sample}})
                                      .toJson(QJsonDocument::Compact);
        return std::fwrite(output.constData(), 1, output.size(), stdout)
                   == static_cast<size_t>(output.size()) && ok ? 0 : 1;
    }
    if (args.size() != 3 || (args.at(1) != QLatin1String("adguard") && args.at(1) != QLatin1String("dnscrypt")))
        return 2;
    const auto service = args.at(1) == QLatin1String("adguard")
                             ? ServiceId::AdGuardHome : ServiceId::DnscryptProxy;
    const auto report = inspectArchive(args.at(2), service, QSysInfo::currentCpuArchitecture());
    SignatureStatus signatureStatus = SignatureStatus::NotApplicable;
    if (report.ok) {
        signatureStatus = service == ServiceId::DnscryptProxy
                              ? verifyDnscryptSignature(args.at(2), report.sha256, minisignExecutable())
                              : verifyAdguardSignature(args.at(2), report.sha256, QStringLiteral("/usr/bin/gpgv"));
    }
    const QString signature = signatureStatus == SignatureStatus::Verified
                                  ? (service == ServiceId::AdGuardHome
                                         ? QStringLiteral("executable-verified")
                                         : QStringLiteral("archive-verified"))
                                  : signatureStatusName(signatureStatus);
    const QJsonObject json{{QStringLiteral("ok"), report.ok},
                           {QStringLiteral("error"), report.error},
                           {QStringLiteral("architecture"), report.architecture},
                           {QStringLiteral("hostArchitecture"), report.hostArchitecture},
                           {QStringLiteral("version"), report.version},
                           {QStringLiteral("sha256"), report.sha256},
                           {QStringLiteral("cpuTypeMatches"), report.cpuTypeMatches},
                           {QStringLiteral("signature"), signature}};
    const QByteArray output = QJsonDocument(json).toJson(QJsonDocument::Compact);
    if (std::fwrite(output.constData(), 1, output.size(), stdout) != static_cast<size_t>(output.size()))
        return 1;
    return report.ok ? 0 : 1;
}
