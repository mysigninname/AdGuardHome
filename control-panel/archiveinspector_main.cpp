#include "archiveinspect.h"
#include "signatureverify.h"

#include <QCoreApplication>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSysInfo>
#include <cstdio>

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    const QStringList args = app.arguments();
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
