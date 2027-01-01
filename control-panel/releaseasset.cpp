#include "releaseasset.h"

#include <QRegularExpression>

QString releaseArchiveName(ServiceId service, const QString &architecture, const QString &version)
{
    static const QRegularExpression stableVersion(QStringLiteral("\\Av?[0-9]+\\.[0-9]+\\.[0-9]+\\z"));
    if (!stableVersion.match(version).hasMatch())
        return {};
    QString suffix;
    if (architecture == QLatin1String("x86_64"))
        suffix = service == ServiceId::AdGuardHome ? QStringLiteral("amd64") : QStringLiteral("x86_64");
    else if (architecture == QLatin1String("arm64"))
        suffix = QStringLiteral("arm64");
    else if (architecture == QLatin1String("i386"))
        suffix = service == ServiceId::AdGuardHome ? QStringLiteral("386") : QStringLiteral("i386");
    else
        return {};

    if (service == ServiceId::AdGuardHome)
        return QStringLiteral("AdGuardHome_linux_%1.tar.gz").arg(suffix);
    if (service == ServiceId::DnscryptProxy) {
        const QString number = version.startsWith(QLatin1Char('v')) ? version.mid(1) : version;
        return QStringLiteral("dnscrypt-proxy-linux_%1-%2.tar.gz").arg(suffix, number);
    }
    return {};
}
