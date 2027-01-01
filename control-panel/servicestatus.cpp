#include "servicestatus.h"

#include <QStringList>

ServiceStatus parseServiceStatus(const QByteArray &output, bool normalExit, int exitCode)
{
    if (!normalExit)
        return {};

    QString loadState;
    QString activeState;
    const auto lines = QString::fromUtf8(output).split(QLatin1Char('\n'));
    for (const QString &line : lines) {
        if (line.startsWith(QStringLiteral("LoadState=")))
            loadState = line.mid(10);
        else if (line.startsWith(QStringLiteral("ActiveState=")))
            activeState = line.mid(12);
    }

    if (loadState == QLatin1String("not-found"))
        return {ServiceStatus::NotFound, {}};
    if (exitCode == 0 && loadState == QLatin1String("loaded") && !activeState.isEmpty())
        return {ServiceStatus::Loaded, activeState};
    return {};
}
