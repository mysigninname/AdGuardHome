#pragma once

#include <QByteArray>
#include <QString>

struct ServiceStatus {
    enum Kind { Unavailable, NotFound, Loaded };
    Kind kind = Unavailable;
    QString activeState;
};

ServiceStatus parseServiceStatus(const QByteArray &output, bool normalExit, int exitCode);
