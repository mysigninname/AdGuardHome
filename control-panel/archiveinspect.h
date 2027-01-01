#pragma once

#include "servicebackend.h"

#include <QString>

class QFile;

struct ArchiveInspection {
    bool ok = false;
    QString error;
    QString architecture;
    QString hostArchitecture;
    QString version;
    QString sha256;
    bool cpuTypeMatches = false;
};

ArchiveInspection inspectArchive(const QString &path, ServiceId service,
                                 const QString &hostArchitecture);
ArchiveInspection inspectArchiveFile(QFile &file, ServiceId service,
                                     const QString &hostArchitecture,
                                     const QString &fileName = {});
