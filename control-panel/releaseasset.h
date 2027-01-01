#pragma once

#include "servicebackend.h"

#include <QString>

QString releaseArchiveName(ServiceId service, const QString &architecture, const QString &version);
