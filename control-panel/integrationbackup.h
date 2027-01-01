#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QString>

namespace IntegrationBackup {
enum class Result { Ok, NotFound, AlreadyExists, Invalid, IoError };

Result save(const QString &appDataPath, const QString &apiUrl, const QString &endpoint,
            const QJsonArray &upstreams);
Result load(const QString &appDataPath, QJsonObject *backup);
Result remove(const QString &appDataPath);
}
