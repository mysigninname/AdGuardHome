#pragma once

#include <QByteArray>
#include <QString>

namespace ConfigTransaction {
enum class Result {
    Ok,
    Stale,
    Unsafe,
    BackupConflict,
    IoError,
    RecoveryRequired
};

// The caller must verify the directory's parents and validate replacement bytes.
Result apply(const QString &directory, const QByteArray &expectedCurrent,
             const QByteArray &replacement);
Result restore(const QString &directory, const QByteArray &expectedCurrent,
               const QByteArray &expectedBackup);
}
