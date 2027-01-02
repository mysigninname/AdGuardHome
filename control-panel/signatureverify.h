#pragma once

#include <QString>

class QTemporaryFile;
class QFile;

enum class SignatureStatus {
    NotApplicable,
    NotFound,
    ToolUnavailable,
    Verified,
    Failed,
    Error
};

QString archiveSha256(const QString &archivePath);
QString minisignExecutable();
bool snapshotInspectedArchive(const QString &path, const QString &expectedSha256,
                              QTemporaryFile &snapshot);
bool readDnscryptSample(const QString &archivePath, const QString &expectedSha256, QString &sample);
// The caller must supply an already verified, immutable archive snapshot.
bool readDnscryptSampleFile(QFile &snapshot, QString &sample);
SignatureStatus verifyDnscryptSignature(const QString &archivePath, const QString &expectedSha256,
                                       const QString &minisignPath);
SignatureStatus verifyAdguardSignature(const QString &archivePath, const QString &expectedSha256,
                                       const QString &gpgvPath);
QString signatureStatusName(SignatureStatus status);
