#pragma once

#include <QString>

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
bool readDnscryptSample(const QString &archivePath, const QString &expectedSha256, QString &sample);
SignatureStatus verifyDnscryptSignature(const QString &archivePath, const QString &expectedSha256,
                                       const QString &minisignPath);
SignatureStatus verifyAdguardSignature(const QString &archivePath, const QString &expectedSha256,
                                       const QString &gpgvPath);
QString signatureStatusName(SignatureStatus status);
