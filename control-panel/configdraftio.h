#pragma once

#include <QString>

namespace ConfigDraftIO {
constexpr qsizetype maxBytes = 1024 * 1024;

enum class Result {
    Ok,
    InvalidFile,
    TooLarge,
    InvalidEncoding,
    AlreadyExists,
    IoError,
    IncompleteWrite,
};

Result read(const QString &path, QString *contents);
Result writeNew(const QString &path, const QString &contents);
}
