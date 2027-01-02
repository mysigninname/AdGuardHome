#pragma once

#include <QByteArray>
#include <QList>
#include <QPair>
#include <QString>

namespace ConfigValidator {
using InputFile = QPair<QString, QByteArray>;

// Runs only immutable snapshots, without privilege or networking.
bool check(const QByteArray &executable, const QByteArray &config,
           const QList<InputFile> &files);
}
