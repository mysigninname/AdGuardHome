#pragma once

#include "configvalidator.h"

namespace ConfigInputs {
// The caller must ensure that the directory and its parents are trusted.
bool snapshot(const QByteArray &config, const QString &directory,
              QList<ConfigValidator::InputFile> *files);
}
