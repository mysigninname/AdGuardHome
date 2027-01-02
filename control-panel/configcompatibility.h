#pragma once

#include <QByteArray>

namespace ConfigCompatibility {
// Reject settings or shapes not demonstrated by the selected release sample.
bool matchesSample(const QByteArray &config, const QByteArray &sample);
}
