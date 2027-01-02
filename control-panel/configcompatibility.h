#pragma once

#include <QByteArray>

namespace ConfigCompatibility {
// Reject settings or shapes not demonstrated by the selected release sample.
bool matchesSample(const QByteArray &config, const QByteArray &sample);
// Only settings whose external inputs and listeners are handled are accepted.
bool hasSupportedInputs(const QByteArray &config);
}
