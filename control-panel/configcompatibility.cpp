#include "configcompatibility.h"

#include <toml++/toml.hpp>

namespace {
bool supported(const toml::node &node, const toml::node &example, int &remaining)
{
    if (--remaining < 0 || node.type() != example.type())
        return false;
    if (const auto *table = node.as_table()) {
        const auto *reference = example.as_table();
        for (const auto &[key, value] : *table) {
            const auto *expected = reference->get(key.str());
            if (!expected || !supported(value, *expected, remaining))
                return false;
        }
    } else if (const auto *array = node.as_array()) {
        const auto *reference = example.as_array();
        for (const auto &value : *array) {
            bool found = false;
            for (const auto &expected : *reference) {
                if (supported(value, expected, remaining)) {
                    found = true;
                    break;
                }
                if (remaining < 0)
                    return false;
            }
            if (!found)
                return false;
        }
    }
    return true;
}
}

bool ConfigCompatibility::matchesSample(const QByteArray &config, const QByteArray &sample)
{
    if (config.isEmpty() || sample.isEmpty() || config.size() > 1024 * 1024
        || sample.size() > 1024 * 1024)
        return false;
    try {
        const auto actual = toml::parse(std::string_view(config.constData(), config.size()));
        const auto reference = toml::parse(std::string_view(sample.constData(), sample.size()));
        int remaining = 100000;
        return supported(actual, reference, remaining);
    } catch (const toml::parse_error &) {
        return false;
    }
}
