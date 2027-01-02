#include "configcompatibility.h"

#include <QSet>
#include <QStringList>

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

bool knownSettings(const toml::table &table, const QStringList &path)
{
    static const QSet<QString> root{
        "listen_addresses", "max_clients", "ipv4_servers", "ipv6_servers", "dnscrypt_servers",
        "doh_servers", "odoh_servers", "require_dnssec", "require_nolog", "require_nofilter",
        "disabled_server_names", "force_tcp", "http3", "http3_probe", "timeout", "keepalive",
        "log_files_max_size", "log_files_max_age", "log_files_max_backups", "cert_refresh_delay",
        "bootstrap_resolvers", "ignore_system_dns", "netprobe_timeout", "netprobe_address",
        "block_ipv6", "block_unqualified", "block_undelegated", "reject_ttl", "cache",
        "cache_size", "cache_min_ttl", "cache_max_ttl", "cache_neg_min_ttl", "cache_neg_max_ttl",
        "captive_portals", "local_doh", "query_log", "nx_log", "blocked_names", "blocked_ips",
        "allowed_names", "allowed_ips", "schedules", "sources", "broken_implementations",
        "doh_client_x509_auth", "anonymized_dns", "dns64", "ip_encryption", "monitoring_ui", "static"
    };
    static const QSet<QString> sourceNames{"public-resolvers", "relays"};
    static const QSet<QString> sourceFields{"urls", "cache_file", "minisign_key", "refresh_delay", "prefix"};
    static const QSet<QString> monitoring{
        "enabled", "listen_address", "username", "password", "tls_certificate", "tls_key",
        "enable_query_log", "privacy_level"
    };
    static const QSet<QString> emptyTables{
        "captive_portals", "local_doh", "blocked_names", "blocked_ips", "allowed_names",
        "allowed_ips", "schedules", "doh_client_x509_auth", "dns64", "static"
    };
    for (const auto &[key, node] : table) {
        const QString name = QString::fromUtf8(key.data(), static_cast<qsizetype>(key.length()));
        bool known = false;
        if (path.isEmpty())
            known = root.contains(name);
        else if (path.size() == 1) {
            const QString &section = path.first();
            if (section == QLatin1String("sources"))
                known = sourceNames.contains(name);
            else if (section == QLatin1String("query_log") || section == QLatin1String("nx_log"))
                known = name == QLatin1String("format");
            else if (section == QLatin1String("broken_implementations"))
                known = name == QLatin1String("fragments_blocked");
            else if (section == QLatin1String("anonymized_dns"))
                known = name == QLatin1String("skip_incompatible");
            else if (section == QLatin1String("ip_encryption"))
                known = name == QLatin1String("algorithm") || name == QLatin1String("key");
            else if (section == QLatin1String("monitoring_ui")) {
                known = monitoring.contains(name);
                if (known && (name == QLatin1String("tls_certificate") || name == QLatin1String("tls_key"))) {
                    const auto value = node.value<std::string>();
                    if (!value || !value->empty())
                        return false;
                }
            } else if (emptyTables.contains(section))
                return false;
        } else if (path.size() == 2 && path.first() == QLatin1String("sources")
                   && sourceNames.contains(path.at(1)))
            known = sourceFields.contains(name);
        if (!known)
            return false;
        if (const auto *child = node.as_table()) {
            QStringList childPath = path;
            childPath.append(name);
            if (!knownSettings(*child, childPath))
                return false;
        } else if (node.is_array_of_tables())
            return false;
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

bool ConfigCompatibility::hasSupportedInputs(const QByteArray &config)
{
    if (config.isEmpty() || config.size() > 1024 * 1024)
        return false;
    try {
        return knownSettings(toml::parse(std::string_view(config.constData(), config.size())), {});
    } catch (const toml::parse_error &) {
        return false;
    }
}
