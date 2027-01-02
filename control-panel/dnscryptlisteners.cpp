#include "dnscryptlisteners.h"

#include "configdraftio.h"

#include <QAbstractSocket>
#include <QObject>
#include <QRegularExpression>

#include <toml++/toml.hpp>
#include <optional>

namespace {
bool addEndpoint(const QString &value, const QString &setting, bool udp,
                 QList<DnscryptListener> &listeners)
{
    static const QRegularExpression ipv4(QStringLiteral("^([^:]+):([0-9]{1,5})$"));
    static const QRegularExpression ipv6(QStringLiteral("^\\[([^]]+)\\]:([0-9]{1,5})$"));
    auto match = ipv4.match(value);
    bool bracketed = false;
    if (!match.hasMatch()) {
        match = ipv6.match(value);
        bracketed = true;
    }
    if (!match.hasMatch())
        return false;
    QHostAddress address;
    bool validPort = false;
    const uint port = match.captured(2).toUInt(&validPort);
    if (!address.setAddress(match.captured(1)) || !validPort || port == 0 || port > 65535
        || (bracketed && address.protocol() != QAbstractSocket::IPv6Protocol)
        || (!bracketed && address.protocol() != QAbstractSocket::IPv4Protocol))
        return false;
    listeners.append({address, static_cast<quint16>(port), true, udp, setting});
    if (address == QHostAddress::AnyIPv6)
        listeners.append({QHostAddress::AnyIPv4, static_cast<quint16>(port), true, udp, setting});
    return listeners.size() <= 256;
}

bool addArray(const toml::node *node, const QString &setting, bool required, bool udp,
              QList<DnscryptListener> &listeners)
{
    if (!node)
        return !required;
    const auto *array = node->as_array();
    if (!array || (required && array->empty()))
        return false;
    for (const auto &entry : *array) {
        const auto value = entry.value<std::string>();
        if (!value || !addEndpoint(QString::fromUtf8(value->data(), static_cast<qsizetype>(value->size())),
                                   setting, udp, listeners))
            return false;
    }
    return true;
}
}

bool dnscryptListeners(const QString &contents, QList<DnscryptListener> *listeners,
                       QString *error)
{
    if (!listeners || !error)
        return false;
    listeners->clear();
    *error = QObject::tr("The configured listeners could not be determined. "
                         "Review the TOML and use numeric IP addresses and ports.");
    const QByteArray bytes = contents.toUtf8();
    if (bytes.isEmpty() || bytes.size() > ConfigDraftIO::maxBytes)
        return false;
    toml::table document;
    try {
        document = toml::parse(std::string_view(bytes.constData(), bytes.size()));
    } catch (const toml::parse_error &) {
        return false;
    }
    QList<DnscryptListener> parsed;
    if (!addArray(document.get("listen_addresses"), QStringLiteral("listen_addresses"), true, true, parsed))
        return false;
    if (const auto *node = document.get("local_doh")) {
        const auto *table = node->as_table();
        if (!table || !addArray(table->get("listen_addresses"),
                               QStringLiteral("local_doh.listen_addresses"), false, false, parsed))
            return false;
    }
    if (const auto *node = document.get("monitoring_ui")) {
        const auto *table = node->as_table();
        if (!table)
            return false;
        const auto *enabledNode = table->get("enabled");
        const auto enabled = enabledNode ? enabledNode->value<bool>() : std::optional<bool>(false);
        if (!enabled)
            return false;
        if (*enabled) {
            const auto *addressNode = table->get("listen_address");
            const auto address = addressNode ? addressNode->value<std::string>() : std::nullopt;
            if (!address || !addEndpoint(QString::fromUtf8(address->data(), static_cast<qsizetype>(address->size())),
                                         QStringLiteral("monitoring_ui.listen_address"), false, parsed))
                return false;
        }
    }
    for (qsizetype i = 0; i < parsed.size(); ++i) {
        for (qsizetype j = i + 1; j < parsed.size(); ++j) {
            const auto &a = parsed.at(i);
            const auto &b = parsed.at(j);
            if (a.port == b.port && a.address.protocol() == b.address.protocol()
                && ((a.tcp && b.tcp) || (a.udp && b.udp))
                && (a.address == b.address || a.address.isNull() || b.address.isNull()
                    || a.address == QHostAddress::AnyIPv4 || b.address == QHostAddress::AnyIPv4
                    || a.address == QHostAddress::AnyIPv6 || b.address == QHostAddress::AnyIPv6)) {
                *error = QObject::tr("The configured listeners overlap each other. Review their addresses and ports.");
                return false;
            }
        }
    }
    *listeners = parsed;
    error->clear();
    return true;
}
