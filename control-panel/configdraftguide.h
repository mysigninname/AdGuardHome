#pragma once

#include <QHash>
#include <QMessageBox>
#include <QObject>
#include <QString>
#include <QWidget>

// GitHub palette accents with mellow-yellow pop-ups. Surfaces and text follow the
// application palette so that light and dark themes both remain readable.
inline QString configDraftStyleSheet()
{
    return QStringLiteral(
        "QToolTip { background-color: #fff8df; color: #3d3100; border: 1px solid #d4a72c; "
        "padding: 6px; } "
        "QGroupBox { border: 1px solid palette(mid); border-radius: 6px; margin-top: 10px; "
        "padding-top: 6px; font-weight: bold; } "
        "QGroupBox::title { subcontrol-origin: margin; left: 8px; padding: 0 4px; "
        "color: palette(link); } "
        "QTabBar::tab { padding: 5px 12px; border: none; border-bottom: 3px solid transparent; } "
        "QTabBar::tab:hover { border-bottom-color: palette(mid); } "
        "QTabBar::tab:selected { border-bottom-color: #fd8c73; color: palette(link); } "
        "QHeaderView::section { color: palette(link); padding: 3px 6px; } "
        "QPushButton[primaryAction=\"true\"] { background-color: #238636; color: white; "
        "border: 1px solid #1a7f37; border-radius: 4px; padding: 5px 10px; } "
        "QPushButton[primaryAction=\"true\"]:hover { background-color: #2ea043; } "
        "QPushButton[primaryAction=\"true\"]:disabled { background-color: transparent; "
        "color: palette(mid); border: 1px solid palette(mid); } "
        "QLabel[tone] { padding: 4px 8px; border-style: solid; border-width: 0 0 0 5px; "
        "border-color: #0969da; } "
        "QLabel[tone=\"ok\"] { border-color: #238636; } "
        "QLabel[tone=\"warning\"] { border-color: #d4a72c; } "
        "QLabel[tone=\"error\"] { border-color: #da3633; }");
}

inline QString configTip(const QString &text)
{
    // Rich text makes Qt wrap long tooltips. Never pass configuration content here.
    return QStringLiteral("<qt>%1</qt>").arg(text.toHtmlEscaped());
}

// key is a top-level TOML table name or a banner heading from the official sample.
inline QString configSectionTip(const QString &key)
{
    static const QHash<QString, const char *> tips = {
        {"Essentials", "The settings most people change. All others are in the section tabs."},
        {"General", "Top-level options such as which servers to use and where to listen."},
        {"Global settings", "Which servers to use, listen addresses and client limits. Start here."},
        {"Server Selection", "Filter resolvers by protocol, DNSSEC, logging and filtering policy."},
        {"Connection Settings", "Timeouts, TCP/UDP, proxies and HTTP/3 for upstream connections."},
        {"Load Balancing & Performance", "How queries are shared between resolvers."},
        {"Logging", "Where the proxy writes its own log and how much detail it records."},
        {"Certificate Management", "How often server certificates are refreshed and TLS options."},
        {"Startup & Network", "Bootstrap resolvers and behaviour while the network starts."},
        {"Filters", "Block query types such as IPv6 or unqualified names."},
        {"Forwarding", "Send selected domains to other DNS servers."},
        {"Cloaking", "Answer selected names with addresses you choose."},
        {"DNS Cache", "Cache size and how long answers are kept."},
        {"Captive portal handling", "Help hotel and public Wi-Fi sign-in pages work."},
        {"captive_portals", "Help hotel and public Wi-Fi sign-in pages work."},
        {"Local DoH server", "Serve DNS-over-HTTPS to local applications."},
        {"local_doh", "Serve DNS-over-HTTPS to local applications."},
        {"Query logging", "Record every query. Logs can reveal browsing activity."},
        {"query_log", "Record every query. Logs can reveal browsing activity."},
        {"Suspicious queries logging", "Record queries for names that do not exist."},
        {"nx_log", "Record queries for names that do not exist."},
        {"Pattern-based blocking (blocklists)", "Block domain names listed in a rules file."},
        {"blocked_names", "Block domain names listed in a rules file."},
        {"Pattern-based IP blocking (IP blocklists)", "Block answers containing listed IP addresses."},
        {"blocked_ips", "Block answers containing listed IP addresses."},
        {"Pattern-based allow lists (blocklists bypass)", "Names that are never blocked."},
        {"allowed_names", "Names that are never blocked."},
        {"Pattern-based allowed IPs lists (blocklists bypass)", "IP addresses that are never blocked."},
        {"allowed_ips", "IP addresses that are never blocked."},
        {"Time access restrictions", "Weekly time periods that blocking rules can refer to."},
        {"schedules", "Weekly time periods that blocking rules can refer to."},
        {"Servers", "Resolver lists, their cache files and signature keys."},
        {"sources", "Resolver lists, their cache files and signature keys."},
        {"Servers with known bugs", "Workarounds for specific resolvers. Usually left unchanged."},
        {"broken_implementations", "Workarounds for specific resolvers. Usually left unchanged."},
        {"Certificate-based client authentication for DoH", "Client certificates for private DoH servers."},
        {"doh_client_x509_auth", "Client certificates for private DoH servers."},
        {"Anonymized DNS", "Route queries through relays to hide your address from resolvers."},
        {"anonymized_dns", "Route queries through relays to hide your address from resolvers."},
        {"DNS64", "Synthesise IPv6 answers for IPv6-only networks."},
        {"dns64", "Synthesise IPv6 answers for IPv6-only networks."},
        {"IP Encryption", "Encrypt client IP addresses written to logs."},
        {"ip_encryption", "Encrypt client IP addresses written to logs."},
        {"Monitoring UI", "Built-in web dashboard. Protect it with credentials."},
        {"monitoring_ui", "Built-in web dashboard. Protect it with credentials."},
        {"Static entries", "Manually defined servers using DNS stamps."},
        {"static", "Manually defined servers using DNS stamps."},
    };
    const char *tip = tips.value(key, "Settings from this part of your file. "
                                      "See the official sample comments for details.");
    return configTip(QObject::tr(tip));
}

inline void showConfigGuide(QWidget *parent, const QString &title, const QString &text)
{
    QMessageBox dialog(QMessageBox::Information, title, text, QMessageBox::Close, parent);
    dialog.setTextFormat(Qt::PlainText);
    dialog.setStyleSheet(QStringLiteral(
        "QMessageBox { background-color: #fff8df; } "
        "QMessageBox QLabel { color: #3d3100; } "
        "QMessageBox QPushButton { color: #24292f; background-color: #ffffff; }"));
    dialog.exec();
}
