#include "integrationcard.h"
#include "integrationbackup.h"
#include "portcheck.h"

#include <QFormLayout>
#include <QHostAddress>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QSpinBox>
#include <QUdpSocket>
#include <QTimer>
#include <QVBoxLayout>
#include <QCheckBox>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QRandomGenerator>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QSettings>
#include <QStandardPaths>

#include <cstring>
#include <functional>

namespace {
bool isLoopback(const QHostAddress &address)
{
    return address.protocol() == QAbstractSocket::IPv4Protocol
            ? address == QHostAddress(QHostAddress::LocalHost)
            : address == QHostAddress(QHostAddress::LocalHostIPv6);
}

QByteArray dnsQuery()
{
    QByteArray packet = QByteArray::fromHex("000001000001000000000000076578616d706c6503636f6d0000010001");
    const quint16 id = static_cast<quint16>(QRandomGenerator::system()->generate());
    packet[0] = static_cast<char>(id >> 8);
    packet[1] = static_cast<char>(id & 0xff);
    return packet;
}

quint16 dns16(const QByteArray &packet, qsizetype offset)
{
    return (static_cast<quint16>(static_cast<unsigned char>(packet.at(offset))) << 8)
           | static_cast<unsigned char>(packet.at(offset + 1));
}

bool skipDnsName(const QByteArray &packet, qsizetype *position)
{
    qsizetype offset = *position;
    qsizetype next = -1;
    int total = 0;
    while (offset < packet.size()) {
        const auto length = static_cast<unsigned char>(packet.at(offset++));
        if ((length & 0xc0) == 0xc0) {
            if (offset >= packet.size())
                return false;
            const qsizetype target = ((length & 0x3f) << 8)
                                     | static_cast<unsigned char>(packet.at(offset++));
            if (target >= offset - 2)
                return false;
            if (next < 0)
                next = offset;
            offset = target;
        } else if (length == 0) {
            *position = next < 0 ? offset : next;
            return total <= 255;
        } else {
            if ((length & 0xc0) != 0 || offset + length > packet.size())
                return false;
            total += length + 1;
            if (total > 255)
                return false;
            offset += length;
        }
    }
    return false;
}

bool validDnsResponse(const QByteArray &packet, const QByteArray &query)
{
    if (packet.size() < query.size() || packet.left(2) != query.left(2)
        || (dns16(packet, 2) & 0xfa0f) != 0x8000
        || dns16(packet, 4) != 1 || dns16(packet, 6) == 0
        || packet.mid(12, query.size() - 12) != query.mid(12))
        return false;
    qsizetype position = query.size();
    const quint32 answers = dns16(packet, 6);
    const quint32 records = answers + dns16(packet, 8) + dns16(packet, 10);
    bool hasAddress = false;
    for (quint32 i = 0; i < records; ++i) {
        if (!skipDnsName(packet, &position) || position + 10 > packet.size())
            return false;
        const quint16 type = dns16(packet, position);
        const quint16 klass = dns16(packet, position + 2);
        const quint16 length = dns16(packet, position + 8);
        position += 10;
        if (position + length > packet.size())
            return false;
        if (i < answers && type == 1 && klass == 1 && length == 4)
            hasAddress = true;
        position += length;
    }
    return hasAddress && position == packet.size();
}

bool apiUrl(const QString &address, QUrl *url)
{
    QUrl base = QUrl::fromUserInput(address.trimmed());
    if (!base.isValid() || (base.scheme() != QLatin1String("http")
                            && base.scheme() != QLatin1String("https"))
        || base.host().isEmpty() || !base.userInfo().isEmpty()
        || base.hasQuery() || base.hasFragment())
        return false;
    QString path = base.path();
    if (!path.endsWith(QLatin1Char('/')))
        path.append(QLatin1Char('/'));
    base.setPath(path + QStringLiteral("control/dns_config"));
    *url = base;
    return true;
}

QString backupDirectory()
{
    return QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
}

void verifyUpstreams(QNetworkAccessManager *network, const QUrl &url, const QJsonArray &expected,
                     bool requireNoFallback, QObject *context, std::function<void(bool)> completed)
{
    QNetworkRequest request(url);
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    auto *reply = network->get(request);
    reply->setReadBufferSize(262145);
    auto *timeout = new QTimer(reply);
    timeout->setSingleShot(true);
    QObject::connect(timeout, &QTimer::timeout, reply, &QNetworkReply::abort);
    QObject::connect(reply, &QNetworkReply::finished, context, [reply, expected, requireNoFallback, completed] {
        const bool ok = reply->error() == QNetworkReply::NoError
            && reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt() == 200;
        const QByteArray body = reply->read(262145);
        QJsonParseError error;
        const QJsonDocument document = QJsonDocument::fromJson(body, &error);
        const QJsonObject config = document.object();
        const QJsonValue upstreams = config.value(QStringLiteral("upstream_dns"));
        const QJsonValue upstreamFile = config.value(QStringLiteral("upstream_dns_file"));
        const QJsonValue fallback = config.value(QStringLiteral("fallback_dns"));
        const bool matches = ok && body.size() <= 262144
            && error.error == QJsonParseError::NoError && document.isObject()
            && upstreams.isArray() && upstreams.toArray() == expected
            && upstreamFile.isString() && upstreamFile.toString().isEmpty()
            && (!requireNoFallback || (fallback.isArray() && fallback.toArray().isEmpty()));
        reply->deleteLater();
        completed(matches);
    });
    timeout->start(5000);
}
}

IntegrationCard::IntegrationCard(QWidget *parent)
    : QGroupBox(tr("Optional local integration"), parent),
      m_address(new QLineEdit(QStringLiteral("127.0.0.1"), this)),
      m_adguardAddress(new QLineEdit(QStringLiteral("http://127.0.0.1:3000"), this)),
      m_port(new QSpinBox(this)),
      m_portStatus(new QLabel(tr("Not checked."), this)),
      m_healthStatus(new QLabel(tr("Not checked."), this)),
      m_checkPorts(new QPushButton(tr("Check integration ports"), this)),
      m_checkHealth(new QPushButton(tr("Test dnscrypt-proxy endpoint"), this)),
      m_review(new QPushButton(tr("Review setup and removal"), this)),
      m_fallback(new QCheckBox(tr("Explicitly allow plaintext fallback if dnscrypt-proxy is unavailable"), this)),
      m_apply(new QPushButton(tr("Apply integration through AdGuard API"), this)),
      m_remove(new QPushButton(tr("Restore previous AdGuard upstreams"), this)),
      m_network(new QNetworkAccessManager(this))
{
    m_network->setProxy(QNetworkProxy::NoProxy);
    auto *layout = new QVBoxLayout(this);
    auto *help = new QLabel(tr("Guided integration makes AdGuard Home forward DNS to "
                               "dnscrypt-proxy at a configurable local address and port. "
                               "Apply requires a successful DNS query for example.com. "
                               "This preview does not add plaintext fallback."),
                             this);
    help->setWordWrap(true);
    layout->addWidget(help);
    auto *form = new QFormLayout;
    m_address->setAccessibleName(tr("dnscrypt-proxy local address"));
    m_port->setAccessibleName(tr("dnscrypt-proxy local port"));
    m_port->setRange(1, 65535);
    m_port->setValue(5353);
    form->addRow(tr("Local &address:"), m_address);
    form->addRow(tr("Local &port:"), m_port);
    m_adguardAddress->setAccessibleName(tr("AdGuard Home API address"));
    form->addRow(tr("AdGuard &API address:"), m_adguardAddress);
    layout->addLayout(form);

    layout->addWidget(m_checkPorts);
    m_portStatus->setAccessibleName(tr("Integration port status"));
    m_portStatus->setTextFormat(Qt::PlainText);
    m_portStatus->setWordWrap(true);
    m_portStatus->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    layout->addWidget(m_portStatus);
    layout->addWidget(m_checkHealth);
    m_healthStatus->setAccessibleName(tr("Integration health status"));
    m_healthStatus->setTextFormat(Qt::PlainText);
    m_healthStatus->setWordWrap(true);
    m_healthStatus->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    layout->addWidget(m_healthStatus);
    layout->addWidget(m_review);
    m_fallback->setAccessibleName(tr("Explicit plaintext fallback"));
    m_fallback->setToolTip(tr("This preview does not add fallback. The option is informational only."));
    layout->addWidget(m_fallback);
    m_apply->setEnabled(false);
    layout->addWidget(m_apply);
    layout->addWidget(m_remove);
    connect(m_checkPorts, &QPushButton::clicked, this, [this] {
        QHostAddress address;
        if (!address.setAddress(m_address->text().trimmed())) {
            m_portStatus->setText(tr("Enter a numeric IPv4 or IPv6 local address."));
            return;
        }
        if (!isLoopback(address)) {
            m_portStatus->setText(tr("Refused: the integration endpoint must be loopback-only."));
            return;
        }
        const quint16 port = static_cast<quint16>(m_port->value());
        const PortCheck result = checkDnsPort(address, port);
        const auto describe = [](const PortResult &value) {
            switch (value.state) {
            case PortState::Available: return QStringLiteral("available");
            case PortState::InUse: return QStringLiteral("in use");
            case PortState::PermissionDenied: return QStringLiteral("unknown (permission denied)");
            case PortState::Error: return QStringLiteral("unknown (check error)");
            }
            return QStringLiteral("unknown");
        };
        m_portStatus->setText(tr("TCP: %1\nUDP: %2\nNo service configuration was changed. "
                                 "In-use or unknown results require investigation before setup.")
                                  .arg(describe(result.tcp), describe(result.udp)));
    });
    connect(m_checkHealth, &QPushButton::clicked, this, &IntegrationCard::runHealthCheck);
    connect(m_review, &QPushButton::clicked, this, &IntegrationCard::review);
    connect(m_apply, &QPushButton::clicked, this, &IntegrationCard::applyIntegration);
    connect(m_remove, &QPushButton::clicked, this, &IntegrationCard::removeIntegration);
    connect(m_address, &QLineEdit::textChanged, this, [this] {
        m_portStatus->setText(tr("Not checked."));
        m_healthStatus->setText(tr("Not checked."));
        m_healthSucceeded = false;
        m_apply->setEnabled(false);
    });
    connect(m_port, qOverload<int>(&QSpinBox::valueChanged), this, [this] {
        m_portStatus->setText(tr("Not checked."));
        m_healthStatus->setText(tr("Not checked."));
        m_healthSucceeded = false;
        m_apply->setEnabled(false);
    });
}

void IntegrationCard::runHealthCheck()
{
    if (m_healthPending || m_networkPending)
        return;
    QHostAddress address;
    if (!address.setAddress(m_address->text().trimmed()) || !isLoopback(address)) {
        m_healthStatus->setText(tr("Enter a numeric loopback address and check the endpoint."));
        return;
    }
    m_healthPending = true;
    m_checkHealth->setEnabled(false);
    m_remove->setEnabled(false);
    m_healthStatus->setText(tr("Waiting for a DNS response for example.com from the configured endpoint…"));
    m_socket = new QUdpSocket(this);
    m_socket->bind(address.protocol() == QAbstractSocket::IPv4Protocol
                       ? QHostAddress(QHostAddress::LocalHost)
                       : QHostAddress(QHostAddress::LocalHostIPv6),
                   0);
    m_timer = new QTimer(this);
    m_timer->setSingleShot(true);
    connect(m_timer, &QTimer::timeout, this, [this] { finishHealthCheck(false); });
    connect(m_socket, &QUdpSocket::readyRead, this, [this] {
        while (m_socket->hasPendingDatagrams()) {
            QByteArray packet;
            packet.resize(static_cast<qsizetype>(m_socket->pendingDatagramSize()));
            QHostAddress source;
            quint16 sourcePort = 0;
            if (m_socket->readDatagram(packet.data(), packet.size(), &source, &sourcePort) >= 12
                && sourcePort == static_cast<quint16>(m_port->value())
                && (source == QHostAddress(m_address->text().trimmed()))
                && validDnsResponse(packet, m_healthQuery)) {
                finishHealthCheck(true);
                return;
            }
        }
    });
    m_healthQuery = dnsQuery();
    m_socket->writeDatagram(m_healthQuery, address, static_cast<quint16>(m_port->value()));
    m_timer->start(3000);
}

void IntegrationCard::finishHealthCheck(bool succeeded)
{
    if (!m_healthPending)
        return;
    m_healthPending = false;
    if (m_timer) {
        m_timer->stop();
        m_timer->deleteLater();
        m_timer = nullptr;
    }
    if (m_socket) {
        m_socket->deleteLater();
        m_socket = nullptr;
    }
    m_checkHealth->setEnabled(true);
    m_remove->setEnabled(!m_networkPending);
    m_healthSucceeded = succeeded;
    m_apply->setEnabled(succeeded);
    m_healthStatus->setText(succeeded
        ? tr("DNS response received for example.com. This does not verify "
             "encrypted upstream resolver selection or AdGuard Home integration.")
        : tr("No valid response at the configured loopback endpoint within 3 seconds. "
             "dnscrypt-proxy may be stopped, misconfigured, or listening on another address/port. "
             "This check did not change fallback settings."));
}

void IntegrationCard::setNetworkBusy(bool busy)
{
    m_networkPending = busy;
    m_address->setEnabled(!busy);
    m_port->setEnabled(!busy);
    m_adguardAddress->setEnabled(!busy);
    m_checkPorts->setEnabled(!busy);
    m_checkHealth->setEnabled(!busy && !m_healthPending);
    m_fallback->setEnabled(!busy);
    m_apply->setEnabled(!busy && m_healthSucceeded);
    m_remove->setEnabled(!busy && !m_healthPending);
}

void IntegrationCard::applyIntegration()
{
    if (m_networkPending || m_healthPending)
        return;
    if (!m_healthSucceeded) {
        QMessageBox::warning(this, tr("Health check required"),
                             tr("Receive a DNS response from the loopback endpoint before applying integration."));
        return;
    }
    QUrl base;
    if (!apiUrl(m_adguardAddress->text(), &base)) {
        QMessageBox::warning(this, tr("Invalid AdGuard address"),
                             tr("Enter an HTTP or HTTPS address without credentials."));
        return;
    }
    const QString backupRoot = backupDirectory();
    QJsonObject existing;
    const auto existingResult = IntegrationBackup::load(backupRoot, &existing);
    if (existingResult != IntegrationBackup::Result::NotFound) {
        QMessageBox::warning(this, tr("Previous backup exists"),
                             existingResult == IntegrationBackup::Result::Ok
                                 ? tr("Restore the previous integration before applying another one. "
                                      "The saved backup will not be overwritten.")
                                 : tr("The integration backup is unavailable or unsafe. Review it "
                                      "and the AdGuard Home configuration before applying changes."));
        return;
    }
    if (m_fallback->isChecked()) {
        if (QMessageBox::question(this, tr("Confirm explicit fallback"),
                                  tr("You selected explicit plaintext fallback, but this preview "
                                     "does not implement or enable fallback. Continue without changing "
                                     "fallback settings?"),
                                  QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel)
            != QMessageBox::Yes)
            return;
    }
    const QHostAddress endpointAddress(m_address->text().trimmed());
    const QString host = endpointAddress.protocol() == QAbstractSocket::IPv6Protocol
                             ? QStringLiteral("[%1]").arg(endpointAddress.toString())
                             : endpointAddress.toString();
    const QString endpoint = host + QStringLiteral(":") + QString::number(m_port->value());
    QMessageBox confirm(QMessageBox::Warning, tr("Confirm AdGuard integration"),
                        tr("Apply the following upstream in AdGuard Home:\n%1\n\n"
                           "A previous upstream configuration will be saved in a private local file "
                           "for restoration and will not be overwritten. "
                           "The panel requires an empty AdGuard fallback list and no upstream file; "
                           "it does not change system DNS or firewall rules. "
                           "The AdGuard API may require authentication.")
                            .arg(endpoint),
                        QMessageBox::Cancel | QMessageBox::Apply, this);
    confirm.setDefaultButton(QMessageBox::Cancel);
    if (confirm.exec() != QMessageBox::Apply)
        return;

    setNetworkBusy(true);
    m_healthStatus->setText(tr("Reading AdGuard Home DNS configuration…"));
    QNetworkRequest request(base);
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    request.setRawHeader("Accept", "application/json");
    auto *reply = m_network->get(request);
    reply->setReadBufferSize(262145);
    auto *timeout = new QTimer(reply);
    timeout->setSingleShot(true);
    connect(timeout, &QTimer::timeout, reply, &QNetworkReply::abort);
    connect(reply, &QNetworkReply::finished, this, [this, reply, endpoint, base, backupRoot] {
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        if (reply->error() != QNetworkReply::NoError || status != 200) {
            m_healthStatus->setText(status == 401 || status == 403
                ? tr("AdGuard Home requires authorization. This preview cannot provide API credentials; "
                     "use the web interface to manage upstreams.")
                : tr("Could not read AdGuard Home DNS configuration. The service may be stopped or unreachable."));
            setNetworkBusy(false);
            reply->deleteLater();
            return;
        }
        QByteArray body = reply->read(262145);
        reply->deleteLater();
        QJsonParseError error;
        QJsonDocument document = QJsonDocument::fromJson(body, &error);
        if (body.size() > 262144 || error.error != QJsonParseError::NoError || !document.isObject()) {
            m_healthStatus->setText(tr("AdGuard Home returned an unrecognized DNS configuration."));
            setNetworkBusy(false);
            return;
        }
        QJsonObject config = document.object();
        if (!config.value(QStringLiteral("upstream_dns")).isArray()) {
            m_healthStatus->setText(tr("AdGuard Home did not return a valid upstream list. "
                                       "No configuration was changed."));
            setNetworkBusy(false);
            return;
        }
        const QJsonValue upstreamFile = config.value(QStringLiteral("upstream_dns_file"));
        const QJsonValue fallback = config.value(QStringLiteral("fallback_dns"));
        if (!upstreamFile.isString() || !upstreamFile.toString().isEmpty()
            || !fallback.isArray() || !fallback.toArray().isEmpty()) {
            m_healthStatus->setText(tr("AdGuard Home has an upstream file or fallback entries, "
                                       "or their settings could not be verified. No changes were made. "
                                       "Review those settings in AdGuard Home."));
            setNetworkBusy(false);
            return;
        }
        const auto saved = IntegrationBackup::save(backupRoot, base.toString(QUrl::FullyEncoded),
                                                    endpoint, config.value(QStringLiteral("upstream_dns")).toArray());
        if (saved != IntegrationBackup::Result::Ok) {
            m_healthStatus->setText(tr("Could not save a private upstream backup, or one already exists. "
                                       "No configuration was changed. Review the backup directory."));
            setNetworkBusy(false);
            return;
        }
        QJsonArray upstreams;
        upstreams.append(endpoint);
        const QJsonObject change{{QStringLiteral("upstream_dns"), upstreams}};
        QNetworkRequest postRequest(base);
        postRequest.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
        postRequest.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
        postRequest.setRawHeader("Accept", "application/json");
        auto *post = m_network->post(postRequest,
                                     QJsonDocument(change).toJson(QJsonDocument::Compact));
        post->setReadBufferSize(65536);
        auto *postTimeout = new QTimer(post);
        postTimeout->setSingleShot(true);
        connect(postTimeout, &QTimer::timeout, post, &QNetworkReply::abort);
        connect(post, &QNetworkReply::finished, this, [this, post, endpoint, base] {
            const int postStatus = post->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
            if (post->error() == QNetworkReply::NoError && postStatus >= 200 && postStatus < 300) {
                post->deleteLater();
                m_healthStatus->setText(tr("Checking the applied AdGuard Home upstream…"));
                verifyUpstreams(m_network, base, QJsonArray{endpoint}, true, this, [this, endpoint](bool matches) {
                    m_healthStatus->setText(matches
                        ? tr("AdGuard Home reports upstream %1. Verify DNS from a client; this "
                             "does not confirm encrypted upstream selection.").arg(endpoint)
                        : tr("AdGuard Home accepted the request, but the upstream could not be verified. "
                             "The private backup was kept. Review the AdGuard interface."));
                    setNetworkBusy(false);
                });
                return;
            } else if (postStatus == 401 || postStatus == 403) {
                m_healthStatus->setText(tr("AdGuard Home rejected the change because authorization is required. "
                                           "The private backup was kept."));
            } else {
                m_healthStatus->setText(tr("The integration request failed or timed out; the change may "
                                           "have been applied. The private backup was kept. "
                                           "Review AdGuard Home before retrying."));
            }
            setNetworkBusy(false);
            post->deleteLater();
        });
        postTimeout->start(5000);
    });
    timeout->start(5000);
}

void IntegrationCard::removeIntegration()
{
    if (m_networkPending || m_healthPending)
        return;
    const QString backupRoot = backupDirectory();
    QJsonObject backup;
    const auto backupResult = IntegrationBackup::load(backupRoot, &backup);
    if (backupResult == IntegrationBackup::Result::NotFound) {
        QSettings settings;
        const bool legacy = settings.contains(QStringLiteral("integration/backup"));
        QMessageBox::information(this, tr("No restorable backup"),
                                 legacy
                                     ? tr("An older preview saved a backup without identifying its "
                                          "AdGuard Home instance. Privately inspect %1 and restore it "
                                          "manually using the AdGuard interface; it will not be sent "
                                          "to an unverified target.").arg(settings.fileName())
                                     : tr("No previous AdGuard Home upstream configuration was saved by this panel."));
        return;
    }
    if (backupResult != IntegrationBackup::Result::Ok) {
        QMessageBox::warning(this, tr("Backup unavailable"),
                             tr("The private upstream backup is invalid or inaccessible. "
                                "Review the backup and AdGuard Home configuration manually."));
        return;
    }
    QUrl base;
    if (!apiUrl(m_adguardAddress->text(), &base)) {
        QMessageBox::warning(this, tr("Invalid address"),
                             tr("Enter an HTTP or HTTPS address without credentials before restoring."));
        return;
    }
    if (base.toString(QUrl::FullyEncoded) != backup.value(QStringLiteral("api_url")).toString()) {
        QMessageBox::warning(this, tr("Different AdGuard instance"),
                             tr("The backup belongs to a different AdGuard Home API address. "
                                "Select the original address before restoring."));
        return;
    }
    if (QMessageBox::question(this, tr("Restore previous upstreams"),
                              tr("Restore the upstream configuration saved before integration? "
                                 "Saved upstreams may include plaintext entries. The panel will not "
                                 "add any additional fallback."),
                              QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel)
        != QMessageBox::Yes)
        return;
    setNetworkBusy(true);
    m_healthStatus->setText(tr("Checking current AdGuard Home upstreams before restoring…"));
    QNetworkRequest get(base);
    get.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    auto *reply = m_network->get(get);
    reply->setReadBufferSize(262145);
    auto *timeout = new QTimer(reply);
    timeout->setSingleShot(true);
    connect(timeout, &QTimer::timeout, reply, &QNetworkReply::abort);
    connect(reply, &QNetworkReply::finished, this, [this, reply, backup, base, backupRoot] {
        if (reply->error() != QNetworkReply::NoError
            || reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt() != 200) {
            m_healthStatus->setText(tr("Could not read the current configuration to restore it."));
            setNetworkBusy(false);
            reply->deleteLater();
            return;
        }
        QJsonParseError error;
        const QByteArray body = reply->read(262145);
        const QJsonDocument document = QJsonDocument::fromJson(body, &error);
        reply->deleteLater();
        if (body.size() > 262144 || error.error != QJsonParseError::NoError || !document.isObject()) {
            m_healthStatus->setText(tr("AdGuard Home returned an unrecognized configuration."));
            setNetworkBusy(false);
            return;
        }
        QJsonObject config = document.object();
        const QJsonArray expected{backup.value(QStringLiteral("endpoint"))};
        const QJsonValue upstreamFile = config.value(QStringLiteral("upstream_dns_file"));
        if (!config.value(QStringLiteral("upstream_dns")).isArray()
            || config.value(QStringLiteral("upstream_dns")).toArray() != expected
            || !upstreamFile.isString() || !upstreamFile.toString().isEmpty()) {
            m_healthStatus->setText(tr("AdGuard Home upstreams changed since integration was applied, "
                                       "or an upstream file is active or unknown. Nothing was restored; "
                                       "review the configuration manually."));
            setNetworkBusy(false);
            return;
        }
        const QJsonObject change{{QStringLiteral("upstream_dns"), backup.value(QStringLiteral("upstream_dns"))}};
        QNetworkRequest post(base);
        post.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
        post.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
        auto *saved = m_network->post(post, QJsonDocument(change).toJson(QJsonDocument::Compact));
        saved->setReadBufferSize(65536);
        auto *postTimeout = new QTimer(saved);
        postTimeout->setSingleShot(true);
        connect(postTimeout, &QTimer::timeout, saved, &QNetworkReply::abort);
        connect(saved, &QNetworkReply::finished, this, [this, saved, backupRoot, backup, base] {
            const int status = saved->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
            if (saved->error() == QNetworkReply::NoError && status >= 200 && status < 300) {
                saved->deleteLater();
                m_healthStatus->setText(tr("Checking the restored AdGuard Home upstreams…"));
                verifyUpstreams(m_network, base, backup.value(QStringLiteral("upstream_dns")).toArray(),
                                false, this, [this, backupRoot](bool matches) {
                    if (!matches)
                        m_healthStatus->setText(tr("AdGuard Home accepted the restore, but the upstreams "
                                                   "could not be verified. The private backup was kept."));
                    else if (IntegrationBackup::remove(backupRoot) == IntegrationBackup::Result::Ok)
                        m_healthStatus->setText(tr("Previous AdGuard Home upstreams restored and verified."));
                    else
                        m_healthStatus->setText(tr("Restored upstreams were verified, but the private "
                                                   "backup could not be removed. Review it manually."));
                    setNetworkBusy(false);
                });
                return;
            } else {
                m_healthStatus->setText(tr("The restore request failed or timed out; the change may have "
                                           "been applied. The private backup was kept. Review the AdGuard interface."));
            }
            setNetworkBusy(false);
            saved->deleteLater();
        });
        postTimeout->start(5000);
    });
    timeout->start(5000);
}

void IntegrationCard::review()
{
    const QString address = m_address->text().trimmed();
    QMessageBox review(QMessageBox::Information, tr("Review integration setup"),
                       tr("Planned query path:\n"
                          "client -> AdGuard Home -> dnscrypt-proxy (%1:%2) -> selected upstream resolver\n\n"
                          "Setup would configure only AdGuard Home's upstream to the loopback endpoint. "
                          "It would not alter system DNS, firewall rules, or plaintext fallback settings.\n\n"
                          "Stopping dnscrypt-proxy would break this path. Removing dnscrypt-proxy would "
                          "remove it, while AdGuard Home should be restored so it does not "
                          "silently attempt an unavailable endpoint.\n\n"
                          "Apply and restore both require explicit confirmation.")
                            .arg(address, QString::number(m_port->value())),
                       QMessageBox::Close, this);
    review.exec();
}
