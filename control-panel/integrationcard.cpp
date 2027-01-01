#include "integrationcard.h"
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
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QSettings>

#include <cstring>

namespace {
bool isLoopback(const QHostAddress &address)
{
    return address.protocol() == QAbstractSocket::IPv4Protocol
            ? address == QHostAddress(QHostAddress::LocalHost)
            : address == QHostAddress(QHostAddress::LocalHostIPv6);
}

QByteArray dnsQuery()
{
    QByteArray packet(
        "\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        "\x07integr\x04test\x00\x00\x01\x00\x01",
        30);
    return packet;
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
    auto *layout = new QVBoxLayout(this);
    auto *help = new QLabel(tr("Guided integration makes AdGuard Home forward DNS to "
                               "dnscrypt-proxy at a configurable local address and port. "
                               "Apply requires a successful DNS reachability check. "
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
    if (m_healthPending)
        return;
    QHostAddress address;
    if (!address.setAddress(m_address->text().trimmed()) || !isLoopback(address)) {
        m_healthStatus->setText(tr("Enter a numeric loopback address and check the endpoint."));
        return;
    }
    m_healthPending = true;
    m_checkHealth->setEnabled(false);
    m_healthStatus->setText(tr("Waiting for a DNS response from dnscrypt-proxy…"));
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
                && packet.size() >= 12
                && packet.at(0) == static_cast<char>(0)
                && packet.at(1) == static_cast<char>(0)
                && (static_cast<unsigned char>(packet.at(2)) & 0x80) != 0) {
                finishHealthCheck(true);
                return;
            }
        }
    });
    m_socket->writeDatagram(dnsQuery(), address, static_cast<quint16>(m_port->value()));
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
    m_healthSucceeded = succeeded;
    m_apply->setEnabled(succeeded);
    m_healthStatus->setText(succeeded
        ? tr("DNS response received. This proves only UDP reachability; it does not verify "
             "encrypted upstream resolver selection or AdGuard Home integration.")
        : tr("No valid response at the configured loopback endpoint within 3 seconds. "
             "dnscrypt-proxy may be stopped, misconfigured, or listening on another address/port. "
             "No fallback is enabled."));
}

void IntegrationCard::applyIntegration()
{
    if (!m_healthSucceeded) {
        QMessageBox::warning(this, tr("Health check required"),
                             tr("Receive a DNS response from the loopback endpoint before applying integration."));
        return;
    }
    QUrl base = QUrl::fromUserInput(m_adguardAddress->text().trimmed());
    if (!base.isValid() || (base.scheme() != QLatin1String("http")
                            && base.scheme() != QLatin1String("https"))
        || base.host().isEmpty() || !base.userInfo().isEmpty()
        || base.hasQuery() || base.hasFragment()) {
        QMessageBox::warning(this, tr("Invalid AdGuard address"),
                             tr("Enter an HTTP or HTTPS address without credentials."));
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
    const QString endpoint = m_address->text().trimmed() + QStringLiteral(":")
                               + QString::number(m_port->value());
    QMessageBox confirm(QMessageBox::Warning, tr("Confirm AdGuard integration"),
                        tr("Apply the following upstream in AdGuard Home:\n%1\n\n"
                           "A previous upstream configuration will be saved locally for restoration. "
                           "The panel does not add plaintext fallback, change system DNS, or change "
                           "firewall rules. The AdGuard API may require authentication.")
                            .arg(endpoint),
                        QMessageBox::Cancel | QMessageBox::Apply, this);
    confirm.setDefaultButton(QMessageBox::Cancel);
    if (confirm.exec() != QMessageBox::Apply)
        return;

    m_apply->setEnabled(false);
    m_healthStatus->setText(tr("Reading AdGuard Home DNS configuration…"));
    QString path = base.path();
    if (!path.endsWith(QLatin1Char('/')))
        path.append(QLatin1Char('/'));
    base.setPath(path + QStringLiteral("control/dns_config"));
    QNetworkRequest request(base);
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    request.setRawHeader("Accept", "application/json");
    auto *reply = m_network->get(request);
    auto *timeout = new QTimer(reply);
    timeout->setSingleShot(true);
    connect(timeout, &QTimer::timeout, reply, &QNetworkReply::abort);
    connect(reply, &QNetworkReply::finished, this, [this, reply, endpoint, base] {
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        if (reply->error() != QNetworkReply::NoError || status != 200) {
            m_healthStatus->setText(status == 401 || status == 403
                ? tr("AdGuard Home requires authorization. Sign in through its web interface before applying.")
                : tr("Could not read AdGuard Home DNS configuration. The service may be stopped or unreachable."));
            m_apply->setEnabled(m_healthSucceeded);
            reply->deleteLater();
            return;
        }
        QByteArray body = reply->read(262145);
        reply->deleteLater();
        QJsonParseError error;
        QJsonDocument document = QJsonDocument::fromJson(body, &error);
        if (error.error != QJsonParseError::NoError || !document.isObject()) {
            m_healthStatus->setText(tr("AdGuard Home returned an unrecognized DNS configuration."));
            m_apply->setEnabled(m_healthSucceeded);
            return;
        }
        QJsonObject config = document.object();
        QJsonObject backup;
        if (config.contains(QStringLiteral("upstream_dns"))) {
            backup.insert(QStringLiteral("upstream_dns"), config.value(QStringLiteral("upstream_dns")));
        } else {
            backup.insert(QStringLiteral("upstream_dns"), QJsonArray());
        }
        QSettings().setValue(QStringLiteral("integration/backup"), QString::fromUtf8(
                                 QJsonDocument(backup).toJson(QJsonDocument::Compact)));
        QJsonArray upstreams;
        upstreams.append(endpoint);
        config.insert(QStringLiteral("upstream_dns"), upstreams);
        QNetworkRequest postRequest(base);
        postRequest.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
        postRequest.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
        postRequest.setRawHeader("Accept", "application/json");
        auto *post = m_network->post(postRequest,
                                     QJsonDocument(config).toJson(QJsonDocument::Compact));
        auto *postTimeout = new QTimer(post);
        postTimeout->setSingleShot(true);
        connect(postTimeout, &QTimer::timeout, post, &QNetworkReply::abort);
        connect(post, &QNetworkReply::finished, this, [this, post, endpoint] {
            const int postStatus = post->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
            if (post->error() == QNetworkReply::NoError && postStatus >= 200 && postStatus < 300) {
                m_healthStatus->setText(tr("AdGuard Home integration applied: upstream %1. "
                                           "Verify DNS from a client and keep fallback disabled.")
                                            .arg(endpoint));
            } else if (postStatus == 401 || postStatus == 403) {
                m_healthStatus->setText(tr("AdGuard Home rejected the change because authorization is required."));
            } else {
                m_healthStatus->setText(tr("AdGuard Home did not apply the integration. "
                                           "No system DNS or firewall changes were made."));
            }
            m_apply->setEnabled(m_healthSucceeded);
            post->deleteLater();
        });
        postTimeout->start(5000);
    });
    timeout->start(5000);
}

void IntegrationCard::removeIntegration()
{
    QSettings settings;
    const QString backupText = settings.value(QStringLiteral("integration/backup")).toString();
    if (backupText.isEmpty()) {
        QMessageBox::information(this, tr("No backup available"),
                                 tr("No previous AdGuard Home upstream configuration was saved by this panel."));
        return;
    }
    QUrl base = QUrl::fromUserInput(m_adguardAddress->text().trimmed());
    if (!base.isValid() || base.host().isEmpty()) {
        QMessageBox::warning(this, tr("Invalid address"),
                             tr("Enter the AdGuard Home API address before restoring."));
        return;
    }
    if (QMessageBox::question(this, tr("Restore previous upstreams"),
                              tr("Restore the upstream configuration saved before integration? "
                                 "The service will not add any plaintext fallback."),
                              QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel)
        != QMessageBox::Yes)
        return;
    QJsonParseError error;
    const QJsonDocument backup = QJsonDocument::fromJson(backupText.toUtf8(), &error);
    if (error.error != QJsonParseError::NoError || !backup.isObject()) {
        QMessageBox::warning(this, tr("Invalid backup"),
                             tr("The saved upstream backup could not be read."));
        return;
    }
    QString path = base.path();
    if (!path.endsWith(QLatin1Char('/')))
        path.append(QLatin1Char('/'));
    base.setPath(path + QStringLiteral("control/dns_config"));
    QNetworkRequest get(base);
    get.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    auto *reply = m_network->get(get);
    auto *timeout = new QTimer(reply);
    timeout->setSingleShot(true);
    connect(timeout, &QTimer::timeout, reply, &QNetworkReply::abort);
    connect(reply, &QNetworkReply::finished, this, [this, reply, backup, base] {
        if (reply->error() != QNetworkReply::NoError
            || reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt() != 200) {
            m_healthStatus->setText(tr("Could not read the current configuration to restore it."));
            reply->deleteLater();
            return;
        }
        QJsonParseError error;
        QJsonDocument document = QJsonDocument::fromJson(reply->read(262145), &error);
        reply->deleteLater();
        if (error.error != QJsonParseError::NoError || !document.isObject()) {
            m_healthStatus->setText(tr("AdGuard Home returned an unrecognized configuration."));
            return;
        }
        QJsonObject config = document.object();
        config.insert(QStringLiteral("upstream_dns"),
                      backup.object().value(QStringLiteral("upstream_dns")));
        QNetworkRequest post(base);
        post.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
        auto *saved = m_network->post(post, QJsonDocument(config).toJson(QJsonDocument::Compact));
        connect(saved, &QNetworkReply::finished, this, [this, saved] {
            const int status = saved->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
            if (saved->error() == QNetworkReply::NoError && status >= 200 && status < 300) {
                QSettings().remove(QStringLiteral("integration/backup"));
                m_healthStatus->setText(tr("Previous AdGuard Home upstreams restored."));
            } else {
                m_healthStatus->setText(tr("Could not restore previous upstreams. Review the AdGuard interface."));
            }
            saved->deleteLater();
        });
    });
    timeout->start(5000);
}

void IntegrationCard::review()
{
    const QString address = m_address->text().trimmed();
    QMessageBox review(QMessageBox::Information, tr("Review integration setup"),
                       tr("Planned query path:\n"
                          "client -> AdGuard Home -> dnscrypt-proxy (%1:%2) -> selected encrypted resolver\n\n"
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
