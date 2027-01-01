#include "portcheckcard.h"
#include "advicebutton.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QFormLayout>
#include <QHostAddress>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QSpinBox>
#include <QTimer>
#include <QVBoxLayout>

#include <cstring>

PortCheckCard::PortCheckCard(QWidget *parent)
    : QGroupBox(tr("Check DNS port"), parent), m_address(new QLineEdit(QStringLiteral("127.0.0.1"), this)),
      m_port(new QSpinBox(this)), m_result(new QLabel(tr("Not checked."), this)),
      m_check(new QPushButton(tr("Check TCP and UDP"), this)),
      m_authorized(new QPushButton(tr("Check with authorization…"), this))
{
    auto *layout = new QVBoxLayout(this);
    auto *form = new QFormLayout;
    m_address->setAccessibleName(tr("DNS listen address"));
    m_port->setAccessibleName(tr("DNS listen port"));
    m_port->setRange(1, 65535);
    m_port->setValue(53);
    form->addRow(tr("Listen &IP address:"), m_address);
    form->addRow(tr("Listen &port:"), m_port);
    layout->addLayout(form);
    m_check->setProperty("primaryAction", true);
    connect(m_check, &QPushButton::clicked, this, &PortCheckCard::check);
    layout->addWidget(m_check);
    m_authorized->setEnabled(false);
    connect(m_authorized, &QPushButton::clicked, this, &PortCheckCard::checkAuthorized);
    layout->addWidget(m_authorized);
    m_result->setAccessibleName(tr("DNS port check result"));
    m_result->setTextFormat(Qt::PlainText);
    m_result->setWordWrap(true);
    m_result->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    layout->addWidget(m_result);
    layout->addWidget(adviceButton(tr("Checking DNS ports"),
        tr("Port 53 may already be used by another DNS service, including a local resolver. "
           "Check each intended listen address separately. IPv6 checks use IPv6-only sockets; "
           "also check IPv4 if using a dual-stack listener. Results are momentary and do not "
           "reserve the port or change system DNS."), this));
    const auto invalidate = [this] {
        m_result->setText(tr("Not checked."));
        m_authorized->setEnabled(false);
    };
    connect(m_address, &QLineEdit::textChanged, this, invalidate);
    connect(m_port, qOverload<int>(&QSpinBox::valueChanged), this,
            [invalidate] { invalidate(); });
}

void PortCheckCard::check()
{
    QHostAddress address;
    if (!address.setAddress(m_address->text().trimmed())) {
        m_result->setText(tr("Enter a numeric IPv4 or IPv6 address, such as 127.0.0.1 or ::1."));
        return;
    }
    showResult(checkDnsPort(address, static_cast<quint16>(m_port->value())), false);
}

void PortCheckCard::showResult(const PortCheck &result, bool authorized)
{
    const auto describe = [this](const PortResult &value) {
        switch (value.state) {
        case PortState::Available:
            return tr("Available at the time of the check");
        case PortState::InUse:
            return tr("In use. Choose another address or port, or stop the conflicting service if appropriate.");
        case PortState::PermissionDenied:
            return tr("Unknown: permission denied. An unprivileged check cannot establish availability.");
        case PortState::Error:
            return tr("Unknown: %1. Check that the address belongs to this machine and the protocol is supported.")
                .arg(QString::fromLocal8Bit(std::strerror(value.errorCode)));
        }
        return tr("Unknown");
    };
    m_result->setText(tr("TCP: %1\nUDP: %2\n\nCheck again immediately before applying changes; "
                         "the port may become occupied at any time.")
                          .arg(describe(result.tcp), describe(result.udp)));
    m_authorized->setEnabled(!authorized && (result.tcp.state == PortState::PermissionDenied
                                              || result.udp.state == PortState::PermissionDenied));
}

void PortCheckCard::checkAuthorized()
{
    QHostAddress address;
    if (!address.setAddress(m_address->text().trimmed())) {
        m_result->setText(tr("Enter a numeric IPv4 or IPv6 address."));
        return;
    }
    const QString appDir = qEnvironmentVariable("APPDIR");
    const QString helper = appDir.isEmpty()
        ? QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("dns-control-helper"))
        : QDir(appDir).filePath(QStringLiteral("bin/dns-control-helper"));
    const QString pkexec = QStringLiteral("/usr/bin/pkexec");
    if (!QFileInfo(helper).isExecutable() || !QFileInfo(pkexec).isExecutable()) {
        m_result->setText(tr("Authorization is unavailable: the privileged helper or pkexec was not found. "
                             "The port remains unknown."));
        return;
    }
    if (QMessageBox::question(this, tr("Authorize port check"),
                              tr("Request authorization to briefly bind TCP and UDP on %1:%2?\n\n"
                                 "This does not listen for requests, reserve the port, or change configuration.")
                                  .arg(address.toString()).arg(m_port->value()),
                              QMessageBox::Yes | QMessageBox::No, QMessageBox::No)
        != QMessageBox::Yes)
        return;

    m_address->setEnabled(false);
    m_port->setEnabled(false);
    m_check->setEnabled(false);
    m_authorized->setEnabled(false);
    m_result->setText(tr("Waiting for authorization and checking ports…"));
    auto *process = new QProcess(this);
    process->setStandardInputFile(QProcess::nullDevice());
    process->setStandardErrorFile(QProcess::nullDevice());
    auto *timer = new QTimer(process);
    timer->setSingleShot(true);
    connect(timer, &QTimer::timeout, process, &QProcess::kill);
    const auto finish = [this, process](bool started) {
        m_address->setEnabled(true);
        m_port->setEnabled(true);
        m_check->setEnabled(true);
        const QByteArray output = process->readAllStandardOutput();
        const QRegularExpression expression(QStringLiteral("\\A([0-3]) ([0-9]{1,4}) ([0-3]) ([0-9]{1,4})\\n\\z"));
        const auto match = expression.match(QString::fromLatin1(output));
        if (!started || process->exitStatus() != QProcess::NormalExit || process->exitCode() != 0
            || !match.hasMatch()) {
            m_result->setText(tr("Authorization was cancelled or the port check failed. "
                                 "The port remains unknown; check your authorization setup and retry."));
            m_authorized->setEnabled(true);
        } else {
            showResult({{static_cast<PortState>(match.captured(1).toInt()), match.captured(2).toInt()},
                        {static_cast<PortState>(match.captured(3).toInt()), match.captured(4).toInt()}}, true);
        }
        process->deleteLater();
    };
    connect(process, &QProcess::errorOccurred, this, [finish](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart)
            finish(false);
    });
    connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this, [finish](int, QProcess::ExitStatus) { finish(true); });
    process->start(pkexec, {helper, QStringLiteral("check-port"), address.toString(),
                            QString::number(m_port->value())});
    timer->start(120000);
}
