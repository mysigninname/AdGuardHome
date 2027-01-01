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
    : PortCheckCard(detectServiceBackend(), parent)
{
}

PortCheckCard::PortCheckCard(const ServiceBackend &backend, QWidget *parent)
    : QGroupBox(tr("Check DNS port"), parent), m_address(new QLineEdit(QStringLiteral("127.0.0.1"), this)),
      m_port(new QSpinBox(this)), m_result(new QLabel(tr("Not checked."), this)),
      m_check(new QPushButton(tr("Check TCP and UDP"), this)),
      m_authorized(new QPushButton(tr("Check with authorization…"), this)), m_backend(backend)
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
        m_requiresAuthorization = false;
        m_result->setText(tr("Not checked."));
        m_check->setText(tr("Check TCP and UDP"));
        m_check->setEnabled(true);
        m_authorized->setText(tr("Check with authorization…"));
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
    const auto describe = [this, authorized](const PortResult &value) {
        switch (value.state) {
        case PortState::Available:
            return tr("Available at the time of the check");
        case PortState::InUse:
            return tr("In use. Choose another address or port, or stop the conflicting service if appropriate.");
        case PortState::PermissionDenied:
            return authorized
                ? tr("Unknown: permission denied even after authorization. Check system security restrictions.")
                : tr("Unknown: permission denied. An unprivileged check cannot establish availability.");
        case PortState::Error:
            return tr("Unknown: %1. Check that the address belongs to this machine and the protocol is supported.")
                .arg(QString::fromLocal8Bit(std::strerror(value.errorCode)));
        }
        return tr("Unknown");
    };
    m_requiresAuthorization = authorized || result.tcp.state == PortState::PermissionDenied
        || result.udp.state == PortState::PermissionDenied;
    m_check->setEnabled(!m_requiresAuthorization);
    m_check->setText(m_requiresAuthorization ? tr("Unprivileged check unavailable")
                                             : tr("Check TCP and UDP"));
    m_authorized->setText(authorized ? tr("Check again with authorization…")
                                     : tr("Check with authorization…"));
    m_authorized->setEnabled(m_requiresAuthorization);
    const QString method = authorized
        ? tr("Checked with authorization. To repeat this check, use “Check again with authorization”.\n\n")
        : m_requiresAuthorization
            ? tr("An authorized check is needed. Use “Check with authorization”.\n\n")
            : QString();
    m_result->setText(method + tr("TCP: %1\nUDP: %2\n\nCheck again immediately before applying changes; "
                                  "the port may become occupied at any time.")
                                   .arg(describe(result.tcp), describe(result.udp)));
}

void PortCheckCard::checkAuthorized()
{
    QHostAddress address;
    if (!address.setAddress(m_address->text().trimmed())) {
        m_result->setText(tr("Enter a numeric IPv4 or IPv6 address."));
        return;
    }
    const QString appDir = qEnvironmentVariable("APPDIR");
    const QString bundledHelper = appDir.isEmpty()
        ? QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("dns-control-helper"))
        : QDir(appDir).filePath(QStringLiteral("bin/dns-control-helper"));
    const QString helper = QFileInfo(m_backend.privilegedHelper).isExecutable()
        ? m_backend.privilegedHelper : bundledHelper;
    const QString pkexec = m_backend.authorizationProgram;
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
    connect(process, &QProcess::readyReadStandardError, process, [process] {
        QByteArray diagnostic = process->property("diagnostic").toByteArray();
        diagnostic.append(process->readAllStandardError());
        process->setProperty("diagnostic", diagnostic.left(8192));
    });
    connect(process, &QProcess::readyReadStandardOutput, process, [process] {
        QByteArray output = process->property("output").toByteArray();
        output.append(process->readAllStandardOutput());
        if (output.size() > 4096) {
            process->setProperty("oversized", true);
            process->kill();
        }
        process->setProperty("output", output.left(4096));
    });
    auto *timer = new QTimer(process);
    timer->setSingleShot(true);
    connect(timer, &QTimer::timeout, process, [process] {
        process->setProperty("timedOut", true);
        process->kill();
    });
    const auto finish = [this, process, appDir](bool started) {
        m_address->setEnabled(true);
        m_port->setEnabled(true);
        m_check->setEnabled(!m_requiresAuthorization);
        const QByteArray output = process->property("output").toByteArray()
            + process->readAllStandardOutput();
        const QByteArray diagnostic = process->property("diagnostic").toByteArray()
            + process->readAllStandardError();
        const QRegularExpression expression(QStringLiteral("\\A([0-3]) ([0-9]{1,4}) ([0-3]) ([0-9]{1,4})\\n\\z"));
        const auto match = expression.match(QString::fromLatin1(output));
        if (!started || process->exitStatus() != QProcess::NormalExit || process->exitCode() != 0
            || process->property("oversized").toBool() || !match.hasMatch()) {
            QString reason;
            if (!started)
                reason = tr("The authorization program could not be started.");
            else if (process->property("timedOut").toBool())
                reason = tr("The authorization or port check timed out.");
            else if (process->exitStatus() != QProcess::NormalExit)
                reason = tr("The authorization program or helper terminated unexpectedly.");
            else if (process->exitCode() == 126)
                reason = tr("The authentication dialog was dismissed.");
            else if (process->exitCode() == 127)
                reason = tr("pkexec could not authorize or execute the helper.");
            else if (process->exitCode() == 77)
                reason = tr("The helper did not receive administrator privileges.");
            else if (process->exitCode() == 64)
                reason = tr("The helper rejected the port-check request. The application and helper may not match.");
            else if (process->exitCode() == 0)
                reason = tr("The helper returned an unrecognized port-check response.");
            else
                reason = tr("The authorization program or helper failed.");
            if (diagnostic.contains("symbol lookup error")
                || diagnostic.contains("error while loading shared libraries"))
                reason += tr(" The helper's runtime libraries could not be loaded correctly.");
            if (!appDir.isEmpty() && (diagnostic.contains("Permission denied")
                                      || diagnostic.contains("No such file")
                                      || diagnostic.contains("Error executing"))) {
                reason += tr(" The AppImage helper may be inaccessible through its mounted filesystem. "
                             "Try launching this AppImage with APPIMAGE_EXTRACT_AND_RUN=1, then retry. "
                             "Do not run the GUI as root.");
            }
            if (started && process->exitStatus() == QProcess::NormalExit)
                reason += tr(" Exit code: %1.").arg(process->exitCode());
            m_result->setText(reason + tr(" The port remains unknown. "
                "Check whether pkexec /usr/bin/id works in a terminal; "
                "if it does, authorization is available but the AppImage helper still needs investigation."));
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
