#include "servicecard.h"
#include "servicestatus.h"

#include <QDir>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QLabel>
#include <QMessageBox>
#include <QProcess>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>
#include <QCheckBox>
#include <QPlainTextEdit>
#include <QDialog>
#include <QDialogButtonBox>

ServiceCard::ServiceCard(const QString &name, ServiceId service, const ServiceBackend &backend,
                         QWidget *parent)
    : QGroupBox(name, parent), m_service(service), m_backend(backend),
      m_status(new QLabel(tr("Checking…"), this)),
      m_start(new QPushButton(tr("Start"), this)), m_stop(new QPushButton(tr("Stop"), this)),
      m_restart(new QPushButton(tr("Restart"), this)),
      m_refresh(new QPushButton(tr("Refresh"), this)),
      m_logs(new QPushButton(tr("View logs…"), this)),
      m_uninstall(new QPushButton(tr("Uninstall…"), this)),
      m_clearCache(new QPushButton(tr("Clear DNS cache…"), this)), m_timer(new QTimer(this))
{
    auto *layout = new QVBoxLayout(this);
    m_status->setWordWrap(true);
    m_status->setTextInteractionFlags(Qt::TextSelectableByMouse);
    layout->addWidget(m_status);

    auto *indicators = new QGroupBox(tr("Service indicator"), this);
    auto *indicatorLayout = new QHBoxLayout(indicators);
    m_indicator = new QLabel(indicators);
    m_indicator->setObjectName(QStringLiteral("serviceIndicator"));
    m_indicator->setFixedSize(16, 16);
    m_indicatorText = new QLabel(tr("Status unknown"), indicators);
    indicatorLayout->addWidget(m_indicator);
    indicatorLayout->addWidget(m_indicatorText);
    indicatorLayout->addStretch();
    layout->addWidget(indicators);
    m_flashTimer = new QTimer(this);
    m_flashTimer->setInterval(750);
    connect(m_flashTimer, &QTimer::timeout, this, [this] {
        m_flashBright = !m_flashBright;
        updateIndicator();
    });

    auto *buttons = new QHBoxLayout;
    buttons->addWidget(m_start);
    buttons->addWidget(m_stop);
    buttons->addWidget(m_restart);
    buttons->addWidget(m_refresh);
    buttons->addWidget(m_logs);
    buttons->addWidget(m_uninstall);
    buttons->addStretch();
    layout->addLayout(buttons);
    if (m_service == ServiceId::DnscryptProxy) {
        m_clearCache->setObjectName(QStringLiteral("clearDnscryptCache"));
        m_clearCache->setToolTip(tr("Restarts dnscrypt-proxy to clear its in-memory DNS cache."));
        layout->addWidget(m_clearCache);
        connect(m_clearCache, &QPushButton::clicked, this, &ServiceCard::clearDnsCache);
    } else {
        m_clearCache->hide();
    }

    connect(m_start, &QPushButton::clicked, this, [this] { runAction(ServiceAction::Start); });
    connect(m_stop, &QPushButton::clicked, this, [this] { runAction(ServiceAction::Stop); });
    connect(m_restart, &QPushButton::clicked, this, [this] { runAction(ServiceAction::Restart); });
    connect(m_refresh, &QPushButton::clicked, this, &ServiceCard::refresh);
    connect(m_logs, &QPushButton::clicked, this, &ServiceCard::showLogs);
    connect(m_uninstall, &QPushButton::clicked, this, &ServiceCard::runUninstall);
    connect(m_timer, &QTimer::timeout, this, &ServiceCard::refresh);
    m_timer->start(10000);
    setBusy(false);
    refresh();
}

bool ServiceCard::isBusy() const
{
    return m_busy;
}

void ServiceCard::setBackend(const ServiceBackend &backend)
{
    if (m_busy)
        return;
    m_backend = backend;
    m_available = false;
    m_state.clear();
    refresh();
}

void ServiceCard::setBusy(bool busy)
{
    m_busy = busy;
    m_start->setEnabled(!busy && m_available && m_state != QLatin1String("running")
                        && m_state != QLatin1String("active"));
    m_stop->setEnabled(!busy && m_available && m_state != QLatin1String("stopped")
                       && m_state != QLatin1String("inactive"));
    m_restart->setEnabled(!busy && m_available);
    m_logs->setEnabled(!busy);
    m_uninstall->setEnabled(!busy && m_available);
    m_refresh->setEnabled(!busy);
    m_clearCache->setEnabled(!busy && m_available
                             && (m_state == QLatin1String("running") || m_state == QLatin1String("active")));
    updateIndicator();
}

void ServiceCard::updateIndicator()
{
    const bool running = m_state == QLatin1String("running") || m_state == QLatin1String("active");
    const bool stopped = m_state == QLatin1String("stopped") || m_state == QLatin1String("inactive")
                         || m_state == QLatin1String("failed") || m_state == QLatin1String("not-found");
    QString color = QStringLiteral("#8b949e");
    if (running) {
        color = m_flashBright ? QStringLiteral("#2ea043") : QStringLiteral("#164b24");
        if (!m_flashTimer->isActive())
            m_flashTimer->start();
    } else {
        m_flashTimer->stop();
        m_flashBright = true;
        if (stopped)
            color = QStringLiteral("#da3633");
    }
    const QString state = running ? QStringLiteral("running")
                                 : stopped ? QStringLiteral("stopped") : QStringLiteral("unknown");
    m_indicator->setProperty("serviceState", state);
    m_indicator->setProperty("indicatorColor", color);
    m_indicator->setStyleSheet(QStringLiteral("background-color: %1; border-radius: 8px;").arg(color));
    const QString text = running ? tr("Running") : stopped ? tr("Not running") : tr("Status unknown");
    m_indicatorText->setText(text);
    m_indicator->setAccessibleName(text);
}

void ServiceCard::refresh()
{
    if (m_busy)
        return;
    m_state.clear();
    if (m_backend.init == InitSystem::Unknown || m_backend.program.isEmpty()) {
        m_available = false;
        m_status->setText(tr("Unable to identify a supported active service manager or find its tools. "
                             "Manage this service with your system tools."));
        setBusy(false);
        return;
    }

    m_status->setText(tr("Checking…"));
    setBusy(true);
    if (m_backend.init == InitSystem::SysVinit) {
        const QFileInfo script(QDir(m_backend.initScriptDirectory).filePath(serviceName(m_service)));
        if (!script.exists()) {
            m_available = false;
            m_state = QStringLiteral("not-found");
            m_status->setText(tr("Service script not found at %1. The service may not be installed "
                                 "for SysVinit, or a different service manager may be active. "
                                 "Check the selected manager and use the installation section if needed.")
                                  .arg(script.filePath()));
            setBusy(false);
            return;
        }
        if (!script.isFile() || !script.isExecutable()) {
            m_available = false;
            m_status->setText(tr("The service script is not executable. Check its installation "
                                 "and permissions."));
            setBusy(false);
            return;
        }
    }
    if (m_backend.init == InitSystem::OpenRC) {
        auto *check = new QProcess(this);
        auto *timeout = new QTimer(check);
        timeout->setSingleShot(true);
        connect(timeout, &QTimer::timeout, check, &QProcess::kill);
        connect(check, &QProcess::errorOccurred, this, [this, check](QProcess::ProcessError error) {
            if (error != QProcess::FailedToStart)
                return;
            check->deleteLater();
            m_available = false;
            m_status->setText(tr("Could not check the OpenRC service. Check the service manager."));
            setBusy(false);
        });
        connect(check, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
                [this, check](int code, QProcess::ExitStatus status) {
            check->deleteLater();
            if (status != QProcess::NormalExit || (code != 0 && code != 1)) {
                m_available = false;
                m_status->setText(tr("Could not check the OpenRC service. Check the service manager."));
                setBusy(false);
            } else if (code == 1) {
                m_available = false;
                m_state = QStringLiteral("not-found");
                m_status->setText(tr("Service not found. Install it separately, then refresh."));
                setBusy(false);
            } else {
                startStatus();
            }
        });
        check->start(m_backend.program, {QStringLiteral("--exists"), serviceName(m_service)});
        timeout->start(5000);
        return;
    }
    startStatus();
}

void ServiceCard::startStatus()
{
    auto *process = new QProcess(this);
    auto *timeout = new QTimer(process);
    timeout->setSingleShot(true);
    connect(timeout, &QTimer::timeout, process, &QProcess::kill);
    connect(process, &QProcess::errorOccurred, this, [this, process](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart)
            finishStatus(process, false);
    });
    connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this, process](int, QProcess::ExitStatus) { finishStatus(process, true); });
    const auto command = statusCommand(m_backend, m_service);
    process->start(command.program, command.arguments);
    timeout->start(5000);
}

void ServiceCard::finishStatus(QProcess *process, bool started)
{
    m_available = false;
    m_state.clear();
    const auto status = parseInitStatus(m_backend.init, process->readAllStandardOutput(),
                                        started && process->exitStatus() == QProcess::NormalExit,
                                        process->exitCode());
    if (status.kind == ServiceStatus::Loaded) {
        m_available = true;
        m_state = status.activeState;
        if (status.activeState == QLatin1String("unknown")) {
            m_status->setText(tr("Service state is unknown. Check the service using your system tools."));
        } else {
            m_status->setText(tr("Service state: %1").arg(status.activeState.toHtmlEscaped()));
        }
    } else if (status.kind == ServiceStatus::NotFound) {
        m_state = QStringLiteral("not-found");
        m_status->setText(tr("Service not found. Install it separately, then refresh."));
    } else {
        m_status->setText(tr("Unable to read service status. Check that the service manager is "
                             "running and accessible."));
    }
    process->deleteLater();
    setBusy(false);
}

void ServiceCard::showLogs()
{
    QDialog dialog(this);
    dialog.setWindowTitle(tr("%1 logs").arg(title()));
    dialog.resize(760, 500);
    auto *layout = new QVBoxLayout(&dialog);
    auto *warning = new QLabel(tr("Logs may contain sensitive configuration or network information. "
                                  "Review them carefully before sharing. The panel shows at most "
                                  "64 KiB and does not expose credentials entered elsewhere."), &dialog);
    warning->setWordWrap(true);
    layout->addWidget(warning);
    auto *text = new QPlainTextEdit(&dialog);
    text->setReadOnly(true);
    text->setAccessibleName(tr("Service log output"));
    text->setPlainText(tr("Reading logs…"));
    layout->addWidget(text);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, &dialog);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);

    auto *process = new QProcess(&dialog);
    process->setStandardInputFile(QProcess::nullDevice());
    process->setStandardErrorFile(QProcess::nullDevice());
    QByteArray output;
    connect(process, &QProcess::readyReadStandardOutput, &dialog, [process, &output] {
        output.append(process->read(65536));
        if (output.size() > 65536)
            output = output.right(65536);
    });
    auto *timeout = new QTimer(process);
    timeout->setSingleShot(true);
    connect(timeout, &QTimer::timeout, process, &QProcess::kill);
    int timeoutMs = 5000;
    connect(process, &QProcess::errorOccurred, &dialog, [text](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart)
            text->setPlainText(QObject::tr("The system log viewer could not be started. "
                                           "Check that it is installed and accessible."));
    });
    connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), &dialog,
            [text, process, &output](int code, QProcess::ExitStatus status) {
        output.append(process->readAllStandardOutput());
        if (output.size() > 65536)
            output = output.right(65536);
        if (status != QProcess::NormalExit || code != 0)
            text->setPlainText(QObject::tr("Logs are unavailable or permission denied. "
                                           "Use your system log viewer or service manager."));
        else if (output.isEmpty())
            text->setPlainText(QObject::tr("No matching log entries were found."));
        else
            text->setPlainText(QString::fromUtf8(output));
        process->deleteLater();
    });

    if (m_backend.init == InitSystem::Systemd
        && QFileInfo(QStringLiteral("/usr/bin/journalctl")).isExecutable()) {
        process->start(QStringLiteral("/usr/bin/journalctl"),
                       {QStringLiteral("--no-pager"), QStringLiteral("--output=short-iso"),
                        QStringLiteral("-n"), QStringLiteral("200"),
                        QStringLiteral("-u"), serviceName(m_service) + QStringLiteral(".service")});
    } else if (m_backend.init == InitSystem::SysVinit) {
        const QString path = m_service == ServiceId::AdGuardHome
                                 ? QStringLiteral("/var/log/AdGuardHome.log")
                                 : QStringLiteral("/var/log/dnscrypt-proxy.log");
        QFile file(path);
        if (file.open(QIODevice::ReadOnly)) {
            file.seek(qMax<qint64>(0, file.size() - 65536));
            const QByteArray tail = file.read(65536);
            text->setPlainText(tail.isEmpty() ? tr("The service log is empty.")
                                               : QString::fromUtf8(tail));
        } else if (file.exists()
                   && QFileInfo(m_backend.authorizationProgram).isExecutable()
                   && QFileInfo(m_backend.privilegedHelper).isExecutable()) {
            text->setPlainText(tr("This log is readable only by an administrator. "
                                  "Waiting for authorization…"));
            timeoutMs = 120000;
            process->start(m_backend.authorizationProgram,
                           {m_backend.privilegedHelper, QStringLiteral("read-log"),
                            serviceName(m_service)});
        } else {
            bool readable = false;
            QByteArray matching;
            for (const QString &systemPath : {QStringLiteral("/var/log/syslog"),
                                              QStringLiteral("/var/log/messages")}) {
                QFile systemLog(systemPath);
                if (!systemLog.open(QIODevice::ReadOnly))
                    continue;
                readable = true;
                systemLog.seek(qMax<qint64>(0, systemLog.size() - 65536));
                const auto lines = systemLog.read(65536).split('\n');
                for (const QByteArray &line : lines) {
                    if (line.toLower().contains(serviceName(m_service).toUtf8().toLower()))
                        matching += line + '\n';
                }
            }
            if (!matching.isEmpty())
                text->setPlainText(QString::fromUtf8(matching.right(65536)));
            else if (readable)
                text->setPlainText(tr("No matching entries were found in the accessible system logs. "
                                      "The service may be stopped, may not log there, or may not be installed. "
                                      "The optional file %1 could not be opened.").arg(path));
            else
                text->setPlainText(tr("No service log or readable system log was found. "
                                      "The file %1 does not exist or cannot be read. Services "
                                      "installed by version 0.1.7 or earlier do not write it: "
                                      "uninstall keeping configuration, then install again to "
                                      "enable logging.")
                                       .arg(path));
        }
    } else if (m_backend.init == InitSystem::OpenRC
               && QFileInfo(QStringLiteral("/usr/bin/journalctl")).isExecutable()) {
        process->start(QStringLiteral("/usr/bin/journalctl"),
                       {QStringLiteral("--no-pager"), QStringLiteral("--output=short-iso"),
                        QStringLiteral("-n"), QStringLiteral("200"),
                        QStringLiteral("-t"), serviceName(m_service)});
    } else {
        const QString path = QStringLiteral("/var/log/messages");
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly)) {
            text->setPlainText(tr("Logs are unavailable or permission denied. "
                                  "Use your system log viewer."));
        } else {
            file.seek(qMax<qint64>(0, file.size() - 65536));
            QByteArray tail = file.read(65536);
            text->setPlainText(QString::fromUtf8(tail));
        }
    }
    if (process->state() != QProcess::NotRunning)
        timeout->start(timeoutMs);
    dialog.exec();
}

void ServiceCard::runUninstall()
{
    if (m_busy || !m_available)
        return;
    if (!QFileInfo(m_backend.authorizationProgram).isExecutable()
        || !QFileInfo(m_backend.privilegedHelper).isExecutable()) {
        QMessageBox::warning(this, tr("Authorization unavailable"),
                             tr("The pkexec tool or DNS service helper was not found."));
        return;
    }
    const QString name = serviceName(m_service);
    const QString servicePath = m_backend.init == InitSystem::Systemd
        ? QStringLiteral("/etc/systemd/system/%1.service").arg(name)
        : QStringLiteral("/etc/init.d/%1").arg(name);
    const QString directory = m_service == ServiceId::AdGuardHome
        ? QStringLiteral("/opt/AdGuardHome") : QStringLiteral("/opt/dnscrypt-proxy");
    const QString configPaths = m_service == ServiceId::AdGuardHome
        ? QStringLiteral("/opt/AdGuardHome/conf\n/opt/AdGuardHome/data\n/opt/AdGuardHome/AdGuardHome.yaml")
        : QStringLiteral("/opt/dnscrypt-proxy/dnscrypt-proxy.toml\n/opt/dnscrypt-proxy/cache");
    QMessageBox confirm(QMessageBox::Warning, tr("Confirm service uninstall"),
                        tr("Uninstall %1? The helper will stop and disable the service, then remove:\n"
                           "%2\n%3/%4\n%3/.dns-control-panel-owner\n\n"
                           "Configuration and data are kept by default. If the option below is selected, "
                           "these paths are also deleted:\n%5\n\n"
                           "Uninstall requires a matching ownership record, executable and service definition. "
                           "Configuration and data may predate this installation. Stopping the service "
                           "can interrupt DNS resolution.")
                            .arg(title(), servicePath, directory, name, configPaths),
                        QMessageBox::Cancel | QMessageBox::Yes, this);
    if (m_backend.inferred)
        confirm.setInformativeText(tr("SysVinit was inferred, not verified from the running init executable. "
                                      "Confirm it is active before continuing."));
    confirm.setDefaultButton(QMessageBox::Cancel);
    auto *deleteConfig = new QCheckBox(tr("Delete configuration and data"), &confirm);
    deleteConfig->setChecked(false);
    confirm.layout()->addWidget(deleteConfig);
    if (confirm.exec() != QMessageBox::Yes)
        return;

    setBusy(true);
    m_status->setText(tr("Waiting for authorization or uninstall…"));
    auto *process = new QProcess(this);
    connect(process, &QProcess::errorOccurred, this, [this, process](QProcess::ProcessError error) {
        if (error != QProcess::FailedToStart)
            return;
        process->deleteLater();
        setBusy(false);
        QMessageBox::warning(this, tr("Uninstall failed"),
                             tr("Could not start the authorization tool."));
        refresh();
    });
    connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this, process](int code, QProcess::ExitStatus status) {
        process->deleteLater();
        setBusy(false);
        if (status == QProcess::NormalExit && code == 0) {
            QMessageBox::information(this, tr("Uninstall complete"),
                                     tr("The service executable and service definition were removed. "
                                        "Any kept configuration remains in place."));
        } else if (status == QProcess::NormalExit && code == 78) {
            QMessageBox::warning(this, tr("Uninstall refused"),
                                 tr("The /opt or service directory is missing, is a symbolic link, "
                                    "is not root-owned, or is writable by other users. "
                                    "No service was stopped or removed."));
        } else if (status == QProcess::NormalExit && code == 79) {
            QMessageBox::warning(this, tr("Uninstall refused"),
                                 tr("A root-owned regular service definition that is not group- or "
                                    "world-writable was not found "
                                    "at the expected location, or its parent directories are unsafe. "
                                    "No service was stopped or removed. Manage the installation "
                                    "using your system tools."));
        } else if (status == QProcess::NormalExit && code == 82) {
            QMessageBox::warning(this, tr("Uninstall refused"),
                                 tr("A matching ownership record and unchanged executable and service "
                                    "definition were not found. No service was stopped or removed. "
                                    "Review and manage this installation with your system tools."));
        } else if (status == QProcess::NormalExit && (code == 84 || code == 85)) {
            QMessageBox::warning(this, tr("Uninstall not started"),
                                 code == 84
                                     ? tr("Another control-panel service operation is in progress. Wait for it to finish and retry.")
                                     : tr("The control panel could not safely lock /run/dns-control-panel.lock. "
                                          "Check /run and the lock file with an administrator."));
        } else {
            QMessageBox::warning(this, tr("Uninstall failed"),
                                 tr("Authorization was cancelled or uninstall failed. "
                                    "Some changes may already have been made. Review the service "
                                    "definition, executable, and configuration with your system tools."));
        }
        refresh();
    });
    QStringList arguments{m_backend.privilegedHelper, QStringLiteral("uninstall")};
    arguments.append(m_backend.init == InitSystem::Systemd ? QStringLiteral("systemd")
                       : m_backend.init == InitSystem::SysVinit ? QStringLiteral("sysvinit")
                       : QStringLiteral("openrc"));
    arguments.append(serviceName(m_service));
    arguments.append(deleteConfig->isChecked() ? QStringLiteral("delete-config")
                                               : QStringLiteral("keep-config"));
    process->start(m_backend.authorizationProgram, arguments);
}

void ServiceCard::clearDnsCache()
{
    if (m_busy || !m_available || (m_state != QLatin1String("running") && m_state != QLatin1String("active"))) {
        QMessageBox::information(this, tr("Cache not cleared"),
                                 tr("dnscrypt-proxy must be running and its service status available."));
        return;
    }
    runAction(ServiceAction::Restart, true);
}

void ServiceCard::runAction(ServiceAction action, bool clearCache)
{
    if (m_busy || !m_available)
        return;
    if (!QFileInfo(m_backend.authorizationProgram).isExecutable()
        || !QFileInfo(m_backend.privilegedHelper).isExecutable()) {
        QMessageBox::warning(this, tr("Authorization unavailable"),
                             tr("The pkexec tool or DNS service helper was not found. Install "
                                "and configure polkit, or manage this service using your system tools."));
        return;
    }
    QString actionText;
    switch (action) {
    case ServiceAction::Start: actionText = tr("start"); break;
    case ServiceAction::Stop: actionText = tr("stop"); break;
    case ServiceAction::Restart: actionText = tr("restart"); break;
    }
    if (actionText.isEmpty())
        return;
    QString explanation = clearCache
        ? tr("Restart dnscrypt-proxy to clear its in-memory DNS cache?\n\n"
             "This requires authorization and may interrupt DNS. Resolver list files are not deleted.")
        : tr("Request authorization to %1 %2?\n\n"
                                   "If the services are linked, stopping or restarting either "
                                   "service may interrupt DNS resolution.")
                                    .arg(actionText, title());
    if (m_backend.inferred)
        explanation += tr("\n\nSysVinit was inferred, not verified from the running init executable. "
                          "Confirm it is active before continuing.");
    if (QMessageBox::question(this, tr("Confirm service action"), explanation,
                              QMessageBox::Yes | QMessageBox::No, QMessageBox::No)
        != QMessageBox::Yes)
        return;

    setBusy(true);
    m_status->setText(tr("Waiting for authorization or service action…"));
    auto *process = new QProcess(this);
    connect(process, &QProcess::errorOccurred, this, [this, process](QProcess::ProcessError error) {
        if (error != QProcess::FailedToStart)
            return;
        process->deleteLater();
        setBusy(false);
        QMessageBox::warning(this, tr("Action failed"),
                             tr("Could not start the authorization tool. Check your polkit installation."));
        refresh();
    });
    connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this, process, clearCache](int code, QProcess::ExitStatus status) {
        process->deleteLater();
        setBusy(false);
        if (status == QProcess::NormalExit && (code == 84 || code == 85)) {
            QMessageBox::warning(this, tr("Action not started"),
                                 code == 84
                                     ? tr("Another control-panel service operation is in progress. Wait for it to finish and retry.")
                                     : tr("The control panel could not safely lock /run/dns-control-panel.lock. "
                                          "Check /run and the lock file with an administrator."));
        } else if (status == QProcess::NormalExit && code == 126) {
            QMessageBox::warning(this, tr("Action not started"),
                                 tr("Authorization was cancelled. The service was not changed."));
        } else if (status == QProcess::NormalExit && code == 127) {
            QMessageBox::warning(this, tr("Action not started"),
                                 tr("Authorization failed or the service helper could not be run. "
                                    "Check your polkit installation."));
        } else if (status != QProcess::NormalExit || code != 0) {
            QMessageBox::warning(this, tr("Action failed"),
                                 tr("The service action failed. Check the service logs and your "
                                    "system's service manager, then try again."));
        } else if (clearCache) {
            QMessageBox::information(this, tr("Cache clear requested"),
                                     tr("The service manager reported a successful restart. "
                                        "Check the service status to confirm dnscrypt-proxy is running."));
        }
        refresh();
    });
    QStringList arguments{m_backend.privilegedHelper};
    switch (m_backend.init) {
    case InitSystem::Systemd: arguments.append(QStringLiteral("systemd")); break;
    case InitSystem::SysVinit: arguments.append(QStringLiteral("sysvinit")); break;
    case InitSystem::OpenRC: arguments.append(QStringLiteral("openrc")); break;
    case InitSystem::Unknown: return;
    }
    switch (action) {
    case ServiceAction::Start: arguments.append(QStringLiteral("start")); break;
    case ServiceAction::Stop: arguments.append(QStringLiteral("stop")); break;
    case ServiceAction::Restart: arguments.append(QStringLiteral("restart")); break;
    }
    arguments.append(serviceName(m_service));
    process->start(m_backend.authorizationProgram, arguments);
}
