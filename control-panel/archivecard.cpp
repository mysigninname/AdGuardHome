#include "archivecard.h"
#include "advicebutton.h"
#include "configdraftdialog.h"
#include "downloadextraction.h"
#include "portcheck.h"

#include <QCoreApplication>
#include <QComboBox>
#include <QDir>
#include <QFileDialog>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QProcess>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>
#include <QHostAddress>
#include <QMessageBox>

ArchiveCard::ArchiveCard(const QString &name, ServiceId service, QWidget *parent)
    : QGroupBox(name, parent), m_service(service), m_file(new QLabel(tr("No archive selected."), this)),
      m_report(new QLabel(tr("No inspection performed."), this)),
      m_choose(new QPushButton(tr("Select and inspect archive"), this)),
      m_install(new QPushButton(tr("Install inspected archive…"), this)),
      m_backend(detectServiceBackend())
{
    auto *layout = new QVBoxLayout(this);
    if (m_service == ServiceId::AdGuardHome) {
        auto *steps = new QLabel(tr("1. Select the official Linux .tar.gz archive for your CPU.\n"
                                    "2. Review the inspection, architecture, and verification result.\n"
                                    "3. Select Install inspected archive and confirm the system changes.\n\n"
                                    "This path works offline; inspection does not download verification files."),
                                 this);
        steps->setWordWrap(true);
        layout->addWidget(steps);
    }
    m_file->setTextFormat(Qt::PlainText);
    m_file->setWordWrap(true);
    m_file->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    m_report->setTextFormat(Qt::PlainText);
    m_report->setWordWrap(true);
    m_report->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    m_report->setAccessibleName(tr("Archive inspection result"));
    layout->addWidget(m_file);
    m_choose->setProperty("primaryAction", true);
    layout->addWidget(m_choose);
    m_install->setEnabled(false);
    layout->addWidget(m_install);
    layout->addWidget(m_report);
    if (m_service == ServiceId::DnscryptProxy) {
        layout->addWidget(adviceButton(tr("Offline signature verification"),
            tr("To check a detached signature offline, place the .minisig file beside the archive "
               "with the same filename plus .minisig. The bundled or system Minisign tool is required."),
            this));
    }
    connect(m_choose, &QPushButton::clicked, this, &ArchiveCard::chooseArchive);
    connect(m_install, &QPushButton::clicked, this, &ArchiveCard::install);
    if (m_service == ServiceId::DnscryptProxy) {
        auto *prepare = new QPushButton(tr("Open configuration sample from archive…"), this);
        layout->addWidget(prepare);
        connect(prepare, &QPushButton::clicked, this, [this] {
            if (!m_canInstall || !m_choose->isEnabled()) {
                QMessageBox::warning(this, tr("Inspect archive first"),
                                     tr("Select and inspect a compatible archive before opening its sample."));
                return;
            }
            ConfigDraftDialog dialog(this);
            dialog.loadArchiveSample(m_selectedPath, m_sha256);
            dialog.exec();
        });
    }

    auto *downloads = new QGroupBox(tr("Previously downloaded archives"), this);
    auto *downloadsLayout = new QVBoxLayout(downloads);
    m_downloadStatus = new QLabel(downloads);
    m_downloadStatus->setObjectName(QStringLiteral("retainedDownloadStatus"));
    m_downloadStatus->setWordWrap(true);
    m_downloads = new QComboBox(downloads);
    m_downloads->setObjectName(QStringLiteral("retainedDownloads"));
    m_downloads->setAccessibleName(tr("Previously downloaded archives"));
    m_inspectDownload = new QPushButton(tr("Inspect selected download"), downloads);
    auto *refresh = new QPushButton(tr("Refresh downloaded files"), downloads);
    downloadsLayout->addWidget(m_downloadStatus);
    downloadsLayout->addWidget(m_downloads);
    downloadsLayout->addWidget(m_inspectDownload);
    downloadsLayout->addWidget(refresh);
    layout->insertWidget(0, downloads);
    connect(refresh, &QPushButton::clicked, this, &ArchiveCard::refreshDownloads);
    connect(m_inspectDownload, &QPushButton::clicked, this, [this] {
        inspect(m_downloads->currentData().toString());
    });
    refreshDownloads();
}

void ArchiveCard::refreshDownloads()
{
    const QString selected = m_downloads->currentData().toString();
    m_downloads->clear();
    const QDir home(QDir::homePath());
    bool unreadable = !QFileInfo(home.path()).isReadable();
    const QString pattern = m_service == ServiceId::AdGuardHome
        ? QStringLiteral("AdGuardHome_linux_*.tar.gz")
        : QStringLiteral("dnscrypt-proxy-linux_*.tar.gz");
    auto directories = home.entryInfoList({QStringLiteral("dns-control-download-*")},
                                          QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks);
    if (m_service == ServiceId::DnscryptProxy) {
        const QFileInfo root(dnscryptDownloadsDirectory());
        if (root.exists() && !root.isSymLink() && root.isDir()) {
            if (!root.isReadable())
                unreadable = true;
            else
                directories.append(QDir(root.filePath()).entryInfoList(
                    {pattern + QStringLiteral("-*")},
                    QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks));
        }
    }
    for (const QFileInfo &directory : directories) {
        if (!directory.isReadable()) {
            unreadable = true;
            continue;
        }
        const auto files = QDir(directory.filePath()).entryInfoList({pattern},
            QDir::Files | QDir::NoSymLinks, QDir::Time);
        for (const QFileInfo &file : files) {
            if (!file.isReadable()) {
                unreadable = true;
                continue;
            }
            m_downloads->addItem(file.fileName() + QStringLiteral(" - ") + directory.fileName(),
                                 file.absoluteFilePath());
            m_downloads->setItemData(m_downloads->count() - 1, file.absoluteFilePath(), Qt::ToolTipRole);
        }
    }
    const int index = m_downloads->findData(selected);
    if (index >= 0)
        m_downloads->setCurrentIndex(index);
    const bool present = m_downloads->count() > 0;
    m_downloads->setVisible(present);
    m_inspectDownload->setEnabled(present);
    m_downloadStatus->setText(present
        ? tr("%n local archive(s) found. No online download is needed to inspect these files. "
             "Verification and CPU compatibility must be checked again.", nullptr, m_downloads->count())
        : tr("No retained archive found for this service in the panel's download folders."));
    if (unreadable)
        m_downloadStatus->setText(m_downloadStatus->text()
            + tr("\nSome download folders or files could not be read. Check their permissions."));
}

void ArchiveCard::setBackend(const ServiceBackend &backend)
{
    m_backend = backend;
    m_install->setEnabled(m_canInstall && m_backend.init != InitSystem::Unknown);
}

void ArchiveCard::chooseArchive()
{
    const QString path = QFileDialog::getOpenFileName(this, tr("Select a local release archive"), {},
                                                     tr("Tar archives (*.tar.gz *.tgz *.tar);;All files (*)"));
    if (!path.isEmpty())
        inspect(path);
}

void ArchiveCard::inspect(const QString &path)
{
    if (!m_choose->isEnabled() || path.isEmpty())
        return;
    m_selectedPath = path;
    m_canInstall = false;
    m_verification.clear();
    m_install->setEnabled(false);
    m_file->setText(tr("Selected file: %1").arg(path));
    m_report->setText(tr("Inspecting locally. No files will be installed or extracted."));
    m_choose->setEnabled(false);
    m_output.clear();
    m_timedOut = false;
    m_tooMuchOutput = false;

    auto *process = new QProcess(this);
    process->setStandardErrorFile(QProcess::nullDevice());
    auto *timeout = new QTimer(process);
    timeout->setSingleShot(true);
    connect(timeout, &QTimer::timeout, process, [this, process] {
        m_timedOut = true;
        process->kill();
    });
    connect(process, &QProcess::readyReadStandardOutput, this, [this, process] {
        m_output.append(process->readAllStandardOutput());
        if (m_output.size() > 16384) {
            m_tooMuchOutput = true;
            process->kill();
        }
    });
    connect(process, &QProcess::errorOccurred, this, [this, process](QProcess::ProcessError error) {
        if (error != QProcess::FailedToStart)
            return;
        m_report->setText(tr("Could not start the archive inspector. Check that the application "
                             "and its dependencies are installed correctly."));
        m_choose->setEnabled(true);
        process->deleteLater();
    });
    connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this, process](int, QProcess::ExitStatus) { finish(process); });
    const QString inspector = QDir(QCoreApplication::applicationDirPath())
                                  .filePath(QStringLiteral("dns-archive-inspector"));
    const QString software = m_service == ServiceId::AdGuardHome
                                 ? QStringLiteral("adguard") : QStringLiteral("dnscrypt");
    process->start(inspector, {software, path});
    timeout->start(120000);
}

void ArchiveCard::install()
{
    if (!m_canInstall || m_selectedPath.isEmpty())
        return;
    if (m_backend.init == InitSystem::Unknown) {
        QMessageBox::warning(this, tr("Service manager unavailable"),
                             tr("A supported service manager could not be identified. "
                                "Select one explicitly or manage the service separately."));
        return;
    }
    QString helper = m_backend.privilegedHelper;
    if (!QFileInfo(helper).isExecutable())
        helper = QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("dns-control-helper"));
    if (!QFileInfo(helper).isExecutable()
        || !QFileInfo(m_backend.authorizationProgram).isExecutable()) {
        QMessageBox::warning(this, tr("Authorization unavailable"),
                             tr("The privileged helper or pkexec is unavailable."));
        return;
    }

    const PortCheck port53 = checkDnsPort(QHostAddress(QStringLiteral("127.0.0.1")), 53);
    const auto portText = [](const PortCheck &check) {
        return tr("TCP %1, UDP %2")
            .arg(check.tcp.state == PortState::Available ? tr("available")
                 : check.tcp.state == PortState::InUse ? tr("in use") : tr("unknown"),
                 check.udp.state == PortState::Available ? tr("available")
                 : check.udp.state == PortState::InUse ? tr("in use") : tr("unknown"));
    };
    const QString manager = m_backend.init == InitSystem::Systemd ? tr("systemd")
                           : m_backend.init == InitSystem::SysVinit ? tr("SysVinit")
                           : tr("OpenRC");
    const QString destination = m_service == ServiceId::AdGuardHome
                                    ? QStringLiteral("/opt/AdGuardHome")
                                    : QStringLiteral("/opt/dnscrypt-proxy");
    const QString name = m_service == ServiceId::AdGuardHome
                             ? QStringLiteral("AdGuardHome")
                             : QStringLiteral("dnscrypt-proxy");
    QMessageBox confirm(QMessageBox::Warning, tr("Confirm local installation"),
                        tr("Install %1 %2 from:\n%3\n\n"
                           "SHA-256: %4\nArchitecture: %5\nVerification: %9\n\n"
                           "Planned changes:\n"
                           "- create /opt if it is missing\n"
                           "- install the executable under %6\n"
                           "- create a %7 service definition (no automatic rollback)\n"
                           "- enable the service for boot and start it\n"
                           "- preserve existing configuration files where practical\n"
                           "- make no change to system DNS or firewall rules\n\n"
                           "A snapshot at 127.0.0.1:53 reports %8. "
                           "A conflicting service must be resolved before DNS setup.\n\n"
                           "After authorization, the helper checks required service-manager tools "
                           "and directory permissions. dnscrypt-proxy also requires an existing "
                           "root-owned configuration and its public resolver caches and signatures "
                           "under /opt/dnscrypt-proxy. The helper validates snapshots with the selected "
                           "release executable and rejects unsupported settings. "
                           "Installation refuses existing executable, backup, or common service "
                           "definition paths; updates and reinstallations are not supported yet. "
                           "Update an installed AdGuard Home using AdGuard Home itself. "
                           "The helper checks recognized configured listen ports, but cannot establish "
                           "service ownership or which service owns a port, verify configuration compatibility, "
                           "detect every existing installation, or guarantee ports remain available.\n\n"
                           "An unverified archive will not be claimed as verified.")
                            .arg(name,
                                 m_version.isEmpty() ? tr("(version not detected)") : m_version,
                                 m_selectedPath, m_sha256, m_architecture, destination, manager,
                                 portText(port53), m_verification),
                        QMessageBox::Cancel | QMessageBox::Yes, this);
    if (m_backend.inferred)
        confirm.setInformativeText(tr("SysVinit was inferred, not verified from the running init executable. "
                                      "Confirm it is active before continuing."));
    confirm.setDefaultButton(QMessageBox::Cancel);
    if (confirm.exec() != QMessageBox::Yes)
        return;

    m_choose->setEnabled(false);
    m_install->setEnabled(false);
    m_report->setText(tr("Requesting authorization and installing…"));
    auto *process = new QProcess(this);
    connect(process, &QProcess::errorOccurred, this, [this, process](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            m_report->setText(tr("Could not start pkexec. Check polkit and try again."));
            m_choose->setEnabled(true);
            m_install->setEnabled(m_canInstall);
            process->deleteLater();
        }
    });
    connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this, process](int code, QProcess::ExitStatus status) {
        m_choose->setEnabled(true);
        m_install->setEnabled(m_canInstall);
        if (status == QProcess::NormalExit && code == 0) {
            m_report->setText(tr("Installation completed. The installer did not replace existing configuration "
                                 "files, but the service may modify them when started. "
                                 "Review service status and logs before relying on DNS."));
        } else if (status == QProcess::NormalExit && code == 65) {
            m_report->setText(tr("Installation stopped before changing system files: the archive could "
                                 "not be read, did not match the inspected SHA-256, or was invalid. "
                                 "Inspect the archive again."));
        } else if (status == QProcess::NormalExit && code == 78) {
            m_report->setText(tr("Installation stopped: required system "
                                 "directories must exist, be root-owned, not be symbolic links, "
                                 "and not be group- or world-writable."));
        } else if (status == QProcess::NormalExit && code == 69) {
            m_report->setText(tr("Installation stopped before changing system files: required "
                                 "service-manager tools were not found or are not executable."));
        } else if (status == QProcess::NormalExit && code == 80) {
            m_report->setText(tr("Installation stopped before changing system files: provide a "
                                 "root-owned, non-group/world-writable regular configuration at "
                                 "/opt/dnscrypt-proxy/dnscrypt-proxy.toml. Use Prepare or edit "
                                 "dnscrypt-proxy configuration to review and create it, then retry."));
        } else if (status == QProcess::NormalExit && code == 81) {
            m_report->setText(tr("Installation stopped before changing system files: an executable, "
                                 "backup, or service definition already exists at a checked path. "
                                 "This preview cannot safely update or take over an existing installation. "
                                 "Use AdGuard Home itself to update an installed AdGuard Home. "
                                 "Do not remove existing files without reviewing them."));
        } else if (status == QProcess::NormalExit && code == 86) {
            m_report->setText(tr("Installation stopped before changing system files: the configuration "
                                 "or its listen ports could not be checked. Review the TOML and use "
                                 "numeric local IP addresses. Check system permissions and retry."));
        } else if (status == QProcess::NormalExit && code == 87) {
            m_report->setText(tr("Installation stopped before changing system files: a configured listen "
                                 "port is already in use. The owning service is unknown. Identify it "
                                 "before making changes; if AdGuard Home uses port 53, keep it there "
                                 "and choose a different dnscrypt-proxy port, then update the integration "
                                 "upstream to match. Do not stop a service without checking its role."));
        } else if (status == QProcess::NormalExit && code == 89) {
            m_report->setText(tr("Installation stopped before changing system files: the configuration "
                                 "could not be read, contains settings not demonstrated by the selected "
                                 "sample, or uses settings and external files not supported by this installer."));
        } else if (status == QProcess::NormalExit && code == 90) {
            m_report->setText(tr("Installation stopped: required resolver caches or signatures are missing "
                                 "or cannot be safely read. Nothing was installed."));
        } else if (status == QProcess::NormalExit && code == 91) {
            m_report->setText(tr("Installation stopped: the release could not check this configuration "
                                 "in isolation. Check the configuration, resolver caches, and sandbox support."));
        } else if (status == QProcess::NormalExit && code == 92) {
            m_report->setText(tr("Installation stopped: the configuration, resolver caches, or "
                                 "installed files changed during validation. Review them before retrying."));
        } else if (status == QProcess::NormalExit && code == 93) {
            m_report->setText(tr("Installation stopped, but cleanup could not be completed safely. "
                                 "Review boot registration, the executable, service definition, and ownership record "
                                 "with an administrator before retrying."));
        } else if (status == QProcess::NormalExit && code == 83) {
            m_report->setText(tr("The service may have been installed and started, but its ownership "
                                 "record could not be saved or verified reliably. Automatic uninstall may be unavailable. "
                                 "Review and recover the installation using system tools."));
        } else if (status == QProcess::NormalExit && (code == 84 || code == 85)) {
            m_report->setText(code == 84
                ? tr("Installation did not start: another control-panel service operation is in progress. "
                     "Wait for it to finish and retry.")
                : tr("Installation did not start: the control panel could not safely lock "
                     "/run/dns-control-panel.lock. Check /run and the lock file with an administrator."));
        } else {
            m_report->setText(tr("Installation was cancelled or failed. System files or service state "
                                 "may already have changed. The GUI did not change system DNS or "
                                 "firewall settings. Review the service manager and installation."));
        }
        process->deleteLater();
    });
    QStringList arguments{helper, QStringLiteral("install")};
    arguments.append(m_backend.init == InitSystem::Systemd ? QStringLiteral("systemd")
                       : m_backend.init == InitSystem::SysVinit ? QStringLiteral("sysvinit")
                       : QStringLiteral("openrc"));
    arguments.append(name);
    arguments.append(m_selectedPath);
    arguments.append(m_sha256);
    process->start(m_backend.authorizationProgram, arguments);
}

void ArchiveCard::finish(QProcess *process)
{
    m_output.append(process->readAllStandardOutput());
    m_choose->setEnabled(true);
    if (m_timedOut || m_tooMuchOutput || m_output.size() > 16384) {
        m_report->setText(tr("Inspection did not finish safely. Try another archive."));
        process->deleteLater();
        return;
    }

    QJsonParseError error;
    const QJsonDocument document = QJsonDocument::fromJson(m_output, &error);
    const QJsonObject report = document.object();
    const bool success = report.value(QStringLiteral("ok")).toBool();
    const QString signature = report.value(QStringLiteral("signature")).toString();
    const bool validSignature = signature == QLatin1String("not-found")
        || signature == QLatin1String("tool-unavailable")
        || (signature == QLatin1String("executable-verified") && m_service == ServiceId::AdGuardHome)
        || (signature == QLatin1String("archive-verified") && m_service == ServiceId::DnscryptProxy)
        || signature == QLatin1String("failed")
        || signature == QLatin1String("error");
    const bool validSuccess = report.value(QStringLiteral("architecture")).isString()
        && !report.value(QStringLiteral("architecture")).toString().isEmpty()
        && report.value(QStringLiteral("hostArchitecture")).isString()
        && report.value(QStringLiteral("version")).isString()
        && report.value(QStringLiteral("sha256")).isString()
        && report.value(QStringLiteral("sha256")).toString().size() == 64
        && report.value(QStringLiteral("cpuTypeMatches")).isBool()
        && report.value(QStringLiteral("signature")).isString() && validSignature;
    if (process->exitStatus() != QProcess::NormalExit || error.error != QJsonParseError::NoError
        || !document.isObject() || !report.value(QStringLiteral("ok")).isBool()
        || process->exitCode() != (success ? 0 : 1)
        || (success && !validSuccess)
        || (!success && (!report.value(QStringLiteral("error")).isString()
                         || report.value(QStringLiteral("error")).toString().isEmpty()))) {
        m_report->setText(tr("The archive inspector failed. Check the file and try again."));
    } else if (!success) {
        const QString detail = report.value(QStringLiteral("error")).toString();
        m_report->setText(tr("Inspection failed: %1\n\nNo files were installed or extracted.").arg(detail));
    } else {
        const QString version = report.value(QStringLiteral("version")).toString();
        m_sha256 = report.value(QStringLiteral("sha256")).toString();
        m_architecture = report.value(QStringLiteral("architecture")).toString();
        m_version = version;
        m_canInstall = report.value(QStringLiteral("cpuTypeMatches")).toBool()
            && signature != QLatin1String("failed") && signature != QLatin1String("error");
        m_install->setEnabled(m_canInstall && m_backend.init != InitSystem::Unknown);
        const QString cpu = report.value(QStringLiteral("cpuTypeMatches")).toBool()
                                ? tr("CPU type and byte order match; this does not guarantee the program will run.")
                                : tr("CPU type or byte order does not match; do not install this archive.");
        QString verification;
        if (signature == QLatin1String("executable-verified")) {
            m_verification = tr("AdGuard executable signature verified; archive not verified.");
            verification = tr("EXECUTABLE SIGNATURE VERIFIED for the inspected snapshot using the pinned "
                              "AdGuard release key. THE ARCHIVE AND OTHER FILES ARE UNVERIFIED. "
                              "Installation requires the same archive digest. Offline verification cannot "
                              "detect key revocation.");
        } else if (signature == QLatin1String("archive-verified")) {
            m_verification = tr("Archive signature verified.");
            verification = tr("VERIFIED SNAPSHOT: the archive snapshot matching the SHA-256 above was signed "
                              "with the pinned previous dnscrypt-proxy release key. Installation requires "
                              "the same archive digest. Offline verification cannot detect key revocation.");
        } else if (signature == QLatin1String("failed")) {
            verification = tr("SIGNATURE NOT VERIFIED: verification failed or the verifier reported an error. "
                              "Do not use this archive. Check the verifier and obtain a fresh copy and "
                              "signature from the official release source.");
        } else if (signature == QLatin1String("tool-unavailable")) {
            m_verification = tr("Unverified: verification tool unavailable.");
            verification = m_service == ServiceId::AdGuardHome
                               ? tr("UNVERIFIED: /usr/bin/gpgv is unavailable. Install GnuPG verification "
                                    "tools and inspect again.")
                               : tr("UNVERIFIED: a signature was found, but Minisign is unavailable. "
                                    "Use an AppImage that bundles Minisign or install Minisign and inspect again.");
        } else if (signature == QLatin1String("not-found")) {
            m_verification = tr("Unverified: no signature found.");
            verification = m_service == ServiceId::AdGuardHome
                               ? tr("UNVERIFIED: no matching AdGuardHome.sig was found in the archive. "
                                    "A digest alone does not establish origin or safety.")
                               : tr("UNVERIFIED: no accompanying .minisig file was found. A digest alone "
                                    "does not establish origin or safety.");
        } else if (signature == QLatin1String("error")) {
            verification = tr("UNVERIFIED: the signature check could not be completed, or the archive changed "
                              "during inspection. Check the files and inspect again.");
        }
        m_report->setText(tr("Archive inspected; executable ELF header found.\n"
                             "Version inferred from filename: %1\n"
                             "Archive CPU type: %2; host CPU type: %3\n%4\n"
                             "SHA-256: %5\n\n%6\n\n"
                             "Inspection made no changes. Installation is a separate action.")
                              .arg(version.isEmpty() ? tr("not detected") : version,
                                   report.value(QStringLiteral("architecture")).toString(),
                                   report.value(QStringLiteral("hostArchitecture")).toString(), cpu,
                                   report.value(QStringLiteral("sha256")).toString(), verification));
    }
    process->deleteLater();
}
