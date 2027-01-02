#include "configcheckcard.h"
#include "downloadextraction.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QProcess>
#include <QPushButton>
#include <QTimer>
#include <QTemporaryDir>
#include <QVBoxLayout>

namespace {
QWidget *pathSelector(QLineEdit *edit, const QString &dialogTitle, const QString &filter,
                      QWidget *parent, const QString &initialDirectory = {})
{
    auto *row = new QWidget(parent);
    row->setFocusProxy(edit);
    row->setFocusPolicy(Qt::StrongFocus);
    auto *layout = new QHBoxLayout(row);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->addWidget(edit);
    auto *browse = new QPushButton(QObject::tr("Browse…"), row);
    browse->setAccessibleName(dialogTitle);
    layout->addWidget(browse);
    QObject::connect(browse, &QPushButton::clicked, row, [edit, row, dialogTitle, filter, initialDirectory] {
        const QString path = QFileDialog::getOpenFileName(row, dialogTitle,
                                                           edit->text().isEmpty() ? initialDirectory : edit->text(),
                                                           filter);
        if (!path.isEmpty())
            edit->setText(path);
    });
    return row;
}
}

ConfigCheckCard::ConfigCheckCard(QWidget *parent)
    : QGroupBox(tr("Check dnscrypt-proxy configuration"), parent),
      m_executable(new QLineEdit(this)), m_config(new QLineEdit(this)),
      m_check(new QPushButton(tr("Check configuration"), this)),
      m_result(new QLabel(tr("Not checked."), this)),
      m_help(new QLabel(this)), m_executableLabel(new QLabel(tr("&Executable:"), this))
{
    auto *layout = new QVBoxLayout(this);
    m_help->setText(tr("Choose a trusted dnscrypt-proxy executable and a configuration file. "
                       "The selected program checks the file in an isolated environment; "
                       "no configuration is applied."));
    m_help->setWordWrap(true);
    layout->addWidget(m_help);
    auto *form = new QFormLayout;
    m_executable->setAccessibleName(tr("dnscrypt-proxy executable path"));
    m_config->setAccessibleName(tr("dnscrypt-proxy configuration path"));
    m_executableRow = pathSelector(m_executable, tr("Choose dnscrypt-proxy executable"), {}, this,
                                   dnscryptDownloadsDirectory());
    m_configRow = pathSelector(m_config, tr("Choose configuration"), tr("TOML files (*.toml);;All files (*)"), this);
    m_executableLabel->setBuddy(m_executableRow);
    form->addRow(m_executableLabel, m_executableRow);
    form->addRow(tr("&Configuration:"), m_configRow);
    layout->addLayout(form);
    layout->addWidget(m_check);
    m_result->setAccessibleName(tr("Configuration check result"));
    m_result->setTextFormat(Qt::PlainText);
    m_result->setWordWrap(true);
    layout->addWidget(m_result);
    connect(m_check, &QPushButton::clicked, this, &ConfigCheckCard::confirmCheck);
    const auto invalidate = [this] { m_result->setText(tr("Not checked for these files.")); };
    connect(m_executable, &QLineEdit::textChanged, this, invalidate);
    connect(m_config, &QLineEdit::textChanged, this, invalidate);
}

ConfigCheckCard::~ConfigCheckCard()
{
    if (m_process && m_process->state() != QProcess::NotRunning) {
        m_process->disconnect(this);
        m_process->kill();
        m_process->waitForFinished();
    }
}

void ConfigCheckCard::setDraftSnapshot(const QString &configPath, const QString &archivePath,
                                       const QString &archiveDigest)
{
    m_config->setText(configPath);
    m_config->setReadOnly(true);
    m_configRow->setEnabled(false);
    m_archivePath = archivePath;
    m_archiveDigest = archiveDigest;
    if (!m_archivePath.isEmpty()) {
        m_executable->setText(m_archivePath);
        m_executableLabel->setText(tr("Release archive:"));
        m_executableRow->setEnabled(false);
        m_help->setText(tr("The executable is extracted from the inspected release archive and checks "
                           "the draft snapshot in isolation. Nothing is applied. Only use trusted releases."));
    } else {
        m_help->setText(tr("Choose a trusted dnscrypt-proxy executable to check the draft snapshot "
                           "in isolation. Nothing is applied."));
    }
}

void ConfigCheckCard::confirmCheck()
{
    QMessageBox confirm(QMessageBox::Question, tr("Run configuration check"),
                        tr("Run the executable as your user with -config and -check?\n\n"
                           "Only use a trusted executable and configuration. The check uses Bubblewrap "
                           "with read-only filesystem mounts and network socket creation blocked. "
                           "It may fail if the program needs to write files. It does not apply or restart "
                           "the service."), QMessageBox::Yes | QMessageBox::No, this);
    confirm.setDefaultButton(QMessageBox::No);
    if (confirm.exec() == QMessageBox::Yes)
        startCheck();
}

void ConfigCheckCard::startCheck()
{
    if (!m_check->isEnabled())
        return;
    const QFileInfo program(m_executable->text().trimmed());
    const QFileInfo config(m_config->text().trimmed());
    if ((m_archivePath.isEmpty()
         && (!program.isAbsolute() || !program.isFile() || !program.isExecutable()))
        || !config.isAbsolute() || !config.isFile() || !config.isReadable()) {
        m_result->setText(tr("Choose an executable file and a readable configuration using absolute paths."));
        return;
    }
    if (!QFileInfo(QStringLiteral("/usr/bin/bwrap")).isExecutable()) {
        m_result->setText(tr("Bubblewrap is unavailable. Install it to run this isolated check; "
                             "the panel will not run the validator without isolation."));
        return;
    }
    const QString helper = QDir(QCoreApplication::applicationDirPath())
                               .filePath(QStringLiteral("dns-config-sandbox"));
    if (!QFileInfo(helper).isExecutable()) {
        m_result->setText(tr("The isolated configuration-check helper is missing. Reinstall the control panel."));
        return;
    }

    m_timedOut = false;
    m_check->setEnabled(false);
    m_executableRow->setEnabled(false);
    m_configRow->setEnabled(false);
    if (m_archivePath.isEmpty()) {
        runIsolated(program.absoluteFilePath(), config.absoluteFilePath());
        return;
    }

    m_extractionDir = std::make_unique<QTemporaryDir>();
    if (!m_extractionDir->isValid()) {
        restoreControls();
        m_result->setText(tr("Could not create a private temporary directory. Nothing was checked."));
        return;
    }
    const QString binary = m_extractionDir->filePath(QStringLiteral("dnscrypt-proxy"));
    m_result->setText(tr("Extracting the executable from the inspected archive…"));
    auto *extract = new QProcess(this);
    m_process = extract;
    extract->setStandardInputFile(QProcess::nullDevice());
    extract->setStandardOutputFile(binary);
    extract->setStandardErrorFile(QProcess::nullDevice());
    auto *timeout = new QTimer(extract);
    timeout->setSingleShot(true);
    connect(timeout, &QTimer::timeout, extract, &QProcess::kill);
    connect(extract, &QProcess::errorOccurred, this, [this, extract](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            m_extractionDir.reset();
            restoreControls();
            m_result->setText(tr("Could not start the archive inspector. Nothing was checked."));
            extract->deleteLater();
        }
    });
    connect(extract, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this, extract, binary, config](int code, QProcess::ExitStatus status) {
        if (status != QProcess::NormalExit || code != 0
            || !QFile::setPermissions(binary, QFile::ReadOwner | QFile::ExeOwner)) {
            m_extractionDir.reset();
            restoreControls();
            m_result->setText(tr("Could not extract the matching executable. The archive may have changed, "
                                 "be invalid, or not match this CPU, or temporary storage may be unavailable. "
                                 "Nothing was checked."));
        } else {
            runIsolated(binary, config.absoluteFilePath());
        }
        extract->deleteLater();
    });
    extract->start(QDir(QCoreApplication::applicationDirPath())
                       .filePath(QStringLiteral("dns-archive-inspector")),
                   {QStringLiteral("dnscrypt-executable"), m_archivePath, m_archiveDigest});
    timeout->start(120000);
}

void ConfigCheckCard::restoreControls()
{
    m_check->setEnabled(true);
    m_executableRow->setEnabled(m_archivePath.isEmpty());
    m_configRow->setEnabled(!m_config->isReadOnly());
}

void ConfigCheckCard::runIsolated(const QString &program, const QString &config)
{
    const QString helper = QDir(QCoreApplication::applicationDirPath())
                               .filePath(QStringLiteral("dns-config-sandbox"));
    m_result->setText(tr("Checking configuration…"));
    auto *process = new QProcess(this);
    m_process = process;
    process->setStandardInputFile(QProcess::nullDevice());
    process->setStandardOutputFile(QProcess::nullDevice());
    process->setStandardErrorFile(QProcess::nullDevice());
    auto *timeout = new QTimer(process);
    timeout->setSingleShot(true);
    connect(timeout, &QTimer::timeout, process, [this, process] {
        m_timedOut = true;
        process->kill();
    });
    connect(process, &QProcess::errorOccurred, this, [this, process](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            m_extractionDir.reset();
            restoreControls();
            m_result->setText(tr("Could not start Bubblewrap. Check that it is installed and executable."));
            process->deleteLater();
        }
    });
    connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this, process](int code, QProcess::ExitStatus status) {
        m_extractionDir.reset();
        restoreControls();
        if (!m_timedOut && status == QProcess::NormalExit && code == 0) {
            m_result->setText(tr("The selected program reported that the configuration check succeeded. "
                                 "This does not prove DNS connectivity or that all settings are supported. "
                                 "The file may change; nothing was applied."));
        } else {
            m_result->setText(tr("The check could not complete or the program rejected the configuration. "
                                 "Verify Bubblewrap/user-namespace support, file permissions, and the selected "
                                 "program and configuration. Details are suppressed because they may contain "
                                 "sensitive values. Nothing was applied."));
        }
        process->deleteLater();
    });
    process->start(QStringLiteral("/usr/bin/bwrap"),
                   {QStringLiteral("--unshare-all"), QStringLiteral("--die-with-parent"),
                    QStringLiteral("--new-session"), QStringLiteral("--clearenv"),
                    QStringLiteral("--setenv"), QStringLiteral("PATH"), QStringLiteral("/usr/bin:/bin"),
                    QStringLiteral("--setenv"), QStringLiteral("HOME"), QStringLiteral("/nonexistent"),
                    QStringLiteral("--ro-bind"), QStringLiteral("/"), QStringLiteral("/"),
                    QStringLiteral("--proc"), QStringLiteral("/proc"), QStringLiteral("--dev"),
                    QStringLiteral("/dev"), QStringLiteral("--chdir"), QFileInfo(config).absolutePath(),
                    QStringLiteral("--"), helper, program, config});
    timeout->start(30000);
}
