#include "configcheckcard.h"

#include <QCoreApplication>
#include <QDir>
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
#include <QVBoxLayout>

namespace {
QWidget *pathSelector(QLineEdit *edit, const QString &dialogTitle, const QString &filter,
                      QWidget *parent)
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
    QObject::connect(browse, &QPushButton::clicked, row, [edit, row, dialogTitle, filter] {
        const QString path = QFileDialog::getOpenFileName(row, dialogTitle, {}, filter);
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
      m_result(new QLabel(tr("Not checked."), this))
{
    auto *layout = new QVBoxLayout(this);
    auto *help = new QLabel(tr("Choose a trusted dnscrypt-proxy executable and a configuration file. "
                               "The selected program checks the file in an isolated environment; "
                               "no configuration is applied."), this);
    help->setWordWrap(true);
    layout->addWidget(help);
    auto *form = new QFormLayout;
    m_executable->setAccessibleName(tr("dnscrypt-proxy executable path"));
    m_config->setAccessibleName(tr("dnscrypt-proxy configuration path"));
    m_executableRow = pathSelector(m_executable, tr("Choose dnscrypt-proxy executable"), {}, this);
    m_configRow = pathSelector(m_config, tr("Choose configuration"), tr("TOML files (*.toml);;All files (*)"), this);
    form->addRow(tr("&Executable:"), m_executableRow);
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

void ConfigCheckCard::confirmCheck()
{
    QMessageBox confirm(QMessageBox::Question, tr("Run configuration check"),
                        tr("Run the selected executable as your user with -config and -check?\n\n"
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
    if (!program.isAbsolute() || !program.isFile() || !program.isExecutable()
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
    m_result->setText(tr("Checking configuration…"));
    auto *process = new QProcess(this);
    process->setStandardInputFile(QProcess::nullDevice());
    process->setStandardOutputFile(QProcess::nullDevice());
    process->setStandardErrorFile(QProcess::nullDevice());
    auto *timeout = new QTimer(process);
    timeout->setSingleShot(true);
    connect(timeout, &QTimer::timeout, process, [this, process] {
        m_timedOut = true;
        process->kill();
    });
    const auto restore = [this] {
        m_check->setEnabled(true);
        m_executableRow->setEnabled(true);
        m_configRow->setEnabled(true);
    };
    connect(process, &QProcess::errorOccurred, this, [this, process, restore](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            restore();
            m_result->setText(tr("Could not start Bubblewrap. Check that it is installed and executable."));
            process->deleteLater();
        }
    });
    connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this, process, restore](int code, QProcess::ExitStatus status) {
        restore();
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
                    QStringLiteral("/dev"), QStringLiteral("--chdir"), config.absolutePath(),
                    QStringLiteral("--"), helper, program.absoluteFilePath(), config.absoluteFilePath()});
    timeout->start(30000);
}
