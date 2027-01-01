#include "versioncard.h"

#include <QFileDialog>
#include <QFileInfo>
#include <QLabel>
#include <QMessageBox>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QTimer>
#include <QVBoxLayout>

VersionCard::VersionCard(const QString &name, ServiceId service, QWidget *parent)
    : QGroupBox(name, parent), m_service(service),
      m_result(new QLabel(tr("Local version not checked."), this)),
      m_choose(new QPushButton(tr("Choose executable and check version"), this))
{
    auto *layout = new QVBoxLayout(this);
    auto *help = new QLabel(tr("Select an installed executable you trust. The panel runs it as your user "
                               "with --version; it does not determine which executable the service uses."), this);
    help->setWordWrap(true);
    layout->addWidget(help);
    layout->addWidget(m_choose);
    m_result->setTextFormat(Qt::PlainText);
    m_result->setAccessibleName(tr("Local version result"));
    m_result->setWordWrap(true);
    m_result->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    layout->addWidget(m_result);
    connect(m_choose, &QPushButton::clicked, this, &VersionCard::chooseExecutable);
}

void VersionCard::chooseExecutable()
{
    const QString path = QFileDialog::getOpenFileName(this, tr("Choose an installed executable"));
    if (path.isEmpty())
        return;
    QMessageBox confirm(QMessageBox::Question, tr("Run version check"),
                        tr("Run this executable as your user with --version?\n\n%1\n\n"
                           "Only proceed if you trust this file.").arg(path),
                        QMessageBox::Yes | QMessageBox::No, this);
    confirm.setTextFormat(Qt::PlainText);
    confirm.setDefaultButton(QMessageBox::No);
    if (confirm.exec() == QMessageBox::Yes)
        checkExecutable(path);
}

void VersionCard::checkExecutable(const QString &path)
{
    if (!m_choose->isEnabled() || path.isEmpty())
        return;
    emit versionChanged({});
    const QFileInfo file(path);
    if (!file.isAbsolute() || !file.isFile() || !file.isExecutable()) {
        m_result->setText(tr("Could not run the selected file. Choose an executable file."));
        return;
    }

    m_choose->setEnabled(false);
    m_output.clear();
    m_timedOut = false;
    m_tooMuchOutput = false;
    m_result->setText(tr("Checking %1…").arg(path));
    auto *process = new QProcess(this);
    process->setProperty("executablePath", path);
    process->setStandardInputFile(QProcess::nullDevice());
    process->setStandardErrorFile(QProcess::nullDevice());
    auto *timeout = new QTimer(process);
    timeout->setSingleShot(true);
    connect(timeout, &QTimer::timeout, process, [this, process] {
        m_timedOut = true;
        process->kill();
    });
    connect(process, &QProcess::readyReadStandardOutput, this, [this, process] {
        m_output.append(process->read(qMax<qint64>(0, 4097 - m_output.size())));
        if (m_output.size() > 4096 || process->bytesAvailable() > 0) {
            m_tooMuchOutput = true;
            process->kill();
        }
    });
    connect(process, &QProcess::errorOccurred, this, [this, process](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            m_result->setText(tr("Could not start the selected executable. Check its permissions and "
                                 "whether it is compatible with this system."));
            m_choose->setEnabled(true);
            process->deleteLater();
        }
    });
    connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this, process](int, QProcess::ExitStatus) { finish(process); });
    process->start(path, {QStringLiteral("--version")});
    timeout->start(5000);
}

void VersionCard::finish(QProcess *process)
{
    m_output.append(process->read(qMax<qint64>(0, 4097 - m_output.size())));
    const QString path = process->property("executablePath").toString();
    const bool success = !m_timedOut && !m_tooMuchOutput && m_output.size() <= 4096
        && process->exitStatus() == QProcess::NormalExit && process->exitCode() == 0;
    m_choose->setEnabled(true);
    if (!success) {
        m_result->setText(tr("Could not determine the version of %1. The check failed, timed out, "
                             "or returned too much output.").arg(path));
        process->deleteLater();
        return;
    }

    const QString output = QString::fromUtf8(m_output).trimmed();
    const QString number = QStringLiteral("(v?[0-9]+\\.[0-9]+\\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?)");
    const QRegularExpression expression(
        m_service == ServiceId::AdGuardHome
            ? QStringLiteral("\\AAdGuard Home, version\\s+") + number + QStringLiteral("\\z")
            : QStringLiteral("\\A") + number + QStringLiteral("\\z"));
    const auto match = expression.match(output);
    if (!match.hasMatch() || match.captured(1).size() > 64) {
        m_result->setText(tr("The selected executable did not return a recognized %1 version. "
                             "Check that you selected the correct program.")
                              .arg(title()));
    } else {
        m_result->setText(tr("Selected executable: %1\nReported version: %2\n"
                             "This may not be the executable used by the system service.")
                              .arg(path, match.captured(1)));
        emit versionChanged(match.captured(1));
    }
    process->deleteLater();
}
