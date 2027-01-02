#include "downloadextraction.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QTimer>
#include <unistd.h>

QString dnscryptDownloadsDirectory()
{
    return QDir(QDir::homePath()).filePath(QStringLiteral("dns-control-downloads"));
}

bool prepareDnscryptDownloadsDirectory()
{
    const QString path = dnscryptDownloadsDirectory();
    const bool created = QDir().mkdir(path);
    const QFileInfo info(path);
    if (info.isSymLink() || !info.isDir() || info.ownerId() != getuid())
        return false;
    if (created && !QFile::setPermissions(path, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner))
        return false;
    const auto permissions = QFileInfo(path).permissions();
    return (permissions & (QFile::ReadGroup | QFile::WriteGroup | QFile::ExeGroup
                           | QFile::ReadOther | QFile::WriteOther | QFile::ExeOther)) == 0
        && (permissions & (QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner))
            == (QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
}

DownloadExtraction::DownloadExtraction(const QString &archive, const QString &digest,
                                       const QString &directory, QObject *parent)
    : QObject(parent), m_archive(archive), m_digest(digest), m_directory(directory),
      m_output(QDir(directory).filePath(QStringLiteral(".executable-XXXXXX"))),
      m_process(new QProcess(this))
{
}

void DownloadExtraction::start()
{
    if (!m_output.open()) {
        finish(false);
        return;
    }
    const QString temporary = m_output.fileName();
    m_output.close();
    m_process->setStandardInputFile(QProcess::nullDevice());
    m_process->setStandardOutputFile(temporary);
    m_process->setStandardErrorFile(QProcess::nullDevice());
    auto *timer = new QTimer(m_process);
    timer->setSingleShot(true);
    connect(timer, &QTimer::timeout, m_process, &QProcess::kill);
    connect(m_process, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart)
            finish(false);
    });
    connect(m_process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this, [this](int code, QProcess::ExitStatus status) {
        finish(status == QProcess::NormalExit && code == 0);
    });
    m_process->start(QDir(QCoreApplication::applicationDirPath())
                         .filePath(QStringLiteral("dns-archive-inspector")),
                     {QStringLiteral("dnscrypt-executable"), m_archive, m_digest});
    timer->start(120000);
}

void DownloadExtraction::finish(bool success)
{
    if (m_finished)
        return;
    m_finished = true;
    const QString destination = QDir(m_directory).filePath(QStringLiteral("dnscrypt-proxy"));
    success = success && QFile::setPermissions(m_output.fileName(), QFile::ReadOwner | QFile::ExeOwner)
        && m_output.rename(destination);
    if (success)
        m_output.setAutoRemove(false);
    emit finished(success, success ? destination : QString());
    deleteLater();
}
