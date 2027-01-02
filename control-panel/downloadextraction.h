#pragma once

#include <QObject>
#include <QString>
#include <QTemporaryFile>

class QProcess;

QString dnscryptDownloadsDirectory();
bool prepareDnscryptDownloadsDirectory();

class DownloadExtraction : public QObject
{
    Q_OBJECT

public:
    DownloadExtraction(const QString &archive, const QString &digest,
                       const QString &directory, QObject *parent = nullptr);
    void start();

signals:
    void finished(bool success, const QString &path, bool sampleSaved);

private:
    void finish(bool success);
    void saveSample(bool executableSaved);

    QString m_archive;
    QString m_digest;
    QString m_directory;
    QTemporaryFile m_output;
    QProcess *m_process;
    bool m_finished = false;
};
