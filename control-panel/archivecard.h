#pragma once

#include "servicebackend.h"

#include <QGroupBox>

class QLabel;
class QProcess;
class QPushButton;
class QComboBox;

class ArchiveCard : public QGroupBox
{
    Q_OBJECT

public:
    ArchiveCard(const QString &name, ServiceId service, QWidget *parent = nullptr);
    void setBackend(const ServiceBackend &backend);

private:
    void chooseArchive();
    Q_INVOKABLE void refreshDownloads();
    Q_INVOKABLE void inspect(const QString &path);
    void finish(QProcess *process);
    void install();

    ServiceId m_service;
    QLabel *m_file;
    QLabel *m_report;
    QPushButton *m_choose;
    QPushButton *m_install;
    ServiceBackend m_backend;
    QString m_selectedPath;
    QString m_sha256;
    QString m_architecture;
    QString m_version;
    QString m_verification;
    bool m_canInstall = false;
    QByteArray m_output;
    bool m_timedOut = false;
    bool m_tooMuchOutput = false;
    QLabel *m_downloadStatus;
    QComboBox *m_downloads;
    QPushButton *m_inspectDownload;
};
