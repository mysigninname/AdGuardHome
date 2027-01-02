#pragma once

#include <QGroupBox>
#include <QUrl>
#include <QTemporaryDir>
#include <QByteArray>
#include <memory>

#include "servicebackend.h"

class QLabel;
class QNetworkAccessManager;
class QPushButton;
class QProcess;
class QNetworkReply;
class QProgressBar;

class ReleaseCard : public QGroupBox
{
    Q_OBJECT

public:
    ReleaseCard(const QString &name, const QUrl &apiUrl, const QString &source,
                QWidget *parent = nullptr, QNetworkAccessManager *network = nullptr);
    void setLocalVersion(const QString &version);
    void setBackend(const ServiceBackend &backend);

private:
    void check();
    void showRelease();
    void download();
    void downloadUrl(const QUrl &url);
    void finishDownload(QNetworkReply *reply);
    void update();
    void finishUpdate(QProcess *process);

    QUrl m_apiUrl;
    QLabel *m_result;
    QPushButton *m_button;
    QPushButton *m_download;
    QPushButton *m_update;
    QPushButton *m_notes;
    QProgressBar *m_progress;
    QNetworkAccessManager *m_network;
    QString m_localVersion;
    QString m_latestVersion;
    QString m_releaseNotes;
    QString m_assetUrl;
    QString m_assetName;
    QString m_assetDigest;
    QString m_signatureUrl;
    QString m_signatureName;
    std::unique_ptr<QTemporaryDir> m_temp;
    QString m_tempArchive;
    QString m_tempSignature;
    QString m_archiveDigest;
    bool m_downloadReady = false;
    int m_redirects = 0;
    ServiceBackend m_backend;
    bool m_dnscrypt = false;
    bool m_downloadingSignature = false;
    QByteArray m_downloadData;
};
