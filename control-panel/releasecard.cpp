#include "releasecard.h"
#include "releaseasset.h"
#include "signatureverify.h"
#include "configdraftdialog.h"
#include "changelogdialog.h"
#include "downloadextraction.h"

#include <QCoreApplication>
#include <QDialog>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonArray>
#include <QJsonObject>
#include <QLabel>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QScopeGuard>
#include <QSslSocket>
#include <QSysInfo>
#include <QTimer>
#include <QVBoxLayout>

#include <memory>

namespace {
int compareStableVersions(const QString &left, const QString &right, bool &comparable)
{
    static const QRegularExpression version(QStringLiteral("\\Av?([0-9]+)\\.([0-9]+)\\.([0-9]+)\\z"));
    const auto a = version.match(left);
    const auto b = version.match(right);
    comparable = a.hasMatch() && b.hasMatch();
    if (!comparable)
        return 0;
    for (int i = 1; i <= 3; ++i) {
        QString x = a.captured(i);
        QString y = b.captured(i);
        while (x.size() > 1 && x.startsWith(QLatin1Char('0')))
            x.remove(0, 1);
        while (y.size() > 1 && y.startsWith(QLatin1Char('0')))
            y.remove(0, 1);
        if (x.size() != y.size())
            return x.size() < y.size() ? -1 : 1;
        const int cmp = QString::compare(x, y, Qt::CaseSensitive);
        if (cmp != 0)
            return cmp < 0 ? -1 : 1;
    }
    return 0;
}
}

ReleaseCard::ReleaseCard(const QString &name, const QUrl &apiUrl, const QString &source,
                         QWidget *parent, QNetworkAccessManager *network)
    : QGroupBox(name, parent), m_apiUrl(apiUrl), m_result(new QLabel(tr("Not checked."), this)),
      m_button(new QPushButton(tr("Check latest release online"), this)),
      m_download(new QPushButton(tr("Download and verify release"), this)),
      m_update(new QPushButton(tr("Install verified download…"), this)),
      m_notes(new QPushButton(tr("Read latest release notes…"), this)),
      m_progress(new QProgressBar(this)),
      m_network(network ? network : new QNetworkAccessManager(this)),
      m_backend(detectServiceBackend()),
      m_dnscrypt(name.contains(QStringLiteral("dnscrypt"), Qt::CaseInsensitive))
{
    auto *layout = new QVBoxLayout(this);
    auto *sourceLabel = new QLabel(this);
    const QUrl releasePage(source);
    if (releasePage.scheme() == QLatin1String("https")
        && releasePage.host() == QLatin1String("github.com")) {
        sourceLabel->setText(tr("Official releases: <a href=\"%1\">Open download page</a>")
                                 .arg(releasePage.toString().toHtmlEscaped()));
        sourceLabel->setTextFormat(Qt::RichText);
        sourceLabel->setOpenExternalLinks(true);
    } else {
        sourceLabel->setText(tr("Official source: %1").arg(source));
        sourceLabel->setTextFormat(Qt::PlainText);
    }
    sourceLabel->setWordWrap(true);
    layout->addWidget(sourceLabel);
    const QString architecture = QSysInfo::currentCpuArchitecture();
    const ServiceId service = m_dnscrypt ? ServiceId::DnscryptProxy : ServiceId::AdGuardHome;
    const bool supported = !releaseArchiveName(service, architecture, QStringLiteral("1.2.3")).isEmpty();
    auto *format = new QLabel(supported
        ? tr("Detected system architecture: %1. The latest release check selects a matching Linux archive automatically.")
              .arg(architecture)
        : tr("Detected system architecture: %1. Automatic archive selection is unavailable; "
             "review the official release page manually.")
              .arg(architecture.isEmpty() ? tr("unknown") : architecture),
        this);
    format->setAccessibleName(tr("Detected system architecture"));
    format->setTextFormat(Qt::PlainText);
    format->setWordWrap(true);
    layout->addWidget(format);
    if (!m_dnscrypt) {
        auto *steps = new QLabel(tr("1. Check the latest official release.\n"
                                    "2. Confirm downloading and verifying the selected archive.\n"
                                    "3. Review and confirm installation of the verified download.\n\n"
                                    "If you download manually, use the Offline Install tab."),
                                 this);
        steps->setWordWrap(true);
        layout->addWidget(steps);
    }
    connect(m_button, &QPushButton::clicked, this, &ReleaseCard::check);
    m_button->setProperty("primaryAction", true);
    layout->addWidget(m_button);
    m_download->setEnabled(false);
    m_update->setEnabled(false);
    layout->addWidget(m_download);
    m_progress->setAccessibleName(tr("Download progress"));
    m_progress->hide();
    layout->addWidget(m_progress);
    layout->addWidget(m_update);
    m_notes->setEnabled(false);
    layout->addWidget(m_notes);
    connect(m_notes, &QPushButton::clicked, this, [this] {
        QDialog dialog(this);
        dialog.setWindowTitle(tr("Release notes: %1").arg(m_latestVersion));
        dialog.resize(700, 500);
        auto *layout = new QVBoxLayout(&dialog);
        auto *notice = new QLabel(tr("These are the latest release notes, not a complete compatibility "
                                     "or configuration changelog. Review the project history separately."),
                                  &dialog);
        notice->setWordWrap(true);
        layout->addWidget(notice);
        auto *text = new QPlainTextEdit(&dialog);
        text->setAccessibleName(tr("Latest release notes"));
        text->setReadOnly(true);
        text->setPlainText(m_releaseNotes);
        layout->addWidget(text);
        auto *close = new QPushButton(tr("Close"), &dialog);
        layout->addWidget(close);
        connect(close, &QPushButton::clicked, &dialog, &QDialog::accept);
        dialog.exec();
    });
    if (m_dnscrypt) {
        auto *changelog = new QPushButton(tr("Review project changelog…"), this);
        layout->addWidget(changelog);
        connect(changelog, &QPushButton::clicked, this, [this] {
            ChangelogDialog dialog(m_network, this);
            dialog.exec();
        });
        auto *prepare = new QPushButton(tr("Open configuration sample from download…"), this);
        layout->addWidget(prepare);
        connect(prepare, &QPushButton::clicked, this, [this] {
            if (!m_downloadReady) {
                QMessageBox::warning(this, tr("Verify download first"),
                                     tr("Download and verify the release before opening its configuration sample."));
                return;
            }
            ConfigDraftDialog dialog(this);
            dialog.loadArchiveSample(m_tempArchive, m_archiveDigest);
            dialog.exec();
        });
    }
    m_result->setTextFormat(Qt::PlainText);
    m_result->setAccessibleName(tr("Latest release result"));
    m_result->setWordWrap(true);
    m_result->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    layout->addWidget(m_result);
    connect(m_download, &QPushButton::clicked, this, &ReleaseCard::download);
    connect(m_update, &QPushButton::clicked, this, &ReleaseCard::update);
}

void ReleaseCard::setLocalVersion(const QString &version)
{
    m_localVersion = version;
    if (!m_latestVersion.isEmpty() && m_button->isEnabled())
        showRelease();
}

void ReleaseCard::setBackend(const ServiceBackend &backend)
{
    m_backend = backend;
    m_update->setEnabled(m_downloadReady && m_backend.init != InitSystem::Unknown);
}

void ReleaseCard::showRelease()
{
    QString comparison;
    if (m_localVersion.isEmpty()) {
        comparison = tr("Use the local version check above to inspect an installed executable.");
    } else {
        bool comparable = false;
        const int order = compareStableVersions(m_localVersion, m_latestVersion, comparable);
        if (!comparable) {
            comparison = tr("The selected executable reports %1; this version cannot be compared "
                            "automatically.").arg(m_localVersion);
        } else if (order < 0) {
            comparison = tr("The selected executable reports %1, which is older than this release.")
                             .arg(m_localVersion);
        } else if (order > 0) {
            comparison = tr("The selected executable reports %1, which is newer than this stable release.")
                             .arg(m_localVersion);
        } else {
            comparison = tr("The selected executable reports %1, matching this release.").arg(m_localVersion);
        }
        comparison += tr(" The service may use a different executable.");
    }
    const QString asset = m_assetName.isEmpty()
        ? tr("No unique matching archive was found; automatic download is unavailable.")
        : tr("Selected matching archive: %1").arg(m_assetName);
    m_result->setText(tr("Latest stable release: %1\nSystem architecture: %2\n%3\nOfficial source: %4\n%5")
                          .arg(m_latestVersion, QSysInfo::currentCpuArchitecture(), comparison,
                               m_apiUrl.toString(), asset));
}

void ReleaseCard::check()
{
    m_progress->hide();
    m_latestVersion.clear();
    m_releaseNotes.clear();
    m_notes->setEnabled(false);
    m_assetUrl.clear();
    m_downloadReady = false;
    m_download->setEnabled(false);
    m_update->setEnabled(false);
    m_button->setEnabled(false);
    m_result->setText(tr("Checking the official release source…"));
    QNetworkRequest request(m_apiUrl);
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    request.setAttribute(QNetworkRequest::CookieLoadControlAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::CookieSaveControlAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::AuthenticationReuseAttribute, QNetworkRequest::Manual);
    request.setRawHeader("Accept", "application/vnd.github+json");
    request.setRawHeader("User-Agent", "DNS-Control-Panel");
    auto *reply = m_network->get(request);
    reply->setReadBufferSize(65536);
    auto *timeout = new QTimer(reply);
    timeout->setSingleShot(true);
    auto timedOut = std::make_shared<bool>(false);
    connect(timeout, &QTimer::timeout, reply, [reply, timedOut] {
        *timedOut = true;
        reply->abort();
    });
    auto body = std::make_shared<QByteArray>();
    auto tooLarge = std::make_shared<bool>(false);
    connect(reply, &QNetworkReply::readyRead, reply, [reply, body, tooLarge] {
        body->append(reply->read(262145 - body->size()));
        if (body->size() > 262144) {
            *tooLarge = true;
            reply->abort();
        }
    });
    connect(reply, &QNetworkReply::finished, this, [this, reply, body, tooLarge, timedOut] {
        const QByteArray tail = reply->read(qMax<qint64>(0, 262145 - body->size()));
        if (body->size() + tail.size() > 262144)
            *tooLarge = true;
        else
            body->append(tail);
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        if (*tooLarge) {
            m_result->setText(tr("Release response was too large. Try again later."));
        } else if (status == 403 || status == 429) {
            m_result->setText(tr("The release source denied or rate-limited the request. Try again later."));
        } else if (status >= 300 && status < 400) {
            m_result->setText(tr("The release source redirected the request. Redirects are not followed."));
        } else if (*timedOut || reply->error() == QNetworkReply::TimeoutError) {
            m_result->setText(tr("The release check timed out. Check your connection or firewall and retry."));
        } else if (status >= 400) {
            m_result->setText(tr("The release source returned HTTP %1. Try again later.").arg(status));
        } else if (!QSslSocket::supportsSsl() && m_apiUrl.scheme() == QLatin1String("https")) {
            m_result->setText(tr("The TLS library could not be loaded. The application cannot securely "
                                 "check releases; use a local archive or check the AppImage installation."));
        } else if (reply->error() == QNetworkReply::SslHandshakeFailedError) {
            m_result->setText(tr("A secure connection could not be established. Check your system "
                                 "clock, certificate trust store, and any HTTPS filtering."));
        } else if (reply->error() == QNetworkReply::HostNotFoundError) {
            m_result->setText(tr("The release host could not be found. Check DNS and your connection."));
        } else if (reply->error() != QNetworkReply::NoError || status != 200) {
            m_result->setText(tr("Could not check the official release source (network error %1). "
                                 "Check your connection, firewall, or proxy settings. Local management "
                                 "remains available offline.").arg(static_cast<int>(reply->error())));
        } else {
            QJsonParseError error;
            const auto document = QJsonDocument::fromJson(*body, &error);
            const auto object = document.object();
            const QString tag = object.value(QStringLiteral("tag_name")).toString();
            static const QRegularExpression version(QStringLiteral("\\Av?[0-9]+\\.[0-9]+\\.[0-9]+\\z"));
            if (error.error != QJsonParseError::NoError || !document.isObject()
                || !object.value(QStringLiteral("draft")).isBool()
                || !object.value(QStringLiteral("prerelease")).isBool()
                || object.value(QStringLiteral("draft")).toBool()
                || object.value(QStringLiteral("prerelease")).toBool()
                || tag.size() > 64 || !version.match(tag).hasMatch()) {
                m_result->setText(tr("The release source returned an unrecognized response. "
                                     "Check its release page manually."));
            } else {
                m_latestVersion = tag;
                const QJsonValue notes = object.value(QStringLiteral("body"));
                if (notes.isString()) {
                    m_releaseNotes = notes.toString();
                    m_notes->setEnabled(!m_releaseNotes.trimmed().isEmpty());
                }
                m_assetUrl.clear();
                m_assetName.clear();
                m_assetDigest.clear();
                m_signatureUrl.clear();
                m_signatureName.clear();
                m_downloadReady = false;
                m_archiveDigest.clear();
                m_update->setEnabled(false);
                const QString expected = releaseArchiveName(
                    m_dnscrypt ? ServiceId::DnscryptProxy : ServiceId::AdGuardHome,
                    QSysInfo::currentCpuArchitecture(), tag);
                int archiveCount = 0;
                int signatureCount = 0;
                const QJsonArray assets = object.value(QStringLiteral("assets")).toArray();
                for (const QJsonValue &value : assets) {
                    const QJsonObject asset = value.toObject();
                    const QString name = asset.value(QStringLiteral("name")).toString();
                    const QString url = asset.value(QStringLiteral("browser_download_url")).toString();
                    const QString digest = asset.value(QStringLiteral("digest")).toString();
                    if (!expected.isEmpty() && name == expected) {
                        ++archiveCount;
                        m_assetName = name;
                        m_assetUrl = url;
                        m_assetDigest = digest.startsWith(QStringLiteral("sha256:"))
                                            ? digest.mid(7) : QString();
                    } else if (m_dnscrypt && !expected.isEmpty()
                               && name == expected + QStringLiteral(".minisig")) {
                        ++signatureCount;
                        m_signatureName = name;
                        m_signatureUrl = url;
                    }
                }
                if (archiveCount != 1 || m_assetUrl.isEmpty()) {
                    m_assetName.clear();
                    m_assetUrl.clear();
                } else {
                    m_download->setEnabled(true);
                }
                if (signatureCount != 1) {
                    m_signatureName.clear();
                    m_signatureUrl.clear();
                }
                showRelease();
            }
        }
        m_button->setEnabled(true);
        reply->deleteLater();
    });
    timeout->start(10000);
}

void ReleaseCard::download()
{
    if (m_assetUrl.isEmpty())
        return;
    static const QRegularExpression safeName(QStringLiteral("\\A[A-Za-z0-9_.+-]+\\z"));
    if (!safeName.match(m_assetName).hasMatch()) {
        m_result->setText(tr("The release asset name was not recognized as a safe file name."));
        return;
    }
    if (QMessageBox::question(this, tr("Download official release"),
                              tr("Download %1 (%2) for the detected system architecture %3 "
                                 "from the project's official GitHub release?\n\n"
                                 "The archive and any required verification file will be downloaded "
                                 "to a private folder under %4. Verified downloads remain there after "
                                 "the panel closes. For dnscrypt-proxy, the matching executable is also "
                                 "extracted to that folder. "
                                 "No service is installed without a separate confirmation.")
                                  .arg(m_assetName, m_latestVersion, QSysInfo::currentCpuArchitecture(),
                                       m_dnscrypt ? dnscryptDownloadsDirectory() : QDir::homePath()),
                              QMessageBox::Yes | QMessageBox::No, QMessageBox::No)
        != QMessageBox::Yes)
        return;
    m_downloadReady = false;
    m_update->setEnabled(false);
    m_tempArchive.clear();
    m_archiveDigest.clear();
    if (m_dnscrypt && !prepareDnscryptDownloadsDirectory()) {
        m_result->setText(tr("Could not create or use the private download directory %1. "
                             "It must be owned by you and inaccessible to other users.")
                              .arg(dnscryptDownloadsDirectory()));
        return;
    }
    const QString folder = m_dnscrypt
        ? QDir(dnscryptDownloadsDirectory()).filePath(m_assetName + QStringLiteral("-XXXXXX"))
        : QDir(QDir::homePath()).filePath(QStringLiteral("dns-control-download-XXXXXX"));
    m_temp = std::make_unique<QTemporaryDir>(folder);
    if (!m_temp->isValid()) {
        m_result->setText(tr("Could not create a private download folder in %1. Check permissions and disk space.")
                              .arg(QDir::homePath()));
        return;
    }
    m_button->setEnabled(false);
    m_download->setEnabled(false);
    m_update->setEnabled(false);
    m_downloadingSignature = false;
    m_redirects = 0;
    m_downloadData.clear();
    m_tempArchive = m_temp->filePath(m_assetName);
    m_tempSignature.clear();
    m_result->setText(tr("Downloading the selected official release asset…"));
    downloadUrl(QUrl::fromUserInput(m_assetUrl));
}

void ReleaseCard::downloadUrl(const QUrl &url)
{
    if (!url.isValid() || url.scheme() != QLatin1String("https")
        || (url.host() != QLatin1String("github.com")
            && url.host() != QLatin1String("objects.githubusercontent.com")
            && url.host() != QLatin1String("release-assets.githubusercontent.com")
            && url.host() != QLatin1String("api.github.com"))) {
        m_result->setText(tr("The download URL was not on an expected official GitHub host."));
        m_progress->hide();
        m_download->setEnabled(true);
        m_button->setEnabled(true);
        return;
    }
    QNetworkRequest request(url);
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    request.setRawHeader("Accept", "application/octet-stream");
    request.setRawHeader("User-Agent", "DNS-Control-Panel");
    m_progress->setRange(0, 0);
    m_progress->setFormat(m_downloadingSignature ? tr("Downloading signature…")
                                                 : tr("Downloading archive…"));
    m_progress->show();
    auto *reply = m_network->get(request);
    reply->setReadBufferSize(65536);
    auto *timeout = new QTimer(reply);
    timeout->setSingleShot(true);
    connect(timeout, &QTimer::timeout, reply, &QNetworkReply::abort);
    connect(reply, &QNetworkReply::downloadProgress, this, [this](qint64 received, qint64 total) {
        if (total <= 0 || received < 0) {
            m_progress->setRange(0, 0);
            return;
        }
        m_progress->setRange(0, 100);
        m_progress->setValue(static_cast<int>(qBound<qint64>(0, received, total) * 100.0 / total));
        m_progress->setFormat(m_downloadingSignature ? tr("Downloading signature: %p%")
                                                     : tr("Downloading archive: %p%"));
    });
    connect(reply, &QNetworkReply::readyRead, reply, [this, reply] {
        m_downloadData.append(reply->read(65536));
        if (m_downloadData.size() > 1024 * 1024 * 1024) {
            m_downloadData.clear();
            reply->abort();
        }
    });
    connect(reply, &QNetworkReply::finished, this, [this, reply] { finishDownload(reply); });
    timeout->start(60000);
}

void ReleaseCard::finishDownload(QNetworkReply *reply)
{
    bool continues = false;
    const auto finish = qScopeGuard([this, &continues] {
        if (!continues)
            m_button->setEnabled(true);
    });
    m_downloadData.append(reply->readAll());
    const int httpStatus = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    if (httpStatus >= 300 && httpStatus < 400) {
        const QUrl location = reply->header(QNetworkRequest::LocationHeader).toUrl();
        reply->deleteLater();
        if (++m_redirects > 5 || !location.isValid()) {
            m_progress->hide();
            m_downloadData.clear();
            m_result->setText(tr("The download redirected too many times or used an invalid target."));
            m_download->setEnabled(true);
            return;
        }
        continues = true;
        downloadUrl(location);
        return;
    }
    if (reply->error() != QNetworkReply::NoError || httpStatus != 200) {
        m_progress->hide();
        m_downloadData.clear();
        m_result->setText(tr("The official asset could not be downloaded. Check connectivity and try again."));
        m_download->setEnabled(true);
        reply->deleteLater();
        return;
    }

    m_progress->hide();
    if (m_downloadingSignature) {
        QFile signature(m_tempSignature);
        if (!signature.open(QIODevice::WriteOnly | QIODevice::Truncate)
            || signature.write(m_downloadData) != m_downloadData.size()
            || !signature.flush() || !signature.setPermissions(QFile::ReadOwner | QFile::WriteOwner)) {
            m_downloadData.clear();
            m_result->setText(tr("The signature could not be saved safely."));
            m_download->setEnabled(true);
            reply->deleteLater();
            return;
        }
        signature.close();
        m_downloadData.clear();
        const QString sha = archiveSha256(m_tempArchive);
        if (sha.isEmpty()) {
            m_result->setText(tr("The downloaded archive could not be read for verification."));
            m_download->setEnabled(true);
            reply->deleteLater();
            return;
        }
        if (sha != m_archiveDigest) {
            m_result->setText(tr("The downloaded archive changed before signature verification."));
            m_download->setEnabled(true);
            reply->deleteLater();
            return;
        }
        SignatureStatus status = verifyDnscryptSignature(m_tempArchive, sha, minisignExecutable());
        if (status != SignatureStatus::Verified) {
            m_result->setText(status == SignatureStatus::ToolUnavailable
                ? tr("Minisign is unavailable. Use an AppImage that bundles Minisign, or install "
                     "the system Minisign tool and retry. The archive has not been verified.")
                : status == SignatureStatus::Failed
                    ? tr("Downloaded archive signature verification failed. Do not install this archive.")
                    : tr("The signature verifier could not complete. Check the verifier installation "
                         "and retry. The archive has not been verified."));
            m_download->setEnabled(true);
            reply->deleteLater();
            return;
        }
        m_temp->setAutoRemove(false);
        m_result->setText(tr("Signature verified. Extracting the matching executable…"));
        auto *extract = new DownloadExtraction(m_tempArchive, sha, m_temp->path(), this);
        connect(extract, &DownloadExtraction::finished, this, [this, sha](bool ok, const QString &path, bool sampleSaved) {
            m_downloadReady = true;
            m_button->setEnabled(true);
            m_update->setEnabled(m_backend.init != InitSystem::Unknown);
            m_result->setText(tr("Verified download: %1\nSHA-256: %2\n"
                                 "DNSCrypt signature verified for this downloaded snapshot.\n%3\n%4")
                                  .arg(m_tempArchive, sha,
                                       ok ? tr("Extracted executable: %1").arg(path)
                                          : tr("Executable extraction failed. You can still open the "
                                               "archive sample and check it against the archive."),
                                       sampleSaved
                                           ? tr("Saved read-only release example: %1").arg(
                                               QDir(m_temp->path()).filePath(QStringLiteral("example-dnscrypt-proxy.toml")))
                                           : tr("Could not save the release example. It remains available in the archive.")));
        });
        continues = true;
        extract->start();
        reply->deleteLater();
        return;
    }

    QFile archive(m_tempArchive);
    if (!archive.open(QIODevice::WriteOnly | QIODevice::Truncate)
        || archive.write(m_downloadData) != m_downloadData.size()
        || !archive.flush() || !archive.setPermissions(QFile::ReadOwner | QFile::WriteOwner)) {
        m_downloadData.clear();
        m_result->setText(tr("The release asset could not be saved safely."));
        m_download->setEnabled(true);
        reply->deleteLater();
        return;
    }
    archive.close();
    const QString sha = archiveSha256(m_tempArchive);
    m_downloadData.clear();
    if (sha.isEmpty()) {
        m_result->setText(tr("The downloaded archive could not be read for verification."));
        m_download->setEnabled(true);
        reply->deleteLater();
        return;
    }
    if (!m_assetDigest.isEmpty() && sha.compare(m_assetDigest, Qt::CaseInsensitive) != 0) {
        m_result->setText(tr("SHA-256 mismatch: the downloaded file does not match the official asset digest."));
        m_download->setEnabled(true);
        reply->deleteLater();
        return;
    }
    m_archiveDigest = sha;
    if (m_dnscrypt) {
        if (m_signatureUrl.isEmpty()) {
            m_result->setText(tr("No matching official Minisign signature is available for this asset."));
            m_download->setEnabled(true);
            reply->deleteLater();
            return;
        }
        m_downloadingSignature = true;
        m_tempSignature = m_tempArchive + QStringLiteral(".minisig");
        m_result->setText(tr("Archive downloaded. Downloading the official Minisign signature…"));
        continues = true;
        downloadUrl(QUrl::fromUserInput(m_signatureUrl));
        reply->deleteLater();
        return;
    }
    SignatureStatus status = verifyAdguardSignature(m_tempArchive, sha,
                                                    QStringLiteral("/usr/bin/gpgv"));
    if (status != SignatureStatus::Verified) {
        m_result->setText(tr("Downloaded archive executable signature verification failed or gpgv is unavailable."));
        m_download->setEnabled(true);
        reply->deleteLater();
        return;
    }
    m_downloadReady = true;
    m_temp->setAutoRemove(false);
    m_update->setEnabled(m_backend.init != InitSystem::Unknown);
    m_result->setText(tr("Verified download: %1\nSHA-256: %2\nAdGuard executable signature verified "
                         "for this downloaded snapshot.")
                          .arg(m_tempArchive, sha));
    reply->deleteLater();
}

void ReleaseCard::update()
{
    if (!m_downloadReady || m_tempArchive.isEmpty())
        return;
    if (m_backend.init == InitSystem::Unknown) {
        QMessageBox::warning(this, tr("Service manager unavailable"),
                             tr("Identify a supported active service manager before installing an update."));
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
    QMessageBox confirm(QMessageBox::Warning, tr("Confirm verified installation"),
                        tr("Install %1 as %2 from the verified official download:\n%3\n\n"
                           "This preview refuses to overwrite an existing executable, backup, or common "
                           "service definition, so updating an existing installation is not supported. "
                           "Update an installed AdGuard Home using AdGuard Home itself. "
                           "For a new installation, configuration files are preserved and the helper "
                           "creates /opt if it is missing. It "
                           "checks selected prerequisites, but cannot detect every existing installation "
                           "or guarantee port availability. dnscrypt-proxy "
                           "requires an existing root-owned configuration and public resolver caches "
                           "and signatures in /opt/dnscrypt-proxy. The helper validates snapshots "
                           "with the selected release executable and rejects unsupported settings. "
                           "No system DNS or firewall settings are changed.")
                            .arg(m_latestVersion,
                                 m_dnscrypt ? QStringLiteral("dnscrypt-proxy")
                                            : QStringLiteral("AdGuard Home"),
                                 m_assetName),
                        QMessageBox::Cancel | QMessageBox::Yes, this);
    if (m_backend.inferred)
        confirm.setInformativeText(tr("SysVinit was inferred, not verified from the running init executable. "
                                      "Confirm it is active before continuing."));
    confirm.setDefaultButton(QMessageBox::Cancel);
    if (confirm.exec() != QMessageBox::Yes)
        return;
    m_button->setEnabled(false);
    m_update->setEnabled(false);
    m_download->setEnabled(false);
    m_result->setText(tr("Requesting authorization and installing the verified download…"));
    auto *process = new QProcess(this);
    connect(process, &QProcess::errorOccurred, this, [this, process](QProcess::ProcessError error) {
        if (error != QProcess::FailedToStart)
            return;
        m_result->setText(tr("Could not start pkexec. Check polkit and try again."));
        m_button->setEnabled(true);
        m_download->setEnabled(true);
        m_update->setEnabled(m_downloadReady);
        process->deleteLater();
    });
    connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this, process](int code, QProcess::ExitStatus status) {
        if (status == QProcess::NormalExit && code == 0) {
            m_result->setText(tr("Verified files were installed. The installer did not replace existing "
                                 "configuration, but the service may modify it when started."));
        } else if (status == QProcess::NormalExit && code == 65) {
            m_result->setText(tr("Installation stopped before changing system files: the archive could not be "
                                 "read, did not match the verified SHA-256, or was invalid. "
                                 "Download and verify it again."));
        } else if (status == QProcess::NormalExit && code == 78) {
            m_result->setText(tr("Installation stopped: required system "
                                 "directories must exist, be root-owned, not be symbolic links, "
                                 "and not be group- or world-writable."));
        } else if (status == QProcess::NormalExit && code == 69) {
            m_result->setText(tr("Installation stopped before changing system files: required "
                                 "service-manager tools were not found or are not executable."));
        } else if (status == QProcess::NormalExit && code == 80) {
            m_result->setText(tr("Installation stopped before changing system files: provide a "
                                 "root-owned, non-group/world-writable regular configuration at "
                                 "/opt/dnscrypt-proxy/dnscrypt-proxy.toml. Use Prepare or edit "
                                 "dnscrypt-proxy configuration to review and create it, then retry."));
        } else if (status == QProcess::NormalExit && code == 81) {
            m_result->setText(tr("Installation stopped before changing system files: an executable, "
                                 "backup, or service definition already exists at a checked path. "
                                 "This preview cannot safely update or take over an existing installation. "
                                 "Use AdGuard Home itself to update an installed AdGuard Home. "
                                 "Do not remove existing files without reviewing them."));
        } else if (status == QProcess::NormalExit && code == 86) {
            m_result->setText(tr("Installation stopped: the configuration or its listen ports could not "
                                 "be checked. Review the TOML and use numeric local IP addresses."));
        } else if (status == QProcess::NormalExit && code == 87) {
            m_result->setText(tr("Installation stopped: a configured listen port is already in use. "
                                 "Identify the owning service before choosing another port; do not "
                                 "stop a service without checking its role."));
        } else if (status == QProcess::NormalExit && code == 89) {
            m_result->setText(tr("Installation stopped before changing system files: the configuration "
                                 "could not be read, contains settings not demonstrated by the selected "
                                 "sample, or uses settings and external files not supported by this installer."));
        } else if (status == QProcess::NormalExit && code == 90) {
            m_result->setText(tr("Installation stopped: required resolver caches or signatures are missing "
                                 "or cannot be safely read. Nothing was installed."));
        } else if (status == QProcess::NormalExit && code == 91) {
            m_result->setText(tr("Installation stopped: the release could not check this configuration "
                                 "in isolation. Check the configuration, resolver caches, and sandbox support."));
        } else if (status == QProcess::NormalExit && code == 92) {
            m_result->setText(tr("Installation stopped: the configuration, resolver caches, or "
                                 "installed files changed during validation. Review them before retrying."));
        } else if (status == QProcess::NormalExit && code == 93) {
            m_result->setText(tr("Installation stopped, but cleanup could not be completed safely. "
                                 "Review boot registration, the executable, service definition, and ownership record "
                                 "with an administrator before retrying."));
        } else if (status == QProcess::NormalExit && code == 83) {
            m_result->setText(tr("The service may have been installed and started, but its ownership "
                                 "record could not be saved or verified reliably. Automatic uninstall may be unavailable. "
                                 "Review and recover the installation using system tools."));
        } else if (status == QProcess::NormalExit && (code == 84 || code == 85)) {
            m_result->setText(code == 84
                ? tr("Installation did not start: another control-panel service operation is in progress. "
                     "Wait for it to finish and retry.")
                : tr("Installation did not start: the control panel could not safely lock "
                     "/run/dns-control-panel.lock. Check /run and the lock file with an administrator."));
        } else {
            m_result->setText(tr("The installation was cancelled or failed. System files or service state may "
                                 "already have changed. Review the service manager and installation."));
        }
        m_download->setEnabled(true);
        m_update->setEnabled(m_downloadReady);
        m_button->setEnabled(true);
        process->deleteLater();
    });
    QStringList arguments{helper, QStringLiteral("install")};
    arguments.append(m_backend.init == InitSystem::Systemd ? QStringLiteral("systemd")
                       : m_backend.init == InitSystem::SysVinit ? QStringLiteral("sysvinit")
                       : QStringLiteral("openrc"));
    arguments.append(m_dnscrypt ? QStringLiteral("dnscrypt-proxy")
                                : QStringLiteral("AdGuardHome"));
    arguments.append(m_tempArchive);
    arguments.append(m_archiveDigest);
    process->start(m_backend.authorizationProgram, arguments);
}

void ReleaseCard::finishUpdate(QProcess *process)
{
    process->deleteLater();
}
