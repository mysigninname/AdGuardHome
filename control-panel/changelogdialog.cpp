#include "changelogdialog.h"
#include "configdraftio.h"

#include <QDir>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QLabel>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSaveFile>
#include <QStandardPaths>
#include <QStringDecoder>
#include <QTimer>
#include <QVBoxLayout>

#include <memory>

namespace {
constexpr qsizetype maxBytes = 1024 * 1024;
}

ChangelogDialog::ChangelogDialog(QNetworkAccessManager *network, QWidget *parent,
                                 const QString &snapshotPath)
    : QDialog(parent), m_network(network),
      m_snapshotPath(snapshotPath),
      m_current(new QPlainTextEdit(this)), m_reviewed(new QPlainTextEdit(this)),
      m_status(new QLabel(this)), m_fetch(new QPushButton(tr("Check changelog online"), this)),
      m_mark(new QPushButton(tr("Mark current snapshot reviewed"), this))
{
    if (m_snapshotPath.isEmpty()) {
        const QString root = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
        if (!root.isEmpty())
            m_snapshotPath = QDir(root).filePath(QStringLiteral("reviewed-dnscrypt-changelog.txt"));
    }
    setWindowTitle(tr("dnscrypt-proxy changelog review"));
    resize(1000, 650);
    auto *layout = new QVBoxLayout(this);
    auto *help = new QLabel(tr("Fetch the full upstream ChangeLog and compare it with the snapshot "
                               "you last marked reviewed. Any text change is reported; review both "
                               "panes manually. The upstream master branch may include unreleased "
                               "changes or omit history and does not establish release compatibility."), this);
    help->setWordWrap(true);
    layout->addWidget(help);
    auto *panes = new QHBoxLayout;
    const auto addPane = [this, panes](QPlainTextEdit *editor, const QString &title) {
        auto *column = new QVBoxLayout;
        column->addWidget(new QLabel(title, this));
        editor->setAccessibleName(title);
        editor->setReadOnly(true);
        column->addWidget(editor);
        panes->addLayout(column);
    };
    addPane(m_reviewed, tr("Last reviewed changelog"));
    addPane(m_current, tr("Current upstream changelog"));
    layout->addLayout(panes);
    m_status->setAccessibleName(tr("Changelog review status"));
    m_status->setTextFormat(Qt::PlainText);
    m_status->setWordWrap(true);
    layout->addWidget(m_status);
    auto *actions = new QHBoxLayout;
    actions->addWidget(m_fetch);
    actions->addWidget(m_mark);
    auto *close = new QPushButton(tr("Close"), this);
    actions->addWidget(close);
    layout->addLayout(actions);
    m_mark->setEnabled(false);
    const QFileInfo saved(m_snapshotPath);
    if (!m_snapshotPath.isEmpty() && (saved.exists() || saved.isSymLink())
        && (ConfigDraftIO::read(m_snapshotPath, &m_reviewedText) != ConfigDraftIO::Result::Ok
            || m_reviewedText.isEmpty())) {
        m_status->setText(tr("The saved changelog snapshot is invalid or unreadable. No comparison is available."));
    } else {
        m_reviewed->setPlainText(m_reviewedText);
        m_status->setText(m_reviewedText.isEmpty()
                              ? tr("No reviewed changelog snapshot. Nothing has been fetched.")
                              : tr("Reviewed snapshot loaded. Nothing has been fetched."));
    }
    connect(m_fetch, &QPushButton::clicked, this, &ChangelogDialog::fetch);
    connect(m_mark, &QPushButton::clicked, this, &ChangelogDialog::markReviewed);
    connect(close, &QPushButton::clicked, this, &QDialog::accept);
}

ChangelogDialog::~ChangelogDialog()
{
    if (m_reply) {
        m_reply->disconnect(this);
        m_reply->abort();
        m_reply->deleteLater();
    }
}

void ChangelogDialog::fetch()
{
    if (m_reply)
        return;
    m_fetch->setEnabled(false);
    m_mark->setEnabled(false);
    m_currentText.clear();
    m_current->clear();
    m_status->setText(tr("Fetching the upstream changelog…"));
    QNetworkRequest request(QUrl(QStringLiteral(
        "https://raw.githubusercontent.com/DNSCrypt/dnscrypt-proxy/master/ChangeLog")));
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    request.setAttribute(QNetworkRequest::CookieLoadControlAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::CookieSaveControlAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::AuthenticationReuseAttribute, QNetworkRequest::Manual);
    request.setRawHeader("Accept", "text/plain");
    request.setRawHeader("User-Agent", "DNS-Control-Panel");
    m_reply = m_network->get(request);
    QNetworkReply *reply = m_reply;
    reply->setReadBufferSize(65536);
    const auto data = std::make_shared<QByteArray>();
    const auto tooLarge = std::make_shared<bool>(false);
    const auto timedOut = std::make_shared<bool>(false);
    connect(reply, &QNetworkReply::readyRead, reply, [reply, data, tooLarge] {
        data->append(reply->read(maxBytes + 1 - data->size()));
        if (data->size() > maxBytes) {
            *tooLarge = true;
            reply->abort();
        }
    });
    auto *timer = new QTimer(reply);
    timer->setSingleShot(true);
    connect(timer, &QTimer::timeout, reply, [reply, timedOut] {
        *timedOut = true;
        reply->abort();
    });
    connect(reply, &QNetworkReply::finished, this, [this, reply, data, tooLarge, timedOut] {
        const qint64 remaining = qMax<qint64>(0, maxBytes + 1 - data->size());
        if (remaining > 0 && reply->isOpen())
            data->append(reply->read(remaining));
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        QStringDecoder decoder(QStringDecoder::Utf8);
        const QString text = decoder.decode(*data);
        if (*tooLarge || data->size() > maxBytes) {
            m_status->setText(tr("The changelog exceeds 1 MiB. No snapshot was updated."));
        } else if (*timedOut || reply->error() != QNetworkReply::NoError || status != 200
                   || decoder.hasError() || text.isEmpty() || text.contains(QChar::Null)) {
            m_status->setText(tr("The changelog could not be fetched as complete UTF-8 text. "
                                 "Redirects are not followed. No snapshot was updated."));
        } else {
            m_currentText = text;
            m_current->setPlainText(text);
            m_mark->setEnabled(true);
            m_status->setText(m_reviewedText.isEmpty()
                ? tr("No previous snapshot. Review the full changelog before marking it reviewed.")
                : m_reviewedText == m_currentText
                    ? tr("The upstream text matches the last reviewed snapshot.")
                    : tr("The upstream text changed since the last reviewed snapshot. "
                         "Compare both panes; no changes have been marked reviewed."));
        }
        m_reply = nullptr;
        m_fetch->setEnabled(true);
        reply->deleteLater();
    });
    timer->start(10000);
}

void ChangelogDialog::markReviewed()
{
    if (m_currentText.isEmpty())
        return;
    if (m_snapshotPath.isEmpty() || QFileInfo(m_snapshotPath).isSymLink()
        || !QDir().mkpath(QFileInfo(m_snapshotPath).absolutePath())) {
        m_status->setText(tr("Could not save the reviewed snapshot. Check the application data directory."));
        return;
    }
    QSaveFile file(m_snapshotPath);
    file.setDirectWriteFallback(false);
    const QByteArray bytes = m_currentText.toUtf8();
    if (!file.open(QIODevice::WriteOnly)
        || !file.setPermissions(QFile::ReadOwner | QFile::WriteOwner)
        || file.write(bytes) != bytes.size() || !file.commit()) {
        m_status->setText(tr("Could not confirm the reviewed snapshot was saved. Check the application data directory."));
        return;
    }
    m_reviewedText = m_currentText;
    m_reviewed->setPlainText(m_reviewedText);
    m_status->setText(tr("The current changelog snapshot is marked reviewed on this account."));
}
