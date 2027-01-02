#pragma once

#include <QDialog>
#include <QPointer>
#include <QString>

class QLabel;
class QNetworkAccessManager;
class QNetworkReply;
class QPlainTextEdit;
class QPushButton;

class ChangelogDialog : public QDialog
{
public:
    explicit ChangelogDialog(QNetworkAccessManager *network, QWidget *parent = nullptr,
                             const QString &snapshotPath = QString());
    ~ChangelogDialog() override;

private:
    void fetch();
    void markReviewed();

    QNetworkAccessManager *m_network;
    QString m_snapshotPath;
    QPointer<QNetworkReply> m_reply;
    QPlainTextEdit *m_current;
    QPlainTextEdit *m_reviewed;
    QLabel *m_status;
    QPushButton *m_fetch;
    QPushButton *m_mark;
    QString m_currentText;
    QString m_reviewedText;
};
