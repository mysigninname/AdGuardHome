#pragma once

#include <QDialog>

class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QCloseEvent;
class QTabWidget;
class ConfigSettings;
class QTimer;

class ConfigDraftDialog : public QDialog
{
    Q_OBJECT

public:
    explicit ConfigDraftDialog(QWidget *parent = nullptr,
                               const QString &authorizationProgram = QString(),
                               const QString &privilegedHelper = QString());
    void loadArchiveSample(const QString &archivePath, const QString &sha256);

protected:
    void closeEvent(QCloseEvent *event) override;
    void reject() override;

private:
    bool confirmDiscard();
    void openFile();
    void openSystemConfig();
    void backupSystemConfig();
    void applySystemConfig();
    void reviewSystemBackup();
    void updateSystemConfig(bool restore, const QByteArray &contents);
    void saveCopy();
    void checkDraft();
    void checkListeners();
    void setListenerTone(const char *tone);
    void prepareInitialConfig();
    void openReference();
    void openArchiveReference();
    void findIn(QPlainTextEdit *editor);

    QPlainTextEdit *m_editor;
    ConfigSettings *m_settings;
    QTabWidget *m_editorTabs;
    QPlainTextEdit *m_reference;
    QWidget *m_referencePane;
    QLineEdit *m_search;
    QLabel *m_source;
    QLabel *m_status;
    QLabel *m_referenceStatus;
    QLabel *m_searchStatus;
    QLabel *m_listenerStatus;
    QTimer *m_listenerTimer;
    QPushButton *m_save;
    QPushButton *m_prepare;
    QPushButton *m_check;
    QPushButton *m_backup;
    QPushButton *m_apply;
    QPushButton *m_restore;
    QPushButton *m_openReference;
    QPushButton *m_archiveReference;
    QString m_referencePath;
    QString m_archivePath;
    QString m_archiveDigest;
    QString m_systemDigest;
    QString m_authorizationProgram;
    QString m_privilegedHelper;
    bool m_loadingSample = false;
};
