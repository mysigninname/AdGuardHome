#pragma once

#include <QGroupBox>
#include <QPointer>
#include <memory>

class QLabel;
class QLineEdit;
class QPushButton;
class QWidget;
class QProcess;
class QTemporaryDir;

class ConfigCheckCard : public QGroupBox
{
    Q_OBJECT

public:
    explicit ConfigCheckCard(QWidget *parent = nullptr);
    ~ConfigCheckCard() override;
    void setDraftSnapshot(const QString &configPath, const QString &archivePath,
                          const QString &archiveDigest);

private:
    void confirmCheck();
    Q_INVOKABLE void startCheck();
    void runIsolated(const QString &program, const QString &config);
    void restoreControls();

    QLineEdit *m_executable;
    QLineEdit *m_config;
    QPushButton *m_check;
    QLabel *m_result;
    QLabel *m_help;
    QLabel *m_executableLabel;
    QWidget *m_executableRow;
    QWidget *m_configRow;
    bool m_timedOut = false;
    QString m_archivePath;
    QString m_archiveDigest;
    std::unique_ptr<QTemporaryDir> m_extractionDir;
    QPointer<QProcess> m_process;
};
