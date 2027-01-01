#pragma once

#include "servicebackend.h"

#include <QGroupBox>

class QLabel;
class QProcess;
class QPushButton;

class VersionCard : public QGroupBox
{
    Q_OBJECT

public:
    VersionCard(const QString &name, ServiceId service, QWidget *parent = nullptr);

signals:
    void versionChanged(const QString &version);

private:
    void chooseExecutable();
    Q_INVOKABLE void checkExecutable(const QString &path);
    void finish(QProcess *process);

    ServiceId m_service;
    QLabel *m_result;
    QPushButton *m_choose;
    QByteArray m_output;
    bool m_timedOut = false;
    bool m_tooMuchOutput = false;
};
