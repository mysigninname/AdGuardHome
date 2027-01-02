#pragma once

#include <QGroupBox>

#include "servicebackend.h"

class QLabel;
class QProcess;
class QPushButton;
class QTimer;
class QCheckBox;
class QDialog;

class ServiceCard : public QGroupBox
{
    Q_OBJECT

public:
    ServiceCard(const QString &name, ServiceId service, const ServiceBackend &backend,
                QWidget *parent = nullptr);
    bool isBusy() const;
    void setBackend(const ServiceBackend &backend);
    void clearDnsCache();

private:
    void refresh();
    void startStatus();
    void runAction(ServiceAction action, bool clearCache = false);
    void runUninstall();
    void showLogs();
    void finishStatus(QProcess *process, bool started);
    void setBusy(bool busy);
    void updateIndicator();

    const ServiceId m_service;
    ServiceBackend m_backend;
    QLabel *m_status;
    QPushButton *m_start;
    QPushButton *m_stop;
    QPushButton *m_restart;
    QPushButton *m_refresh;
    QPushButton *m_logs;
    QPushButton *m_uninstall;
    QPushButton *m_clearCache;
    QTimer *m_timer;
    bool m_busy = false;
    bool m_available = false;
    QString m_state;
    QLabel *m_indicator;
    QLabel *m_indicatorText;
    QTimer *m_flashTimer;
    bool m_flashBright = true;
};
