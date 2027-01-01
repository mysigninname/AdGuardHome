#pragma once

#include <QByteArray>
#include <QGroupBox>

class QLabel;
class QLineEdit;
class QPushButton;
class QSpinBox;
class QUdpSocket;
class QTimer;
class QLineEdit;
class QCheckBox;
class QNetworkAccessManager;

class IntegrationCard : public QGroupBox
{
    Q_OBJECT

public:
    explicit IntegrationCard(QWidget *parent = nullptr);

public slots:
    void runHealthCheck();

private:
    void review();
    void finishHealthCheck(bool succeeded);
    void setNetworkBusy(bool busy);
    void applyIntegration();
    void removeIntegration();

    QLineEdit *m_address;
    QLineEdit *m_adguardAddress;
    QSpinBox *m_port;
    QLabel *m_portStatus;
    QLabel *m_healthStatus;
    QPushButton *m_checkPorts;
    QPushButton *m_checkHealth;
    QPushButton *m_review;
    QUdpSocket *m_socket = nullptr;
    QTimer *m_timer = nullptr;
    QByteArray m_healthQuery;
    bool m_healthPending = false;
    bool m_healthSucceeded = false;
    bool m_networkPending = false;
    QCheckBox *m_fallback;
    QPushButton *m_apply;
    QPushButton *m_remove;
    QNetworkAccessManager *m_network;
};
