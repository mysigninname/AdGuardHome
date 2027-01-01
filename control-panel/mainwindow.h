#pragma once

#include <QMainWindow>
#include <QPalette>

class QLineEdit;
class QLabel;
class QNetworkAccessManager;
class QPushButton;
class QUrl;

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);

private:
    void applyAppearance(int index);
    void openAdGuard();
    void checkAdGuard();
    QUrl adGuardAddress() const;

    QPalette m_systemPalette;
    QString m_systemStyle;
    QLineEdit *m_address;
    QLabel *m_connectionStatus;
    QPushButton *m_checkConnection;
    QNetworkAccessManager *m_network;
};
