#pragma once

#include <QMainWindow>
#include <QPalette>

class QLineEdit;
class QLabel;
class QNetworkAccessManager;
class QPushButton;
class QAction;
class QCloseEvent;
class QSystemTrayIcon;
class QUrl;

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);

protected:
    void closeEvent(QCloseEvent *event) override;

private:
    void applyAppearance(int index);
    void openAdGuard();
    void checkAdGuard();
    void showFromTray();
    QUrl adGuardAddress() const;

    QPalette m_systemPalette;
    QString m_systemStyle;
    QLineEdit *m_address;
    QLabel *m_connectionStatus;
    QPushButton *m_checkConnection;
    QNetworkAccessManager *m_network;
    QAction *m_closeToTray;
    QSystemTrayIcon *m_tray;
    bool m_hiddenToTray = false;
    bool m_quitting = false;
};
