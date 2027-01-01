#pragma once

#include <QGroupBox>

class QLabel;
class QLineEdit;
class QPushButton;
class QWidget;

class ConfigCheckCard : public QGroupBox
{
    Q_OBJECT

public:
    explicit ConfigCheckCard(QWidget *parent = nullptr);

private:
    void confirmCheck();
    Q_INVOKABLE void startCheck();

    QLineEdit *m_executable;
    QLineEdit *m_config;
    QPushButton *m_check;
    QLabel *m_result;
    QWidget *m_executableRow;
    QWidget *m_configRow;
    bool m_timedOut = false;
};
