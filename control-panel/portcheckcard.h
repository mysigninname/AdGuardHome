#pragma once

#include <QGroupBox>

class QLabel;
class QLineEdit;
class QSpinBox;

class PortCheckCard : public QGroupBox
{
    Q_OBJECT

public:
    explicit PortCheckCard(QWidget *parent = nullptr);

private:
    void check();

    QLineEdit *m_address;
    QSpinBox *m_port;
    QLabel *m_result;
};
