#pragma once

#include <QGroupBox>
#include "portcheck.h"

class QLabel;
class QLineEdit;
class QPushButton;
class QSpinBox;

class PortCheckCard : public QGroupBox
{
    Q_OBJECT

public:
    explicit PortCheckCard(QWidget *parent = nullptr);

private:
    void check();
    void checkAuthorized();
    void showResult(const PortCheck &result, bool authorized);

    QLineEdit *m_address;
    QSpinBox *m_port;
    QLabel *m_result;
    QPushButton *m_check;
    QPushButton *m_authorized;
};
