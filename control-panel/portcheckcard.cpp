#include "portcheckcard.h"
#include "portcheck.h"

#include <QFormLayout>
#include <QHostAddress>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QVBoxLayout>

#include <cstring>

PortCheckCard::PortCheckCard(QWidget *parent)
    : QGroupBox(tr("Check DNS port"), parent), m_address(new QLineEdit(QStringLiteral("127.0.0.1"), this)),
      m_port(new QSpinBox(this)), m_result(new QLabel(tr("Not checked."), this))
{
    auto *layout = new QVBoxLayout(this);
    auto *form = new QFormLayout;
    m_address->setAccessibleName(tr("DNS listen address"));
    m_port->setAccessibleName(tr("DNS listen port"));
    m_port->setRange(1, 65535);
    m_port->setValue(53);
    form->addRow(tr("Listen &IP address:"), m_address);
    form->addRow(tr("Listen &port:"), m_port);
    layout->addLayout(form);
    auto *button = new QPushButton(tr("Check TCP and UDP"), this);
    connect(button, &QPushButton::clicked, this, &PortCheckCard::check);
    layout->addWidget(button);
    m_result->setAccessibleName(tr("DNS port check result"));
    m_result->setTextFormat(Qt::PlainText);
    m_result->setWordWrap(true);
    m_result->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    layout->addWidget(m_result);
    auto *help = new QLabel(tr("Port 53 may already be used by another DNS service, including a local "
                               "resolver. Check each intended listen address separately. IPv6 checks use "
                               "IPv6-only sockets; also check IPv4 if using a dual-stack listener. "
                               "Results are momentary and do not reserve the port or change system DNS."), this);
    help->setWordWrap(true);
    layout->addWidget(help);
    connect(m_address, &QLineEdit::textChanged, this, [this] { m_result->setText(tr("Not checked.")); });
    connect(m_port, qOverload<int>(&QSpinBox::valueChanged), this,
            [this] { m_result->setText(tr("Not checked.")); });
}

void PortCheckCard::check()
{
    QHostAddress address;
    if (!address.setAddress(m_address->text().trimmed())) {
        m_result->setText(tr("Enter a numeric IPv4 or IPv6 address, such as 127.0.0.1 or ::1."));
        return;
    }
    const auto result = checkDnsPort(address, static_cast<quint16>(m_port->value()));
    const auto describe = [this](const PortResult &value) {
        switch (value.state) {
        case PortState::Available:
            return tr("Available at the time of the check");
        case PortState::InUse:
            return tr("In use. Choose another address or port, or stop the conflicting service if appropriate.");
        case PortState::PermissionDenied:
            return tr("Unknown: permission denied. An unprivileged check cannot establish availability.");
        case PortState::Error:
            return tr("Unknown: %1. Check that the address belongs to this machine and the protocol is supported.")
                .arg(QString::fromLocal8Bit(std::strerror(value.errorCode)));
        }
        return tr("Unknown");
    };
    m_result->setText(tr("TCP: %1\nUDP: %2\n\nCheck again immediately before applying changes; "
                         "the port may become occupied at any time.")
                          .arg(describe(result.tcp), describe(result.udp)));
}
