#pragma once

#include <QHostAddress>

enum class PortState { Available, InUse, PermissionDenied, Error };

struct PortResult {
    PortState state;
    int errorCode;
};

struct PortCheck {
    PortResult tcp;
    PortResult udp;
};

PortCheck checkDnsPort(const QHostAddress &address, quint16 port);
