#pragma once

#include <QHostAddress>
#include <QList>
#include <QString>

struct DnscryptListener {
    QHostAddress address;
    quint16 port;
    bool tcp;
    bool udp;
    QString setting;
};

bool dnscryptListeners(const QString &contents, QList<DnscryptListener> *listeners,
                       QString *error);
