#include "portcheck.h"

#include <QAbstractSocket>

#include <cerrno>
#include <cstring>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {
PortResult check(const QHostAddress &address, quint16 port, int type)
{
    const auto protocol = address.protocol();
    if (port == 0 || (protocol != QAbstractSocket::IPv4Protocol
                      && protocol != QAbstractSocket::IPv6Protocol))
        return {PortState::Error, EINVAL};

    const int family = protocol == QAbstractSocket::IPv4Protocol ? AF_INET : AF_INET6;
    const int fd = ::socket(family, type | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return {PortState::Error, errno};

    sockaddr_storage storage{};
    socklen_t length;
    if (family == AF_INET) {
        auto *ipv4 = reinterpret_cast<sockaddr_in *>(&storage);
        ipv4->sin_family = AF_INET;
        ipv4->sin_port = htons(port);
        ipv4->sin_addr.s_addr = htonl(address.toIPv4Address());
        length = sizeof(*ipv4);
    } else {
        const int v6only = 1;
        if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only)) != 0) {
            const int error = errno;
            ::close(fd);
            return {PortState::Error, error};
        }
        auto *ipv6 = reinterpret_cast<sockaddr_in6 *>(&storage);
        ipv6->sin6_family = AF_INET6;
        ipv6->sin6_port = htons(port);
        const Q_IPV6ADDR bytes = address.toIPv6Address();
        std::memcpy(&ipv6->sin6_addr, bytes.c, sizeof(bytes.c));
        if (!address.scopeId().isEmpty()) {
            bool numeric = false;
            const uint scope = address.scopeId().toUInt(&numeric);
            ipv6->sin6_scope_id = numeric ? scope : if_nametoindex(address.scopeId().toLocal8Bit().constData());
            if (ipv6->sin6_scope_id == 0) {
                ::close(fd);
                return {PortState::Error, ENODEV};
            }
        }
        length = sizeof(*ipv6);
    }

    const int result = ::bind(fd, reinterpret_cast<const sockaddr *>(&storage), length);
    const int error = result == 0 ? 0 : errno;
    ::close(fd);
    if (error == 0)
        return {PortState::Available, 0};
    if (error == EADDRINUSE)
        return {PortState::InUse, error};
    if (error == EACCES || error == EPERM)
        return {PortState::PermissionDenied, error};
    return {PortState::Error, error};
}
}

PortCheck checkDnsPort(const QHostAddress &address, quint16 port)
{
    return {check(address, port, SOCK_STREAM), check(address, port, SOCK_DGRAM)};
}
