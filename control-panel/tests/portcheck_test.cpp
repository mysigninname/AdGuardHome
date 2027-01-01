#include "portcheck.h"

#include <QHostAddress>
#include <QtTest>

#include <cerrno>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

class PortCheckTest : public QObject
{
    Q_OBJECT

private slots:
    void protocolConflicts();
    void ipv6Conflict();
    void invalidAddress();
};

void PortCheckTest::protocolConflicts()
{
    const int tcp = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    QVERIFY(tcp >= 0);
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    QVERIFY(::bind(tcp, reinterpret_cast<sockaddr *>(&local), sizeof(local)) == 0);
    socklen_t size = sizeof(local);
    QVERIFY(::getsockname(tcp, reinterpret_cast<sockaddr *>(&local), &size) == 0);
    const int udp = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    QVERIFY(udp >= 0);
    QVERIFY(::bind(udp, reinterpret_cast<sockaddr *>(&local), sizeof(local)) == 0);
    const auto port = ntohs(local.sin_port);

    auto result = checkDnsPort(QHostAddress::LocalHost, port);
    QCOMPARE(result.tcp.state, PortState::InUse);
    QCOMPARE(result.udp.state, PortState::InUse);
    ::close(tcp);

    result = checkDnsPort(QHostAddress::LocalHost, port);
    QCOMPARE(result.tcp.state, PortState::Available);
    QCOMPARE(result.udp.state, PortState::InUse);
    ::close(udp);

    result = checkDnsPort(QHostAddress::LocalHost, port);
    QCOMPARE(result.tcp.state, PortState::Available);
    QCOMPARE(result.udp.state, PortState::Available);
}

void PortCheckTest::ipv6Conflict()
{
    const int fd = ::socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0 && (errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT))
        QSKIP("IPv6 is unavailable on this host");
    QVERIFY(fd >= 0);
    const int v6only = 1;
    QVERIFY(::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only)) == 0);
    sockaddr_in6 local{};
    local.sin6_family = AF_INET6;
    local.sin6_addr = in6addr_loopback;
    const int bound = ::bind(fd, reinterpret_cast<sockaddr *>(&local), sizeof(local));
    if (bound < 0 && (errno == EADDRNOTAVAIL || errno == EAFNOSUPPORT)) {
        ::close(fd);
        QSKIP("IPv6 loopback is unavailable on this host");
    }
    QVERIFY(bound == 0);
    socklen_t size = sizeof(local);
    QVERIFY(::getsockname(fd, reinterpret_cast<sockaddr *>(&local), &size) == 0);
    const auto port = ntohs(local.sin6_port);
    const auto result = checkDnsPort(QHostAddress::LocalHostIPv6, port);
    QCOMPARE(result.udp.state, PortState::InUse);
    QCOMPARE(result.tcp.state, PortState::Available);
    ::close(fd);
}

void PortCheckTest::invalidAddress()
{
    auto result = checkDnsPort(QHostAddress(), 53);
    QCOMPARE(result.tcp.state, PortState::Error);
    QCOMPARE(result.udp.state, PortState::Error);
    result = checkDnsPort(QHostAddress::LocalHost, 0);
    QCOMPARE(result.tcp.errorCode, EINVAL);
    QCOMPARE(result.udp.errorCode, EINVAL);
    result = checkDnsPort(QHostAddress(QStringLiteral("192.0.2.1")), 5353);
    QVERIFY(result.tcp.state != PortState::Available);
    QVERIFY(result.udp.state != PortState::Available);
}

QTEST_APPLESS_MAIN(PortCheckTest)
#include "portcheck_test.moc"
