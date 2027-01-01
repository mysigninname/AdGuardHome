#include "servicebackend.h"

#include <QtTest>

class ServiceBackendTest : public QObject
{
    Q_OBJECT

private slots:
    void detect();
    void commands();
    void status();
};

void ServiceBackendTest::detect()
{
    QCOMPARE(identifyInit(true, false, QStringLiteral("/usr/lib/systemd/systemd"), false), InitSystem::Systemd);
    QCOMPARE(identifyInit(false, true, QStringLiteral("/sbin/init"), true), InitSystem::OpenRC);
    QCOMPARE(identifyInit(false, false, QStringLiteral("/sbin/init"), true), InitSystem::SysVinit);
    QCOMPARE(identifyInit(false, false, QStringLiteral("/sbin/init"), false), InitSystem::Unknown);
    QCOMPARE(identifyInit(true, true, QStringLiteral("/sbin/init"), true), InitSystem::Unknown);
    QCOMPARE(identifyInit(true, false, QStringLiteral("/sbin/init"), true), InitSystem::Unknown);
    QCOMPARE(identifyInit(false, true, QString(), false), InitSystem::Unknown);
    QCOMPARE(identifyInit(false, true, QStringLiteral("/usr/bin/tini"), false), InitSystem::Unknown);
    QCOMPARE(identifyInit(false, false, QStringLiteral("/usr/bin/tini"), false), InitSystem::Unknown);
}

void ServiceBackendTest::commands()
{
    const ServiceBackend systemd{InitSystem::Systemd, QStringLiteral("/usr/bin/systemctl")};
    const ServiceBackend sysv{InitSystem::SysVinit, QStringLiteral("/usr/sbin/service")};
    const ServiceBackend openrc{InitSystem::OpenRC, QStringLiteral("/sbin/rc-service")};
    auto command = actionCommand(systemd, ServiceId::AdGuardHome, ServiceAction::Restart);
    QCOMPARE(command.program, systemd.program);
    QCOMPARE(command.arguments, QStringList({"--system", "restart", "AdGuardHome.service"}));
    command = statusCommand(sysv, ServiceId::DnscryptProxy);
    QCOMPARE(command.arguments, QStringList({"dnscrypt-proxy", "status"}));
    command = actionCommand(openrc, ServiceId::DnscryptProxy, ServiceAction::Stop);
    QCOMPARE(command.arguments, QStringList({"dnscrypt-proxy", "stop"}));
    QVERIFY(actionCommand({}, ServiceId::AdGuardHome, ServiceAction::Start).program.isEmpty());
}

void ServiceBackendTest::status()
{
    QCOMPARE(parseInitStatus(InitSystem::SysVinit, {}, true, 0).activeState, QStringLiteral("running"));
    QCOMPARE(parseInitStatus(InitSystem::SysVinit, {}, true, 3).activeState, QStringLiteral("stopped"));
    QCOMPARE(parseInitStatus(InitSystem::SysVinit, {}, true, 4).activeState, QStringLiteral("unknown"));
    QCOMPARE(parseInitStatus(InitSystem::OpenRC, {}, true, 1).activeState, QStringLiteral("unknown"));
    QCOMPARE(parseInitStatus(InitSystem::OpenRC, {}, false, 0).kind, ServiceStatus::Unavailable);
    QCOMPARE(parseInitStatus(InitSystem::Unknown, {}, true, 0).kind, ServiceStatus::Unavailable);
}

QTEST_APPLESS_MAIN(ServiceBackendTest)
#include "servicebackend_test.moc"
