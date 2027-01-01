#include "servicebackend.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QScopeGuard>
#include <QTemporaryDir>
#include <QtTest>

class ServiceBackendTest : public QObject
{
    Q_OBJECT

private slots:
    void detect();
    void sysvSignature();
    void commands();
    void status();
    void appImageHelper();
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

void ServiceBackendTest::sysvSignature()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString path = directory.filePath(QStringLiteral("init"));
    QVERIFY(!hasSysvInitSignature(path));
    QFile file(path);
    QVERIFY(file.open(QIODevice::WriteOnly));
    QVERIFY(file.write("INIT_VERSION=sysvinit-3.0") > 0);
    file.close();
    QVERIFY(hasSysvInitSignature(path));
    QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
    QVERIFY(file.write("not sysvinit") > 0);
    file.close();
    QVERIFY(!hasSysvInitSignature(path));
}

void ServiceBackendTest::appImageHelper()
{
    if (!QFileInfo(QStringLiteral("/usr/bin/systemctl")).isExecutable()
        && !QFileInfo(QStringLiteral("/bin/systemctl")).isExecutable())
        QSKIP("A systemctl executable is required for backend detection.");
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    QVERIFY(QDir().mkpath(directory.filePath(QStringLiteral("bin"))));
    QVERIFY(QDir().mkpath(directory.filePath(QStringLiteral("usr/libexec"))));
    const QString wrapper = directory.filePath(QStringLiteral("bin/dns-control-helper"));
    const QString raw = directory.filePath(QStringLiteral("usr/libexec/dns-control-helper"));
    for (const QString &path : {wrapper, raw}) {
        QFile file(path);
        QVERIFY(file.open(QIODevice::WriteOnly));
        QCOMPARE(file.write("#!/bin/sh\nexit 0\n"), qint64(17));
        file.close();
        QVERIFY(file.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    }
    const bool wasSet = qEnvironmentVariableIsSet("APPDIR");
    const QByteArray previous = qgetenv("APPDIR");
    const auto restore = qScopeGuard([&] {
        if (wasSet)
            qputenv("APPDIR", previous);
        else
            qunsetenv("APPDIR");
    });
    qputenv("APPDIR", QFile::encodeName(directory.path()));
    QCOMPARE(backendForInitSystem(InitSystem::Systemd).privilegedHelper, wrapper);
    QVERIFY(QFile::remove(wrapper));
    QCOMPARE(backendForInitSystem(InitSystem::Systemd).privilegedHelper, raw);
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
