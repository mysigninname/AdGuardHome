#include "servicestatus.h"

#include <QtTest>

class ServiceStatusTest : public QObject
{
    Q_OBJECT

private slots:
    void loaded();
    void missing();
    void failure();
};

void ServiceStatusTest::loaded()
{
    const auto result = parseServiceStatus("ActiveState=active\nLoadState=loaded\n", true, 0);
    QCOMPARE(result.kind, ServiceStatus::Loaded);
    QCOMPARE(result.activeState, QStringLiteral("active"));
}

void ServiceStatusTest::missing()
{
    QCOMPARE(parseServiceStatus("LoadState=not-found\nActiveState=inactive\n", true, 4).kind,
             ServiceStatus::NotFound);
}

void ServiceStatusTest::failure()
{
    QCOMPARE(parseServiceStatus("", true, 1).kind, ServiceStatus::Unavailable);
    QCOMPARE(parseServiceStatus("LoadState=loaded\nActiveState=active\n", true, 1).kind,
             ServiceStatus::Unavailable);
    QCOMPARE(parseServiceStatus("LoadState=loaded\n", true, 0).kind, ServiceStatus::Unavailable);
    QCOMPARE(parseServiceStatus("LoadState=not-found\n", false, 1).kind, ServiceStatus::Unavailable);
}

QTEST_APPLESS_MAIN(ServiceStatusTest)
#include "servicestatus_test.moc"
