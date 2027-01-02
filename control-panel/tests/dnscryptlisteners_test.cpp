#include "dnscryptlisteners.h"

#include <QFile>
#include <QtTest>

class DnscryptListenersTest : public QObject
{
    Q_OBJECT

private slots:
    void parsesListeners();
    void refusesUnknown();
    void releaseSample();
};

void DnscryptListenersTest::parsesListeners()
{
    const QString config = QStringLiteral(
        "listen_addresses = [\n '127.0.0.1:5353', # DNS\n '[::1]:5353',\n]\n"
        "[local_doh]\nlisten_addresses = ['127.0.0.1:3000']\n"
        "[monitoring_ui]\nenabled = true\nlisten_address = '127.0.0.1:8080'\n");
    QList<DnscryptListener> listeners;
    QString error;
    QVERIFY2(dnscryptListeners(config, &listeners, &error), qPrintable(error));
    QCOMPARE(listeners.size(), 4);
    QCOMPARE(listeners.at(0).address, QHostAddress(QHostAddress::LocalHost));
    QCOMPARE(listeners.at(0).port, quint16(5353));
    QVERIFY(listeners.at(0).tcp && listeners.at(0).udp);
    QCOMPARE(listeners.at(1).address, QHostAddress(QHostAddress::LocalHostIPv6));
    QVERIFY(listeners.at(2).tcp && !listeners.at(2).udp);
    QCOMPARE(listeners.at(3).setting, QStringLiteral("monitoring_ui.listen_address"));
    QVERIFY(dnscryptListeners(QStringLiteral("listen_addresses = ['[::]:53']\n"),
                              &listeners, &error));
    QCOMPARE(listeners.size(), 2);
    QCOMPARE(listeners.at(0).address, QHostAddress(QHostAddress::AnyIPv6));
    QCOMPARE(listeners.at(1).address, QHostAddress(QHostAddress::AnyIPv4));
}

void DnscryptListenersTest::refusesUnknown()
{
    const QStringList bad{
        QStringLiteral("invalid = ["),
        QStringLiteral("# missing DNS addresses\n"),
        QStringLiteral("listen_addresses = []\n"),
        QStringLiteral("listen_addresses = ['localhost:53']\n"),
        QStringLiteral("listen_addresses = ['127.0.0.1:0']\n"),
        QStringLiteral("listen_addresses = ['127.0.0.1:5353']\n"
                       "[monitoring_ui]\nenabled = true\n"),
        QStringLiteral("listen_addresses = ['0.0.0.0:53', '127.0.0.1:53']\n"),
        QStringLiteral("listen_addresses = ['127.0.0.1:53']\n"
                       "[local_doh]\nlisten_addresses = ['127.0.0.1:53']\n"),
    };
    for (const QString &config : bad) {
        QList<DnscryptListener> listeners;
        QString error;
        QVERIFY2(!dnscryptListeners(config, &listeners, &error), qPrintable(config));
        QVERIFY(listeners.isEmpty());
        QVERIFY(!error.isEmpty());
    }
}

void DnscryptListenersTest::releaseSample()
{
    QFile file(qEnvironmentVariable("DNS_TEST_DNSCRYPT_SAMPLE"));
    if (!file.open(QIODevice::ReadOnly))
        QSKIP("A dnscrypt-proxy release sample was not provided.");
    QList<DnscryptListener> listeners;
    QString error;
    QVERIFY2(dnscryptListeners(QString::fromUtf8(file.readAll()), &listeners, &error), qPrintable(error));
    QVERIFY(!listeners.isEmpty());
    QCOMPARE(listeners.first().setting, QStringLiteral("listen_addresses"));
}

QTEST_APPLESS_MAIN(DnscryptListenersTest)
#include "dnscryptlisteners_test.moc"
