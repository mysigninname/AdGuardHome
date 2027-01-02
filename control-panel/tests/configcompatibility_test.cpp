#include "configcompatibility.h"

#include <QFile>
#include <QtTest>

class ConfigCompatibilityTest : public QObject
{
    Q_OBJECT

private slots:
    void sampleSubset();
    void releaseSample();
    void supportedInputs();
};

void ConfigCompatibilityTest::sampleSubset()
{
    const QByteArray sample(
        "\"a.b\" = 1\naddresses = ['127.0.0.1:53']\nempty = []\n"
        "[a]\nb = 'value'\n[sources.example]\ncache_file = 'example.md'\n"
        "entries = [{name = 'example', enabled = true}]\n");
    QVERIFY(ConfigCompatibility::matchesSample(sample, sample));
    QVERIFY(ConfigCompatibility::matchesSample(
        QByteArray("\"a.b\" = 2\naddresses = ['127.0.0.1:5353', '[::1]:5353']\n[a]\nb = 'changed'\n"),
        sample));
    QVERIFY(!ConfigCompatibility::matchesSample(QByteArray("unknown = 1\n"), sample));
    QVERIFY(!ConfigCompatibility::matchesSample(QByteArray("[a]\n\"b.c\" = 'value'\n"), sample));
    QVERIFY(!ConfigCompatibility::matchesSample(QByteArray("\"a.b\" = 'wrong type'\n"), sample));
    QVERIFY(!ConfigCompatibility::matchesSample(QByteArray("empty = [1]\n"), sample));
    QVERIFY(!ConfigCompatibility::matchesSample(
        QByteArray("[sources.example]\nentries = [{name = 'x', unexpected = true}]\n"), sample));
    QVERIFY(!ConfigCompatibility::matchesSample(QByteArray("invalid = ["), sample));
    QVERIFY(!ConfigCompatibility::matchesSample(sample, QByteArray("invalid = [")));
}

void ConfigCompatibilityTest::releaseSample()
{
    const QString path = qEnvironmentVariable("DNS_TEST_DNSCRYPT_SAMPLE");
    if (path.isEmpty())
        QSKIP("A dnscrypt-proxy release sample was not provided.");
    QFile file(path);
    QVERIFY(file.open(QIODevice::ReadOnly));
    const QByteArray sample = file.readAll();
    QVERIFY(ConfigCompatibility::matchesSample(sample, sample));
    QVERIFY(ConfigCompatibility::hasSupportedInputs(sample));
    QVERIFY(!ConfigCompatibility::matchesSample(
        QByteArray("unknown_example_option = true\n") + sample, sample));
}

void ConfigCompatibilityTest::supportedInputs()
{
    QVERIFY(ConfigCompatibility::hasSupportedInputs(
        "listen_addresses = ['127.0.0.1:5353']\n[monitoring_ui]\ntls_key = ''\n"));
    QVERIFY(!ConfigCompatibility::hasSupportedInputs(
        "listen_addresses = ['127.0.0.1:5353']\n[monitoring_ui]\ntls_key = '/etc/key'\n"));
    QVERIFY(!ConfigCompatibility::hasSupportedInputs(
        "listen_addresses = ['127.0.0.1:5353']\nnew_file_option = '/etc/key'\n"));
    QVERIFY(!ConfigCompatibility::hasSupportedInputs(
        "[sources.custom]\ncache_file = 'custom.md'\n"));
    QVERIFY(!ConfigCompatibility::hasSupportedInputs(
        "\"monitoring_ui.tls_key\" = '/etc/key'\n"));
}

QTEST_GUILESS_MAIN(ConfigCompatibilityTest)
#include "configcompatibility_test.moc"
