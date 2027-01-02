#include "downloadextraction.h"
#include "archivefixture.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QtTest>

class DownloadExtractionTest : public QObject
{
    Q_OBJECT
private slots:
    void extractsAndRejectsChangedArchive();
    void privateDirectory();
};

void DownloadExtractionTest::extractsAndRejectsChangedArchive()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    QFile binary(QStringLiteral("/bin/true"));
    QVERIFY(binary.open(QIODevice::ReadOnly));
    const QByteArray bytes = binary.readAll();
    const QString archivePath = directory.filePath(QStringLiteral("release.tar.gz"));
    const QByteArray sample("# Release example\nlisten_addresses = ['127.0.0.1:53']\n");
    QVERIFY(TestArchive::make(archivePath, {{"linux/dnscrypt-proxy", bytes},
                                           {"linux/example-dnscrypt-proxy.toml", sample}}));
    QFile archive(archivePath);
    QVERIFY(archive.open(QIODevice::ReadOnly));
    const QString digest = QString::fromLatin1(
        QCryptographicHash::hash(archive.readAll(), QCryptographicHash::Sha256).toHex());
    archive.close();
    auto *extract = new DownloadExtraction(archivePath, digest, directory.path());
    QSignalSpy spy(extract, &DownloadExtraction::finished);
    extract->start();
    QTRY_COMPARE_WITH_TIMEOUT(spy.size(), 1, 15000);
    QVERIFY(spy.first().at(0).toBool());
    QVERIFY(spy.first().at(2).toBool());
    const QString path = spy.first().at(1).toString();
    QCOMPARE(path, directory.filePath(QStringLiteral("dnscrypt-proxy")));
    QFile extracted(path);
    QVERIFY(extracted.open(QIODevice::ReadOnly));
    QCOMPARE(extracted.readAll(), bytes);
    QCOMPARE(extracted.permissions() & (QFile::WriteOwner | QFile::ReadGroup | QFile::WriteOther),
             QFile::Permissions());
    QVERIFY(QFileInfo(path).isExecutable());
    extracted.close();
    QFile example(directory.filePath(QStringLiteral("example-dnscrypt-proxy.toml")));
    QVERIFY(example.open(QIODevice::ReadOnly));
    QCOMPARE(example.readAll(), sample);
    QVERIFY(!(example.permissions() & (QFile::WriteOwner | QFile::ReadGroup | QFile::ReadOther)));
    example.close();

    auto *again = new DownloadExtraction(archivePath, QString(64, QLatin1Char('0')), directory.path());
    QSignalSpy rejected(again, &DownloadExtraction::finished);
    again->start();
    QTRY_COMPARE_WITH_TIMEOUT(rejected.size(), 1, 15000);
    QVERIFY(!rejected.first().at(0).toBool());
    QVERIFY(!rejected.first().at(2).toBool());
    QVERIFY(extracted.open(QIODevice::ReadOnly));
    QCOMPARE(extracted.readAll(), bytes);
    extracted.close();

    auto *duplicate = new DownloadExtraction(archivePath, digest, directory.path());
    QSignalSpy refused(duplicate, &DownloadExtraction::finished);
    duplicate->start();
    QTRY_COMPARE_WITH_TIMEOUT(refused.size(), 1, 15000);
    QVERIFY(!refused.first().at(0).toBool());
    QVERIFY(!refused.first().at(2).toBool());
    QVERIFY(extracted.open(QIODevice::ReadOnly));
    QCOMPARE(extracted.readAll(), bytes);

    const QString missingSampleDir = directory.filePath(QStringLiteral("no-sample"));
    QVERIFY(QDir().mkdir(missingSampleDir));
    const QString missingSampleArchive = QDir(missingSampleDir).filePath(QStringLiteral("release.tar.gz"));
    QVERIFY(TestArchive::make(missingSampleArchive, {{"linux/dnscrypt-proxy", bytes}}));
    QFile noSample(missingSampleArchive);
    QVERIFY(noSample.open(QIODevice::ReadOnly));
    const QString noSampleDigest = QString::fromLatin1(
        QCryptographicHash::hash(noSample.readAll(), QCryptographicHash::Sha256).toHex());
    noSample.close();
    auto *withoutSample = new DownloadExtraction(missingSampleArchive, noSampleDigest, missingSampleDir);
    QSignalSpy partial(withoutSample, &DownloadExtraction::finished);
    withoutSample->start();
    QTRY_COMPARE_WITH_TIMEOUT(partial.size(), 1, 15000);
    QVERIFY(partial.first().at(0).toBool());
    QVERIFY(!partial.first().at(2).toBool());
    QVERIFY(!QFileInfo::exists(QDir(missingSampleDir).filePath(QStringLiteral("example-dnscrypt-proxy.toml"))));
}

void DownloadExtractionTest::privateDirectory()
{
    QTemporaryDir home;
    QVERIFY(home.isValid());
    const QByteArray oldHome = qgetenv("HOME");
    qputenv("HOME", home.path().toUtf8());
    QVERIFY(prepareDnscryptDownloadsDirectory());
    const QString path = dnscryptDownloadsDirectory();
    QVERIFY(QFileInfo(path).isDir());
    QVERIFY(QFile::setPermissions(path, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner
                                        | QFile::ReadGroup));
    QVERIFY(!prepareDnscryptDownloadsDirectory());
    qputenv("HOME", oldHome);
}

QTEST_MAIN(DownloadExtractionTest)
#include "downloadextraction_test.moc"
