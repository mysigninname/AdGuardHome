#include "archiveinspect.h"
#include "archivefixture.h"

#include <QCryptographicHash>
#include <QFile>
#include <QProcess>
#include <QSysInfo>
#include <QTemporaryDir>
#include <QtTest>

class ArchiveInspectTest : public QObject
{
    Q_OBJECT

private slots:
    void validAndWrongArchitecture();
    void invalidArchives();
    void inspectorProcess();
};

void ArchiveInspectTest::validAndWrongArchitecture()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString path = directory.filePath(QStringLiteral("dnscrypt-proxy-linux_x86_64-2.1.22.tar.gz"));
    QVERIFY(TestArchive::make(path, {{"linux-x86_64/dnscrypt-proxy", TestArchive::elf()}}));
    const auto report = inspectArchive(path, ServiceId::DnscryptProxy, QStringLiteral("x86_64"));
    QVERIFY(report.ok);
    QCOMPARE(report.architecture, QStringLiteral("x86_64"));
    QCOMPARE(report.version, QStringLiteral("2.1.22"));
    QFile file(path);
    QVERIFY(file.open(QIODevice::ReadOnly));
    QCOMPARE(report.sha256, QString::fromLatin1(
                               QCryptographicHash::hash(file.readAll(), QCryptographicHash::Sha256).toHex()));
    QCOMPARE(report.cpuTypeMatches, QSysInfo::ByteOrder == QSysInfo::LittleEndian);
    const auto mismatch = inspectArchive(path, ServiceId::DnscryptProxy, QStringLiteral("arm64"));
    QVERIFY(mismatch.ok);
    QVERIFY(!mismatch.cpuTypeMatches);
    QVERIFY(!inspectArchive(path, ServiceId::AdGuardHome, QStringLiteral("x86_64")).ok);
    const QString plain = directory.filePath(QStringLiteral("plain.tar"));
    QVERIFY(TestArchive::make(plain, {{"AdGuardHome/AdGuardHome", TestArchive::elf()}}, false));
    QVERIFY(inspectArchive(plain, ServiceId::AdGuardHome, QStringLiteral("x86_64")).ok);
}

void ArchiveInspectTest::invalidArchives()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString path = directory.filePath(QStringLiteral("archive.tar.gz"));
    QVERIFY(TestArchive::make(path, {{"../AdGuardHome", TestArchive::elf()}}));
    QVERIFY(!inspectArchive(path, ServiceId::AdGuardHome, QStringLiteral("x86_64")).ok);
    QVERIFY(TestArchive::make(path, {{"one/AdGuardHome", TestArchive::elf()},
                                    {"two/AdGuardHome", TestArchive::elf()}}));
    QVERIFY(!inspectArchive(path, ServiceId::AdGuardHome, QStringLiteral("x86_64")).ok);
    QVERIFY(TestArchive::make(path, {{"AdGuardHome", {}, true}}));
    QVERIFY(!inspectArchive(path, ServiceId::AdGuardHome, QStringLiteral("x86_64")).ok);
    QByteArray malformed = TestArchive::elf();
    malformed[20] = 0;
    QVERIFY(TestArchive::make(path, {{"AdGuardHome", malformed}}));
    QVERIFY(!inspectArchive(path, ServiceId::AdGuardHome, QStringLiteral("x86_64")).ok);
    QVERIFY(TestArchive::make(path, {{"AdGuardHome", TestArchive::elf()}}));
    QFile file(path);
    QVERIFY(file.open(QIODevice::ReadWrite));
    QVERIFY(file.seek(file.size() - 8));
    QCOMPARE(file.write(QByteArray(8, '\0')), qint64(8));
    file.close();
    QVERIFY(!inspectArchive(path, ServiceId::AdGuardHome, QStringLiteral("x86_64")).ok);
    QVERIFY(TestArchive::make(path, {{"AdGuardHome", TestArchive::elf()}}));
    QVERIFY(file.open(QIODevice::ReadWrite));
    QVERIFY(file.resize(file.size() - 8));
    file.close();
    QVERIFY(!inspectArchive(path, ServiceId::AdGuardHome, QStringLiteral("x86_64")).ok);
    const QString link = directory.filePath(QStringLiteral("linked.tar.gz"));
    QVERIFY(QFile::link(path, link));
    const auto linkReport = inspectArchive(link, ServiceId::AdGuardHome, QStringLiteral("x86_64"));
    QVERIFY(!linkReport.ok);
    QVERIFY(linkReport.error.contains(QStringLiteral("Symbolic links")));
}

void ArchiveInspectTest::inspectorProcess()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString path = directory.filePath(QStringLiteral("archive.tar.gz"));
    QVERIFY(TestArchive::make(path, {{"AdGuardHome/AdGuardHome", TestArchive::elf()}}));
    QProcess inspector;
    inspector.start(QCoreApplication::applicationDirPath() + QStringLiteral("/dns-archive-inspector"),
                    {QStringLiteral("adguard"), path});
    QVERIFY(inspector.waitForFinished(10000));
    QCOMPARE(inspector.exitStatus(), QProcess::NormalExit);
    QCOMPARE(inspector.exitCode(), 0);
    QVERIFY(inspector.readAllStandardOutput().contains("\"ok\":true"));
}

QTEST_GUILESS_MAIN(ArchiveInspectTest)
#include "archiveinspect_test.moc"
