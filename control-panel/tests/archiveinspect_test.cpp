#include "archiveinspect.h"
#include "archivefixture.h"

#include <QCryptographicHash>
#include <QFile>
#include <QFileInfo>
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
    void executableExtraction();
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

void ArchiveInspectTest::executableExtraction()
{
    if (QSysInfo::currentCpuArchitecture() != QLatin1String("x86_64")
        || QSysInfo::ByteOrder != QSysInfo::LittleEndian)
        QSKIP("The fixture is an x86-64 ELF.");
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString path = directory.filePath(QStringLiteral("release.tar.gz"));
    const QByteArray binary = TestArchive::elf() + QByteArray("archive executable");
    const auto digest = [&] {
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly))
            return QString();
        return QString::fromLatin1(QCryptographicHash::hash(file.readAll(),
                                                            QCryptographicHash::Sha256).toHex());
    };
    const auto extract = [&](const QString &hash, QByteArray &output) {
        QProcess process;
        process.start(QCoreApplication::applicationDirPath() + QStringLiteral("/dns-archive-inspector"),
                      {QStringLiteral("dnscrypt-executable"), path, hash});
        if (!process.waitForFinished(10000) || process.exitStatus() != QProcess::NormalExit)
            return -1;
        output = process.readAllStandardOutput();
        return process.exitCode();
    };
    QVERIFY(TestArchive::make(path, {{"linux/dnscrypt-proxy", binary}}));
    const QString original = digest();
    QByteArray output;
    QCOMPARE(extract(original, output), 0);
    QCOMPARE(output, binary);
    if (QFileInfo::exists(QStringLiteral("/dev/full"))) {
        QProcess full;
        full.setStandardOutputFile(QStringLiteral("/dev/full"));
        full.start(QCoreApplication::applicationDirPath() + QStringLiteral("/dns-archive-inspector"),
                   {QStringLiteral("dnscrypt-executable"), path, original});
        QVERIFY(full.waitForFinished(10000));
        QCOMPARE(full.exitStatus(), QProcess::NormalExit);
        QVERIFY(full.exitCode() != 0);
    }
    QVERIFY(extract(QString(64, QLatin1Char('0')), output) != 0);
    QVERIFY(output.isEmpty());
    QVERIFY(TestArchive::make(path, {{"linux/dnscrypt-proxy", binary + 'x'}}));
    QVERIFY(extract(original, output) != 0);
    QVERIFY(output.isEmpty());
    QVERIFY(TestArchive::make(path, {{"one/dnscrypt-proxy", binary},
                                    {"two/dnscrypt-proxy", binary}}));
    QVERIFY(extract(digest(), output) != 0);
    QVERIFY(output.isEmpty());
    QVERIFY(TestArchive::make(path, {{"linux/dnscrypt-proxy", {}, true}}));
    QVERIFY(extract(digest(), output) != 0);
    QVERIFY(output.isEmpty());
    QVERIFY(TestArchive::make(path, {{"../dnscrypt-proxy", binary}}));
    QVERIFY(extract(digest(), output) != 0);
    QVERIFY(output.isEmpty());
    QVERIFY(TestArchive::make(path, {{"linux/not-dnscrypt-proxy", binary}}));
    QVERIFY(extract(digest(), output) != 0);
    QVERIFY(output.isEmpty());
    QVERIFY(TestArchive::make(path, {{"linux/dnscrypt-proxy", QByteArray("not an ELF")}}));
    QVERIFY(extract(digest(), output) != 0);
    QVERIFY(output.isEmpty());
    QByteArray otherCpu = binary;
    otherCpu[18] = char(183);
    QVERIFY(TestArchive::make(path, {{"linux/dnscrypt-proxy", otherCpu}}));
    QVERIFY(extract(digest(), output) != 0);
    QVERIFY(output.isEmpty());
    QVERIFY(QFile::remove(path));
    QVERIFY(extract(original, output) != 0);
    QVERIFY(output.isEmpty());
}

QTEST_GUILESS_MAIN(ArchiveInspectTest)
#include "archiveinspect_test.moc"
