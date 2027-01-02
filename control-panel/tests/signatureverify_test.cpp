#include "signatureverify.h"
#include "archivefixture.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QTemporaryDir>
#include <QTemporaryFile>
#include <QScopeGuard>
#include <QtTest>

namespace {
bool writeFile(const QString &path, const QByteArray &contents, bool executable = false)
{
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly) || file.write(contents) != contents.size())
        return false;
    file.close();
    return !executable || file.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
}

QString digest(const QByteArray &contents)
{
    return QString::fromLatin1(QCryptographicHash::hash(contents, QCryptographicHash::Sha256).toHex());
}
}

class SignatureVerifyTest : public QObject
{
    Q_OBJECT

private slots:
    void archiveHash();
    void bundledMinisign();
    void archiveSample();
    void missingAndErrors();
    void mockVerifier();
    void officialFixture();
    void adguardCases();
    void adguardOfficialFixture();
};

void SignatureVerifyTest::archiveSample()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString path = dir.filePath(QStringLiteral("release.tar.gz"));
    const QByteArray text("# sample\nlisten_addresses = ['127.0.0.1:53']\n");
    const QByteArray name("linux-x86_64/example-dnscrypt-proxy.toml");
    QVERIFY(TestArchive::make(path, {{name, text}}));
    QString sample;
    QVERIFY(readDnscryptSample(path, archiveSha256(path), sample));
    QCOMPARE(sample, QString::fromUtf8(text));
    QTemporaryFile snapshot;
    QVERIFY(snapshotInspectedArchive(path, archiveSha256(path), snapshot));
    QVERIFY(TestArchive::make(path, {{name, QByteArray("changed = true\n")}}));
    QVERIFY(readDnscryptSampleFile(snapshot, sample));
    QCOMPARE(sample, QString::fromUtf8(text));
    QVERIFY(!readDnscryptSample(path, QString(64, QLatin1Char('0')), sample));
    QVERIFY(TestArchive::make(path, {{name, text}, {name, text}}));
    QVERIFY(!readDnscryptSample(path, archiveSha256(path), sample));
    QVERIFY(TestArchive::make(path, {{name, {}, true}}));
    QVERIFY(!readDnscryptSample(path, archiveSha256(path), sample));
    QVERIFY(TestArchive::make(path, {{name, QByteArray("bad\0text", 8)}}));
    QVERIFY(!readDnscryptSample(path, archiveSha256(path), sample));
    QVERIFY(TestArchive::make(path, {{"linux-x86_64/other", text}}));
    QVERIFY(!readDnscryptSample(path, archiveSha256(path), sample));
}

void SignatureVerifyTest::bundledMinisign()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QByteArray oldAppDir = qgetenv("APPDIR");
    const auto restore = qScopeGuard([oldAppDir] {
        if (oldAppDir.isNull())
            qunsetenv("APPDIR");
        else
            qputenv("APPDIR", oldAppDir);
    });
    qputenv("APPDIR", QFile::encodeName(dir.path()));
    QCOMPARE(minisignExecutable(), QStringLiteral("/usr/bin/minisign"));
    QVERIFY(QDir(dir.path()).mkdir(QStringLiteral("bin")));
    const QString verifier = dir.filePath(QStringLiteral("bin/minisign"));
    QVERIFY(writeFile(verifier, "#!/bin/sh\nexit 0\n", true));
    QCOMPARE(minisignExecutable(), verifier);
}

void SignatureVerifyTest::archiveHash()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString archive = dir.filePath(QStringLiteral("archive.tar.gz"));
    QVERIFY(writeFile(archive, "archive"));
    QCOMPARE(archiveSha256(archive), digest("archive"));
    QVERIFY(archiveSha256(dir.filePath(QStringLiteral("missing"))).isEmpty());
}

void SignatureVerifyTest::missingAndErrors()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString archive = dir.filePath(QStringLiteral("archive.tar.gz"));
    QVERIFY(writeFile(archive, "archive"));
    QCOMPARE(verifyDnscryptSignature(archive, digest("archive"), QStringLiteral("/missing/minisign")),
             SignatureStatus::NotFound);
    QVERIFY(writeFile(archive + QStringLiteral(".minisig"), "signature"));
    QCOMPARE(verifyDnscryptSignature(archive, digest("archive"), QStringLiteral("/missing/minisign")),
             SignatureStatus::ToolUnavailable);
    const QString verifier = dir.filePath(QStringLiteral("verifier"));
    QVERIFY(writeFile(verifier, "#!/bin/sh\nexit 0\n", true));
    QCOMPARE(verifyDnscryptSignature(archive, digest("different"), verifier), SignatureStatus::Error);
    QVERIFY(QFile::remove(archive + QStringLiteral(".minisig")));
    QVERIFY(QFile::link(archive, archive + QStringLiteral(".minisig")));
    QCOMPARE(verifyDnscryptSignature(archive, digest("archive"), verifier), SignatureStatus::Error);
}

void SignatureVerifyTest::mockVerifier()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString archive = dir.filePath(QStringLiteral("archive.tar.gz"));
    QVERIFY(writeFile(archive, "archive"));
    QVERIFY(writeFile(archive + QStringLiteral(".minisig"), "signature"));
    const QString verifier = dir.filePath(QStringLiteral("verifier"));
    const QString capture = dir.filePath(QStringLiteral("capture"));
    qputenv("DNS_TEST_CAPTURE", QFile::encodeName(capture));
    const QByteArray script("#!/bin/sh\n"
                            "[ \"$1\" = -Vm ] && [ -r \"$2\" ] && [ \"$3\" = -x ] && [ -r \"$4\" ] && "
                            "[ \"$5\" = -P ] && "
                            "[ \"$6\" = RWTk1xXqcTODeYttYMCMLo0YJHaFEHn7a3akqHlb/7QvIQXHVPxKbjB5 ] || exit 1\n"
                            "printf '%s' \"$2\" > \"$DNS_TEST_CAPTURE\"\n");
    QVERIFY(writeFile(verifier, script, true));
    QCOMPARE(verifyDnscryptSignature(archive, digest("archive"), verifier), SignatureStatus::Verified);
    QFile result(capture);
    QVERIFY(result.open(QIODevice::ReadOnly));
    const QString snapshotPath = QString::fromUtf8(result.readAll());
    QVERIFY(snapshotPath.startsWith(QStringLiteral("/proc/")));
    QVERIFY(!QFileInfo::exists(snapshotPath));
    QVERIFY(writeFile(verifier, "#!/bin/sh\nexit 1\n", true));
    QCOMPARE(verifyDnscryptSignature(archive, digest("archive"), verifier), SignatureStatus::Failed);
    qunsetenv("DNS_TEST_CAPTURE");
}

void SignatureVerifyTest::officialFixture()
{
    const QString archive = qEnvironmentVariable("DNS_TEST_OFFICIAL_ARCHIVE");
    const QString verifier = qEnvironmentVariable("DNS_TEST_MINISIGN");
    if (archive.isEmpty() || verifier.isEmpty())
        QSKIP("Official release fixture and Minisign verifier were not provided.");
    QFile file(archive);
    QVERIFY(file.open(QIODevice::ReadOnly));
    QCryptographicHash hash(QCryptographicHash::Sha256);
    QVERIFY(hash.addData(&file));
    file.close();
    QCOMPARE(verifyDnscryptSignature(archive, QString::fromLatin1(hash.result().toHex()), verifier),
             SignatureStatus::Verified);

    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString wrong = dir.filePath(QStringLiteral("wrong.tar.gz"));
    QVERIFY(writeFile(wrong, "different archive"));
    QVERIFY(QFile::copy(archive + QStringLiteral(".minisig"), wrong + QStringLiteral(".minisig")));
    QCOMPARE(verifyDnscryptSignature(wrong, digest("different archive"), verifier), SignatureStatus::Failed);
}

void SignatureVerifyTest::adguardCases()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString archive = dir.filePath(QStringLiteral("adguard.tar.gz"));
    QVERIFY(TestArchive::make(archive, {{"AdGuardHome/AdGuardHome", TestArchive::elf()}}));
    QFile file(archive);
    QVERIFY(file.open(QIODevice::ReadOnly));
    const QString unsignedDigest = digest(file.readAll());
    file.close();
    QCOMPARE(verifyAdguardSignature(archive, unsignedDigest, QStringLiteral("/missing/gpgv")),
             SignatureStatus::ToolUnavailable);
    const QString verifier = dir.filePath(QStringLiteral("gpgv"));
    QVERIFY(writeFile(verifier, "#!/bin/sh\nexit 0\n", true));
    QCOMPARE(verifyAdguardSignature(archive, unsignedDigest, verifier), SignatureStatus::NotFound);

    QVERIFY(TestArchive::make(archive, {{"AdGuardHome/AdGuardHome", TestArchive::elf()},
                                       {"elsewhere/AdGuardHome.sig", "signature"}}));
    QVERIFY(file.open(QIODevice::ReadOnly));
    const QString mismatchedDigest = digest(file.readAll());
    file.close();
    QCOMPARE(verifyAdguardSignature(archive, mismatchedDigest, verifier), SignatureStatus::Error);
    QVERIFY(TestArchive::make(archive, {{"AdGuardHome/AdGuardHome", TestArchive::elf()},
                                       {"AdGuardHome/AdGuardHome.sig", {}, true}}));
    QVERIFY(file.open(QIODevice::ReadOnly));
    const QString symlinkDigest = digest(file.readAll());
    file.close();
    QCOMPARE(verifyAdguardSignature(archive, symlinkDigest, verifier), SignatureStatus::Error);

    QVERIFY(TestArchive::make(archive, {{"AdGuardHome/AdGuardHome", TestArchive::elf()},
                                       {"AdGuardHome/AdGuardHome.sig", "signature"}}));
    QVERIFY(file.open(QIODevice::ReadOnly));
    const QString signedDigest = digest(file.readAll());
    file.close();
    const QByteArray script("#!/bin/sh\n"
                            "[ \"$1\" = --homedir ] && [ \"$2\" = /dev/null ] && "
                            "[ \"$3\" = --keyring ] && [ -r \"$4\" ] && "
                            "[ -r \"$5\" ] && [ -r \"$6\" ] || exit 1\n");
    QVERIFY(writeFile(verifier, script, true));
    QCOMPARE(verifyAdguardSignature(archive, signedDigest, verifier), SignatureStatus::Verified);
    QVERIFY(writeFile(verifier, "#!/bin/sh\nexit 1\n", true));
    QCOMPARE(verifyAdguardSignature(archive, signedDigest, verifier), SignatureStatus::Failed);
}

void SignatureVerifyTest::adguardOfficialFixture()
{
    const QString archive = qEnvironmentVariable("DNS_TEST_ADGUARD_ARCHIVE");
    const QString signature = qEnvironmentVariable("DNS_TEST_ADGUARD_SIGNATURE");
    if (archive.isEmpty() || signature.isEmpty() || !QFileInfo(QStringLiteral("/usr/bin/gpgv")).isExecutable())
        QSKIP("Official AdGuard fixture and gpgv were not provided.");
    QFile file(archive);
    QVERIFY(file.open(QIODevice::ReadOnly));
    QCryptographicHash hash(QCryptographicHash::Sha256);
    QVERIFY(hash.addData(&file));
    file.close();
    QCOMPARE(verifyAdguardSignature(archive, QString::fromLatin1(hash.result().toHex()),
                                    QStringLiteral("/usr/bin/gpgv")),
             SignatureStatus::Verified);

    QFile realSignature(signature);
    QVERIFY(realSignature.open(QIODevice::ReadOnly));
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString wrong = dir.filePath(QStringLiteral("wrong.tar.gz"));
    QVERIFY(TestArchive::make(wrong, {{"AdGuardHome/AdGuardHome", TestArchive::elf()},
                                      {"AdGuardHome/AdGuardHome.sig", realSignature.readAll()}}));
    QFile wrongFile(wrong);
    QVERIFY(wrongFile.open(QIODevice::ReadOnly));
    const QString wrongDigest = digest(wrongFile.readAll());
    wrongFile.close();
    QCOMPARE(verifyAdguardSignature(wrong, wrongDigest, QStringLiteral("/usr/bin/gpgv")),
             SignatureStatus::Failed);
}

QTEST_GUILESS_MAIN(SignatureVerifyTest)
#include "signatureverify_test.moc"
