#include "configvalidator.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QScopeGuard>
#include <QtTest>

#include <fcntl.h>
#include <pwd.h>
#include <unistd.h>

namespace {
bool sandboxAvailable()
{
    const QString bwrap = QStringLiteral("/usr/bin/bwrap");
    const QStringList args{QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                           QStringLiteral("/"), QStringLiteral("/"), QStringLiteral("--"),
                           QStringLiteral("/bin/true")};
    if (!QFileInfo(bwrap).isExecutable() || QProcess::execute(bwrap, args) != 0)
        return false;
    if (::geteuid() != 0)
        return true;
    const passwd *nobody = ::getpwnam("nobody");
    if (!nobody || nobody->pw_uid == 0 || nobody->pw_gid == 0
        || !QFileInfo(QStringLiteral("/usr/bin/setpriv")).isExecutable())
        return false;
    QStringList command{QStringLiteral("--reuid=%1").arg(nobody->pw_uid),
                        QStringLiteral("--regid=%1").arg(nobody->pw_gid),
                        QStringLiteral("--clear-groups"), bwrap};
    command.append(args);
    return QProcess::execute(QStringLiteral("/usr/bin/setpriv"), command) == 0;
}
}

class ConfigValidatorTest : public QObject
{
    Q_OBJECT

private slots:
    void isolatedSnapshots();
    void officialRelease();
};

void ConfigValidatorTest::isolatedSnapshots()
{
    if (!sandboxAvailable())
        QSKIP("Unprivileged Bubblewrap namespaces are unavailable.");
    QFile fixture(QDir(QCoreApplication::applicationDirPath())
                      .filePath(QStringLiteral("configvalidator-fixture")));
    QVERIFY(fixture.open(QIODevice::ReadOnly));
    const QByteArray executable = fixture.readAll();
    QVERIFY(!executable.isEmpty());
    const int original = ::open("/etc/passwd", O_RDONLY);
    QVERIFY(original >= 0);
    const int inherited = ::fcntl(original, F_DUPFD, 100);
    ::close(original);
    QVERIFY(inherited >= 0);
    const auto closeInherited = qScopeGuard([inherited] { ::close(inherited); });
    const QByteArray config = QByteArray("valid = 1\nfd = ") + QByteArray::number(inherited);
    const QList<ConfigValidator::InputFile> files{{QStringLiteral("cache.txt"), QByteArray("cache")}};
    QVERIFY(ConfigValidator::check(executable, config, files));
    QVERIFY(!ConfigValidator::check(executable, QByteArray("invalid"), files));
    QVERIFY(!ConfigValidator::check(executable, config, {}));
    QVERIFY(!ConfigValidator::check(QByteArray("not an executable"), config, files));
    QVERIFY(!ConfigValidator::check(executable, config,
                                    {{QStringLiteral("../cache.txt"), QByteArray("cache")}}));
    QVERIFY(!ConfigValidator::check(executable, config,
                                    {{QStringLiteral("dnscrypt-proxy"), QByteArray("cache")}}));
}

void ConfigValidatorTest::officialRelease()
{
    const QString archivePath = qEnvironmentVariable("DNS_TEST_DNSCRYPT_ARCHIVE");
    const QString cacheDirectory = qEnvironmentVariable("DNS_TEST_DNSCRYPT_CACHE_DIR");
    if (archivePath.isEmpty() || cacheDirectory.isEmpty())
        QSKIP("Official dnscrypt archive and resolver cache fixtures were not provided.");
    if (!sandboxAvailable())
        QSKIP("Unprivileged Bubblewrap namespaces are unavailable.");
    QFile archive(archivePath);
    QVERIFY(archive.open(QIODevice::ReadOnly));
    const QString digest = QString::fromLatin1(
        QCryptographicHash::hash(archive.readAll(), QCryptographicHash::Sha256).toHex());
    const QString inspector = QDir(QCoreApplication::applicationDirPath())
                                  .filePath(QStringLiteral("dns-archive-inspector"));
    const auto extract = [&](const QString &operation) {
        QProcess process;
        process.start(inspector, {operation, archivePath, digest});
        if (!process.waitForFinished(120000) || process.exitStatus() != QProcess::NormalExit
            || process.exitCode() != 0)
            return QByteArray();
        return process.readAllStandardOutput();
    };
    const QByteArray executable = extract(QStringLiteral("dnscrypt-executable"));
    const QJsonObject sample = QJsonDocument::fromJson(extract(QStringLiteral("dnscrypt-sample"))).object();
    QVERIFY(!executable.isEmpty());
    QVERIFY(sample.value(QStringLiteral("ok")).toBool());
    const QByteArray config = sample.value(QStringLiteral("sample")).toString().toUtf8();
    QList<ConfigValidator::InputFile> files;
    for (const QString &name : {QStringLiteral("public-resolvers.md"),
                                QStringLiteral("public-resolvers.md.minisig2"),
                                QStringLiteral("relays.md"), QStringLiteral("relays.md.minisig2")}) {
        QFile file(QDir(cacheDirectory).filePath(name));
        QVERIFY2(file.open(QIODevice::ReadOnly), qPrintable(name));
        files.append({name, file.readAll()});
    }
    QVERIFY(ConfigValidator::check(executable, config, files));
    QVERIFY(!ConfigValidator::check(executable,
                                   QByteArray("unknown_example_option = true\n") + config, files));
    QVERIFY(!ConfigValidator::check(executable, config, {}));
}

QTEST_GUILESS_MAIN(ConfigValidatorTest)
#include "configvalidator_test.moc"
