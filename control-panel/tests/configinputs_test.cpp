#include "configinputs.h"

#include <QDir>
#include <QFile>
#include <QTemporaryDir>
#include <QtTest>

#include <unistd.h>

class ConfigInputsTest : public QObject
{
    Q_OBJECT

private slots:
    void snapshotInputs();
    void releaseInputs();
};

void ConfigInputsTest::snapshotInputs()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const auto write = [&](const QString &name, const QByteArray &contents) {
        QFile file(dir.filePath(name));
        if (!file.open(QIODevice::WriteOnly) || file.write(contents) != contents.size())
            return false;
        file.close();
        return file.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ReadGroup | QFile::ReadOther);
    };
    const QByteArray config("[sources.example]\ncache_file = 'cache.md'\n");
    QList<ConfigValidator::InputFile> files{{QStringLiteral("previous"), QByteArray("untouched")}};
    QVERIFY(!ConfigInputs::snapshot(config, dir.path(), &files));
    QCOMPARE(files.first().first, QStringLiteral("previous"));
    QVERIFY(write(QStringLiteral("cache.md"), QByteArray("cache")));
    QVERIFY(write(QStringLiteral("cache.md.minisig2"), QByteArray("signature")));
    QVERIFY(ConfigInputs::snapshot(config, dir.path(), &files));
    QCOMPARE(files.size(), 2);
    QCOMPARE(files.at(0), ConfigValidator::InputFile(QStringLiteral("cache.md"), QByteArray("cache")));
    QCOMPARE(files.at(1), ConfigValidator::InputFile(QStringLiteral("cache.md.minisig2"), QByteArray("signature")));
    QVERIFY(!ConfigInputs::snapshot("[sources.example]\ncache_file = '../private'\n", dir.path(), &files));
    QVERIFY(!ConfigInputs::snapshot("[sources.example]\ncache_file = '/etc/shadow'\n", dir.path(), &files));
    QVERIFY(!ConfigInputs::snapshot("[sources.example]\ncache_file = 1\n", dir.path(), &files));
    QVERIFY(!ConfigInputs::snapshot("[sources.example]\ncache_file = 'cache.md'\n"
                                    "[sources.other]\ncache_file = 'cache.md'\n", dir.path(), &files));
    QFile cache(dir.filePath(QStringLiteral("cache.md")));
    QVERIFY(cache.setPermissions(QFile::ReadOwner | QFile::WriteOwner));
    QVERIFY(!ConfigInputs::snapshot(config, dir.path(), &files));
    QVERIFY(cache.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ReadOther | QFile::WriteOther));
    QVERIFY(!ConfigInputs::snapshot(config, dir.path(), &files));
    QVERIFY(cache.remove());
    QVERIFY(QFile::link(dir.filePath(QStringLiteral("cache.md.minisig2")), cache.fileName()));
    QVERIFY(!ConfigInputs::snapshot(config, dir.path(), &files));
    QVERIFY(cache.remove());
    const QByteArray source = QFile::encodeName(dir.filePath(QStringLiteral("cache.md.minisig2")));
    const QByteArray target = QFile::encodeName(cache.fileName());
    QVERIFY(::link(source.constData(), target.constData()) == 0);
    QVERIFY(!ConfigInputs::snapshot(config, dir.path(), &files));
    QVERIFY(!ConfigInputs::snapshot("invalid = [", dir.path(), &files));
    QVERIFY(ConfigInputs::snapshot("listen_addresses = []\n", dir.path(), &files));
    QVERIFY(files.isEmpty());
}

void ConfigInputsTest::releaseInputs()
{
    const QString samplePath = qEnvironmentVariable("DNS_TEST_DNSCRYPT_SAMPLE");
    const QString directory = qEnvironmentVariable("DNS_TEST_DNSCRYPT_CACHE_DIR");
    if (samplePath.isEmpty() || directory.isEmpty())
        QSKIP("A dnscrypt-proxy sample and resolver caches were not provided.");
    QFile sample(samplePath);
    QVERIFY(sample.open(QIODevice::ReadOnly));
    QList<ConfigValidator::InputFile> files;
    QVERIFY(ConfigInputs::snapshot(sample.readAll(), directory, &files));
    QCOMPARE(files.size(), 4);
    for (const auto &input : files) {
        QFile source(QDir(directory).filePath(input.first));
        QVERIFY(source.open(QIODevice::ReadOnly));
        QCOMPARE(input.second, source.readAll());
    }
}

QTEST_GUILESS_MAIN(ConfigInputsTest)
#include "configinputs_test.moc"
