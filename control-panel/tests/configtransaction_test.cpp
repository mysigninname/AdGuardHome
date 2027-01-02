#include "configtransaction.h"

#include <QCryptographicHash>
#include <QFile>
#include <QTemporaryDir>
#include <QtTest>

#include <sys/xattr.h>
#include <unistd.h>

namespace {
QByteArray hash(const QByteArray &contents)
{
    return QCryptographicHash::hash(contents, QCryptographicHash::Sha256).toHex();
}

bool writePrivate(const QString &path, const QByteArray &bytes)
{
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate) || file.write(bytes) != bytes.size())
        return false;
    file.close();
    return file.setPermissions(QFile::ReadOwner | QFile::WriteOwner);
}

QByteArray readFile(const QString &path)
{
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
}
}

class ConfigTransactionTest : public QObject
{
    Q_OBJECT

private slots:
    void applyAndRestore();
    void rejectsUnsafeChanges();
};

void ConfigTransactionTest::applyAndRestore()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString config = directory.filePath(QStringLiteral("dnscrypt-proxy.toml"));
    const QString backup = directory.filePath(QStringLiteral("dnscrypt-proxy.toml.control-panel.backup"));
    const QByteArray original("listen_addresses = ['127.0.0.1:5353']\n# original\n");
    const QByteArray changed("listen_addresses = ['127.0.0.1:5354']\n# changed\n");
    QVERIFY(writePrivate(config, original));
    QCOMPARE(ConfigTransaction::apply(directory.path(), hash(original), changed), ConfigTransaction::Result::Ok);
    QCOMPARE(readFile(config), changed);
    QCOMPARE(readFile(backup), original);
    const auto nonPrivate = QFile::ReadGroup | QFile::WriteGroup | QFile::ExeGroup
        | QFile::ReadOther | QFile::WriteOther | QFile::ExeOther;
    QVERIFY(!(QFile::permissions(config) & nonPrivate));
    QVERIFY(!(QFile::permissions(backup) & nonPrivate));
    QCOMPARE(ConfigTransaction::restore(directory.path(), hash(original), hash(original)),
             ConfigTransaction::Result::Stale);
    QCOMPARE(ConfigTransaction::restore(directory.path(), hash(changed), hash(changed)),
             ConfigTransaction::Result::Stale);
    QCOMPARE(readFile(config), changed);
    QCOMPARE(readFile(backup), original);
    QCOMPARE(ConfigTransaction::restore(directory.path(), hash(changed), hash(original)),
             ConfigTransaction::Result::Ok);
    QCOMPARE(readFile(config), original);
    QCOMPARE(readFile(backup), changed);
    QCOMPARE(ConfigTransaction::restore(directory.path(), hash(original), hash(changed)),
             ConfigTransaction::Result::Ok);
    QCOMPARE(readFile(config), changed);
    QCOMPARE(readFile(backup), original);
    QVERIFY(!QFile::exists(directory.filePath(QStringLiteral(".dns-control-panel-config.pending"))));
}

void ConfigTransactionTest::rejectsUnsafeChanges()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString config = directory.filePath(QStringLiteral("dnscrypt-proxy.toml"));
    const QString backup = directory.filePath(QStringLiteral("dnscrypt-proxy.toml.control-panel.backup"));
    const QString pending = directory.filePath(QStringLiteral(".dns-control-panel-config.pending"));
    const QByteArray original("value = 1\n");
    const QByteArray changed("value = 2\n");
    QVERIFY(writePrivate(config, original));
    QCOMPARE(ConfigTransaction::apply(directory.path(), hash(changed), changed), ConfigTransaction::Result::Stale);
    QVERIFY(!QFile::exists(backup));
    QVERIFY(writePrivate(backup, changed));
    QCOMPARE(ConfigTransaction::apply(directory.path(), hash(original), changed),
             ConfigTransaction::Result::BackupConflict);
    QCOMPARE(readFile(config), original);
    QVERIFY(QFile::remove(backup));
    QVERIFY(writePrivate(pending, "recovery data"));
    QCOMPARE(ConfigTransaction::apply(directory.path(), hash(original), changed),
             ConfigTransaction::Result::RecoveryRequired);
    QCOMPARE(readFile(pending), QByteArray("recovery data"));
    QVERIFY(QFile::remove(pending));
    QVERIFY(QFile::setPermissions(config, QFile::ReadOwner | QFile::WriteOwner | QFile::ReadOther));
    QCOMPARE(ConfigTransaction::apply(directory.path(), hash(original), changed), ConfigTransaction::Result::Unsafe);
    QVERIFY(QFile::setPermissions(config, QFile::ReadOwner | QFile::WriteOwner));
    const QByteArray native = QFile::encodeName(config);
    if (::setxattr(native.constData(), "user.dns-control-test", "x", 1, 0) == 0) {
        QCOMPARE(ConfigTransaction::apply(directory.path(), hash(original), changed),
                 ConfigTransaction::Result::Unsafe);
        QVERIFY(::removexattr(native.constData(), "user.dns-control-test") == 0);
    }
    const QByteArray linked = QFile::encodeName(directory.filePath(QStringLiteral("hardlink")));
    QVERIFY(::link(native.constData(), linked.constData()) == 0);
    QCOMPARE(ConfigTransaction::apply(directory.path(), hash(original), changed), ConfigTransaction::Result::Unsafe);
    QVERIFY(::unlink(linked.constData()) == 0);
    QVERIFY(QFile::remove(config));
    QVERIFY(QFile::link(directory.filePath(QStringLiteral("elsewhere")), config));
    QCOMPARE(ConfigTransaction::apply(directory.path(), hash(original), changed), ConfigTransaction::Result::Unsafe);
}

QTEST_GUILESS_MAIN(ConfigTransactionTest)
#include "configtransaction_test.moc"
