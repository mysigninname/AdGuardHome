#include "configdraftio.h"

#include <QFile>
#include <QTemporaryDir>
#include <QtTest>

#include <sys/stat.h>
#include <unistd.h>

class ConfigDraftIOTest : public QObject
{
    Q_OBJECT

private slots:
    void readAndCreate();
    void rejectInvalidInput();
    void neverOverwrite();
};

void ConfigDraftIOTest::readAndCreate()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString path = directory.filePath(QStringLiteral("draft.toml"));
    const QString contents = QStringLiteral("# sample\nlisten_addresses = ['127.0.0.1:5353']\n");
    QCOMPARE(ConfigDraftIO::writeNew(path, contents), ConfigDraftIO::Result::Ok);
    struct stat info;
    QCOMPARE(::stat(QFile::encodeName(path).constData(), &info), 0);
    QCOMPARE(info.st_mode & 0077, mode_t(0));
    QString loaded;
    QCOMPARE(ConfigDraftIO::read(path, &loaded), ConfigDraftIO::Result::Ok);
    QCOMPARE(loaded, contents);
}

void ConfigDraftIOTest::rejectInvalidInput()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    QString contents = QStringLiteral("unchanged");
    QCOMPARE(ConfigDraftIO::read(directory.path(), &contents), ConfigDraftIO::Result::InvalidFile);
    QCOMPARE(contents, QStringLiteral("unchanged"));

    const QString filePath = directory.filePath(QStringLiteral("input"));
    QFile file(filePath);
    QVERIFY(file.open(QIODevice::WriteOnly));
    QCOMPARE(file.write("\xff", 1), qint64(1));
    file.close();
    QCOMPARE(ConfigDraftIO::read(filePath, &contents), ConfigDraftIO::Result::InvalidEncoding);
    QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
    QCOMPARE(file.write("x\0y", 3), qint64(3));
    file.close();
    QCOMPARE(ConfigDraftIO::read(filePath, &contents), ConfigDraftIO::Result::InvalidEncoding);
    QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
    const QByteArray oversized(ConfigDraftIO::maxBytes + 1, 'a');
    QCOMPARE(file.write(oversized), qint64(oversized.size()));
    file.close();
    QCOMPARE(ConfigDraftIO::read(filePath, &contents), ConfigDraftIO::Result::TooLarge);
    QCOMPARE(contents, QStringLiteral("unchanged"));

    const QString link = directory.filePath(QStringLiteral("link"));
    QCOMPARE(::symlink(QFile::encodeName(filePath).constData(), QFile::encodeName(link).constData()), 0);
    QCOMPARE(ConfigDraftIO::read(link, &contents), ConfigDraftIO::Result::InvalidFile);
    const QString fifo = directory.filePath(QStringLiteral("fifo"));
    QCOMPARE(::mkfifo(QFile::encodeName(fifo).constData(), 0600), 0);
    QCOMPARE(ConfigDraftIO::read(fifo, &contents), ConfigDraftIO::Result::InvalidFile);
    const QString largeDraft(ConfigDraftIO::maxBytes + 1, QLatin1Char('a'));
    QCOMPARE(ConfigDraftIO::writeNew(directory.filePath(QStringLiteral("large")), largeDraft),
             ConfigDraftIO::Result::TooLarge);
    QVERIFY(!QFile::exists(directory.filePath(QStringLiteral("large"))));
}

void ConfigDraftIOTest::neverOverwrite()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString path = directory.filePath(QStringLiteral("existing.toml"));
    QCOMPARE(ConfigDraftIO::writeNew(path, QStringLiteral("original")), ConfigDraftIO::Result::Ok);
    QCOMPARE(ConfigDraftIO::writeNew(path, QStringLiteral("changed")), ConfigDraftIO::Result::AlreadyExists);
    QString contents;
    QCOMPARE(ConfigDraftIO::read(path, &contents), ConfigDraftIO::Result::Ok);
    QCOMPARE(contents, QStringLiteral("original"));

    const QString link = directory.filePath(QStringLiteral("link"));
    QCOMPARE(::symlink(QFile::encodeName(path).constData(), QFile::encodeName(link).constData()), 0);
    QCOMPARE(ConfigDraftIO::writeNew(link, QStringLiteral("changed")), ConfigDraftIO::Result::AlreadyExists);
    QCOMPARE(ConfigDraftIO::read(path, &contents), ConfigDraftIO::Result::Ok);
    QCOMPARE(contents, QStringLiteral("original"));
    const QString dangling = directory.filePath(QStringLiteral("dangling"));
    QCOMPARE(::symlink("missing", QFile::encodeName(dangling).constData()), 0);
    QCOMPARE(ConfigDraftIO::writeNew(dangling, QStringLiteral("changed")), ConfigDraftIO::Result::AlreadyExists);
}

QTEST_APPLESS_MAIN(ConfigDraftIOTest)
#include "configdraftio_test.moc"
