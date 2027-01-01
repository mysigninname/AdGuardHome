#include <QCoreApplication>
#include <QFileInfo>
#include <QDir>
#include <QProcess>
#include <QtTest>
#include <unistd.h>

class PrivilegedHelperTest : public QObject
{
    Q_OBJECT

private slots:
    void rejectsInvalidProtocol();
    void failedStopPreservesFiles();
};

void PrivilegedHelperTest::rejectsInvalidProtocol()
{
    const QString helper = QDir(QFileInfo(QCoreApplication::arguments().at(0)).absolutePath())
                               .filePath(QStringLiteral("dns-control-helper"));
    QVERIFY(QFileInfo(helper).isExecutable());

    QCOMPARE(QProcess::execute(helper, QStringList()), geteuid() == 0 ? 64 : 77);
    QCOMPARE(QProcess::execute(helper, {QStringLiteral("invalid"),
                                        QStringLiteral("start"),
                                        QStringLiteral("AdGuardHome")}),
             geteuid() == 0 ? 64 : 77);
    QCOMPARE(QProcess::execute(helper, {QStringLiteral("systemd"),
                                        QStringLiteral("invalid"),
                                        QStringLiteral("AdGuardHome")}),
             geteuid() == 0 ? 64 : 77);
    QCOMPARE(QProcess::execute(helper, {QStringLiteral("systemd"),
                                        QStringLiteral("start"),
                                        QStringLiteral("not-a-service")}),
             geteuid() == 0 ? 64 : 77);
    QCOMPARE(QProcess::execute(helper, {QStringLiteral("install"),
                                        QStringLiteral("systemd"),
                                        QStringLiteral("AdGuardHome"),
                                        QStringLiteral("/definitely/missing/archive.tar.gz")}),
             geteuid() == 0 ? 65 : 77);
    QCOMPARE(QProcess::execute(helper, {QStringLiteral("install"),
                                        QStringLiteral("invalid"),
                                        QStringLiteral("AdGuardHome"),
                                        QStringLiteral("/definitely/missing/archive.tar.gz")}),
             geteuid() == 0 ? 64 : 77);
    QCOMPARE(QProcess::execute(helper, {QStringLiteral("uninstall"),
                                        QStringLiteral("systemd"),
                                        QStringLiteral("AdGuardHome"),
                                        QStringLiteral("invalid-choice")}),
             geteuid() == 0 ? 64 : 77);
}

void PrivilegedHelperTest::failedStopPreservesFiles()
{
    const QString bwrap = QStringLiteral("/usr/bin/bwrap");
    if (geteuid() != 0 || !QFileInfo(bwrap).isExecutable()
        || !QFileInfo::exists(QStringLiteral("/usr/bin/systemctl")))
        QSKIP("Root, bubblewrap, and a systemctl mount point are required.");

    QProcess probe;
    probe.start(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                        QStringLiteral("/"), QStringLiteral("/"), QStringLiteral("--"),
                        QStringLiteral("/bin/true")});
    if (!probe.waitForFinished(10000)) {
        probe.kill();
        probe.waitForFinished();
        QSKIP("Bubblewrap isolation could not be established.");
    }
    if (probe.exitStatus() != QProcess::NormalExit || probe.exitCode() != 0)
        QSKIP("Bubblewrap isolation could not be established.");

    const QString helper = QDir(QFileInfo(QCoreApplication::arguments().at(0)).absolutePath())
                               .filePath(QStringLiteral("dns-control-helper"));
    const QString script = QStringLiteral(
        "set -e; mkdir -p /etc/systemd/system /etc/init.d /opt/AdGuardHome; "
        "printf unit > /etc/systemd/system/AdGuardHome.service; "
        "printf executable > /opt/AdGuardHome/AdGuardHome; "
        "cp /bin/false /etc/init.d/AdGuardHome; "
        "set +e; \"$1\" uninstall systemd AdGuardHome keep-config; code=$?; set -e; "
        "test \"$code\" -eq 75; "
        "test \"$(cat /etc/systemd/system/AdGuardHome.service)\" = unit; "
        "test \"$(cat /opt/AdGuardHome/AdGuardHome)\" = executable; "
        "set +e; \"$1\" uninstall sysvinit AdGuardHome keep-config; code=$?; set -e; "
        "test \"$code\" -eq 75; test -f /etc/init.d/AdGuardHome; "
        "test \"$(cat /opt/AdGuardHome/AdGuardHome)\" = executable");
    QProcess process;
    process.start(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                         QStringLiteral("/"), QStringLiteral("/"),
                         QStringLiteral("--tmpfs"), QStringLiteral("/opt"),
                         QStringLiteral("--tmpfs"), QStringLiteral("/etc"),
                         QStringLiteral("--ro-bind"), QStringLiteral("/bin/false"),
                         QStringLiteral("/usr/bin/systemctl"), QStringLiteral("--"),
                         QStringLiteral("/bin/sh"), QStringLiteral("-c"), script,
                         QStringLiteral("sh"), helper});
    QVERIFY2(process.waitForFinished(10000), "Isolated uninstall check did not finish.");
    QVERIFY2(process.exitStatus() == QProcess::NormalExit && process.exitCode() == 0,
             process.readAllStandardError().constData());
}

QTEST_MAIN(PrivilegedHelperTest)
#include "privilegedhelper_test.moc"
