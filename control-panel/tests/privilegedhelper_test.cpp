#include <QCoreApplication>
#include <QCryptographicHash>
#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QProcess>
#include <QSysInfo>
#include <QTemporaryDir>
#include <QtTest>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include "archivefixture.h"

class PrivilegedHelperTest : public QObject
{
    Q_OBJECT

private slots:
    void rejectsInvalidProtocol();
    void authorizedPortCheck();
    void prepareDnscryptConfig();
    void readDnscryptConfig();
    void failedStopPreservesFiles();
    void uninstallFailuresPreserveRemainingFiles();
    void archiveSnapshot();
    void installPreflight();
    void installReleaseValidation();
    void installReleaseNonSystemd_data();
    void installReleaseNonSystemd();
    void installCreatesMissingOpt();
    void installCollisions();
    void nonSystemdPrerequisites();
    void ownedUninstall();
    void ownedUninstallNonSystemd();
    void operationLock();
};

void PrivilegedHelperTest::installReleaseValidation()
{
    const QString archivePath = qEnvironmentVariable("DNS_TEST_DNSCRYPT_ARCHIVE");
    const QString samplePath = qEnvironmentVariable("DNS_TEST_DNSCRYPT_SAMPLE");
    const QString cacheDirectory = qEnvironmentVariable("DNS_TEST_DNSCRYPT_CACHE_DIR");
    const QString bwrap = QStringLiteral("/usr/bin/bwrap");
    if (archivePath.isEmpty() || samplePath.isEmpty() || cacheDirectory.isEmpty()
        || geteuid() != 0 || !QFileInfo(bwrap).isExecutable()
        || !QFileInfo(QStringLiteral("/usr/bin/setpriv")).isExecutable())
        QSKIP("Root, Bubblewrap, setpriv, and the official release fixtures are required.");
    if (QSysInfo::currentCpuArchitecture() != QLatin1String("x86_64"))
        QSKIP("The official fixture is an x86-64 executable.");
    const QStringList namespaces{QStringLiteral("--unshare-net"), QStringLiteral("--unshare-ipc"),
                                 QStringLiteral("--unshare-uts"),
                                 QStringLiteral("--ro-bind"), QStringLiteral("/"), QStringLiteral("/"),
                                 QStringLiteral("--bind"), QStringLiteral("/proc"), QStringLiteral("/proc"),
                                 QStringLiteral("--dev"), QStringLiteral("/dev")};
    QStringList probe = namespaces;
    probe << QStringLiteral("--") << QStringLiteral("/usr/bin/setpriv")
          << QStringLiteral("--reuid=nobody") << QStringLiteral("--regid=nogroup")
          << QStringLiteral("--clear-groups") << bwrap << QStringLiteral("--unshare-all")
          << QStringLiteral("--ro-bind") << QStringLiteral("/") << QStringLiteral("/")
          << QStringLiteral("--proc") << QStringLiteral("/proc")
          << QStringLiteral("--") << QStringLiteral("/bin/true");
    if (QProcess::execute(bwrap, probe) != 0)
        QSKIP("Nested unprivileged Bubblewrap namespaces are unavailable.");
    QFile archive(archivePath);
    QVERIFY(archive.open(QIODevice::ReadOnly));
    const QString digest = QString::fromLatin1(
        QCryptographicHash::hash(archive.readAll(), QCryptographicHash::Sha256).toHex());
    const QString helper = QDir(QCoreApplication::applicationDirPath())
                               .filePath(QStringLiteral("dns-control-helper"));
    QTemporaryDir fixture;
    QVERIFY(fixture.isValid());
    QFile manager(fixture.filePath(QStringLiteral("systemctl")));
    QVERIFY(manager.open(QIODevice::WriteOnly));
    const QByteArray managerScript(
        "#!/bin/sh\n"
        "printf '%s\\n' \"$*\" >> /etc/manager.log\n"
        "if [ \"$1\" = daemon-reload ] && [ -e /etc/change-config ]; then\n"
        "  rm /etc/change-config\n"
        "  printf '\\n# changed by administrator\\n' >> /opt/dnscrypt-proxy/dnscrypt-proxy.toml\n"
        "fi\n"
        "if [ \"$1\" = daemon-reload ] && [ -e /etc/change-executable ]; then\n"
        "  rm /etc/change-executable\n"
        "  printf tampered >> /opt/dnscrypt-proxy/dnscrypt-proxy\n"
        "fi\n"
        "exit 0\n");
    QCOMPARE(manager.write(managerScript), qint64(managerScript.size()));
    manager.close();
    QVERIFY(manager.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner
                                   | QFile::ReadGroup | QFile::ExeGroup | QFile::ReadOther | QFile::ExeOther));
    const QString script = QStringLiteral(
        "set -e; mkdir -p /opt/dnscrypt-proxy /etc/systemd/system; "
        "cp \"$4\" /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "for n in public-resolvers.md public-resolvers.md.minisig2 relays.md relays.md.minisig2; "
        "do cp \"$5/$n\" \"/opt/dnscrypt-proxy/$n\"; chmod 644 \"/opt/dnscrypt-proxy/$n\"; done; "
        "rm /opt/dnscrypt-proxy/relays.md.minisig2; "
        "set +e; \"$1\" install systemd dnscrypt-proxy \"$2\" \"$3\"; "
        "code=$?; set -e; test \"$code\" -eq 90; "
        "test ! -e /opt/dnscrypt-proxy/dnscrypt-proxy; "
        "cp \"$5/relays.md.minisig2\" /opt/dnscrypt-proxy/relays.md.minisig2; "
        "chmod 644 /opt/dnscrypt-proxy/relays.md.minisig2; touch /etc/change-executable; "
        "set +e; \"$1\" install systemd dnscrypt-proxy \"$2\" \"$3\"; "
        "code=$?; set -e; test \"$code\" -eq 93; "
        "test -e /opt/dnscrypt-proxy/dnscrypt-proxy; "
        "test -e /opt/dnscrypt-proxy/.dns-control-panel-owner; "
        "test -e /etc/systemd/system/dnscrypt-proxy.service; "
        "if grep -q '^enable ' /etc/manager.log; then exit 1; fi; "
        "rm /opt/dnscrypt-proxy/dnscrypt-proxy /opt/dnscrypt-proxy/.dns-control-panel-owner "
        "/etc/systemd/system/dnscrypt-proxy.service; touch /etc/change-config; "
        "set +e; \"$1\" install systemd dnscrypt-proxy \"$2\" \"$3\"; "
        "code=$?; set -e; test \"$code\" -eq 92; "
        "test ! -e /opt/dnscrypt-proxy/dnscrypt-proxy; "
        "test ! -e /opt/dnscrypt-proxy/.dns-control-panel-owner; "
        "test ! -e /etc/systemd/system/dnscrypt-proxy.service; "
        "if grep -q '^enable ' /etc/manager.log; then exit 1; fi; "
        "cp \"$4\" /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "\"$1\" install systemd dnscrypt-proxy \"$2\" \"$3\"; "
        "test -f /opt/dnscrypt-proxy/dnscrypt-proxy; "
        "test -f /opt/dnscrypt-proxy/.dns-control-panel-owner; "
        "test -f /etc/systemd/system/dnscrypt-proxy.service; "
        "grep -q '^enable --now dnscrypt-proxy.service$' /etc/manager.log; "
        "chmod 600 /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "cp /opt/dnscrypt-proxy/dnscrypt-proxy.toml /tmp/original; "
        "cp /tmp/original /tmp/draft; printf '\\n# reviewed edit\\n' >> /tmp/draft; "
        "old=$(sha256sum /tmp/original | cut -d ' ' -f1); "
        "new=$(sha256sum /tmp/draft | cut -d ' ' -f1); "
        "set +e; \"$1\" apply-dnscrypt-config \"$2\" \"$3\" \"$new\" /tmp/draft \"$new\"; "
        "code=$?; set -e; test \"$code\" -eq 65; "
        "cmp /tmp/original /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "\"$1\" apply-dnscrypt-config \"$2\" \"$3\" \"$old\" /tmp/draft \"$new\"; "
        "cmp /tmp/draft /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "cmp /tmp/original /opt/dnscrypt-proxy/dnscrypt-proxy.toml.control-panel.backup; "
        "set +e; \"$1\" restore-dnscrypt-config \"$2\" \"$3\" \"$new\" ignored \"$new\"; "
        "code=$?; set -e; test \"$code\" -eq 65; "
        "cmp /tmp/draft /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "cmp /tmp/original /opt/dnscrypt-proxy/dnscrypt-proxy.toml.control-panel.backup; "
        "\"$1\" restore-dnscrypt-config \"$2\" \"$3\" \"$new\" ignored \"$old\"; "
        "cmp /tmp/original /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "cmp /tmp/draft /opt/dnscrypt-proxy/dnscrypt-proxy.toml.control-panel.backup; "
        "set +e; \"$1\" apply-dnscrypt-config \"$2\" \"$3\" \"$old\" /tmp/draft \"$new\"; "
        "code=$?; set -e; test \"$code\" -eq 81; "
        "cp /tmp/draft /tmp/invalid; printf '\\nunknown_example_option = true\\n' >> /tmp/invalid; "
        "bad=$(sha256sum /tmp/invalid | cut -d ' ' -f1); "
        "set +e; \"$1\" apply-dnscrypt-config \"$2\" \"$3\" \"$old\" /tmp/invalid \"$bad\"; "
        "code=$?; set -e; test \"$code\" -eq 89; "
        "cp /opt/dnscrypt-proxy/dnscrypt-proxy /tmp/binary; "
        "printf changed >> /opt/dnscrypt-proxy/dnscrypt-proxy; "
        "set +e; \"$1\" restore-dnscrypt-config \"$2\" \"$3\" \"$old\" ignored \"$new\"; "
        "code=$?; set -e; test \"$code\" -eq 88; "
        "cp /tmp/binary /opt/dnscrypt-proxy/dnscrypt-proxy; "
        "rm /opt/dnscrypt-proxy/relays.md.minisig2; "
        "set +e; \"$1\" restore-dnscrypt-config \"$2\" \"$3\" \"$old\" ignored \"$new\"; "
        "code=$?; set -e; test \"$code\" -eq 90; "
        "cmp /tmp/original /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "cmp /tmp/draft /opt/dnscrypt-proxy/dnscrypt-proxy.toml.control-panel.backup");
    QStringList args = namespaces;
    args << QStringLiteral("--tmpfs") << QStringLiteral("/opt")
         << QStringLiteral("--tmpfs") << QStringLiteral("/run")
         << QStringLiteral("--ro-bind") << manager.fileName() << QStringLiteral("/usr/bin/systemctl")
         << QStringLiteral("--tmpfs") << QStringLiteral("/tmp")
         << QStringLiteral("--tmpfs") << QStringLiteral("/etc")
         << QStringLiteral("--ro-bind") << QStringLiteral("/etc/passwd") << QStringLiteral("/etc/passwd")
         << QStringLiteral("--ro-bind") << QStringLiteral("/etc/group") << QStringLiteral("/etc/group")
         << QStringLiteral("--") << QStringLiteral("/bin/sh") << QStringLiteral("-c") << script
         << QStringLiteral("sh") << helper << archivePath << digest << samplePath << cacheDirectory;
    QProcess process;
    process.start(bwrap, args);
    QVERIFY2(process.waitForFinished(120000), "Isolated release validation did not finish.");
    QVERIFY2(process.exitStatus() == QProcess::NormalExit && process.exitCode() == 0,
             process.readAllStandardError().constData());
}

void PrivilegedHelperTest::installReleaseNonSystemd_data()
{
    QTest::addColumn<QString>("init");
    QTest::newRow("sysvinit") << QStringLiteral("sysvinit");
    QTest::newRow("openrc") << QStringLiteral("openrc");
}

void PrivilegedHelperTest::installReleaseNonSystemd()
{
    QFETCH(QString, init);
    const QString archivePath = qEnvironmentVariable("DNS_TEST_DNSCRYPT_ARCHIVE");
    const QString samplePath = qEnvironmentVariable("DNS_TEST_DNSCRYPT_SAMPLE");
    const QString cacheDirectory = qEnvironmentVariable("DNS_TEST_DNSCRYPT_CACHE_DIR");
    const QString bwrap = QStringLiteral("/usr/bin/bwrap");
    if (archivePath.isEmpty() || samplePath.isEmpty() || cacheDirectory.isEmpty()
        || geteuid() != 0 || !QFileInfo(bwrap).isExecutable()
        || !QFileInfo(QStringLiteral("/usr/bin/setpriv")).isExecutable()
        || QFileInfo(QStringLiteral("/sbin")).canonicalFilePath() != QLatin1String("/usr/sbin"))
        QSKIP("Root, merged /sbin, Bubblewrap, setpriv, and release fixtures are required.");
    if (QSysInfo::currentCpuArchitecture() != QLatin1String("x86_64"))
        QSKIP("The official fixture is an x86-64 executable.");
    const QStringList namespaces{QStringLiteral("--unshare-net"), QStringLiteral("--unshare-ipc"),
                                 QStringLiteral("--unshare-uts"),
                                 QStringLiteral("--ro-bind"), QStringLiteral("/"), QStringLiteral("/"),
                                 QStringLiteral("--bind"), QStringLiteral("/proc"), QStringLiteral("/proc"),
                                 QStringLiteral("--dev"), QStringLiteral("/dev")};
    QStringList probe = namespaces;
    probe << QStringLiteral("--") << QStringLiteral("/usr/bin/setpriv")
          << QStringLiteral("--reuid=nobody") << QStringLiteral("--regid=nogroup")
          << QStringLiteral("--clear-groups") << bwrap << QStringLiteral("--unshare-all")
          << QStringLiteral("--ro-bind") << QStringLiteral("/") << QStringLiteral("/")
          << QStringLiteral("--proc") << QStringLiteral("/proc")
          << QStringLiteral("--") << QStringLiteral("/bin/true");
    if (QProcess::execute(bwrap, probe) != 0)
        QSKIP("Nested unprivileged Bubblewrap namespaces are unavailable.");

    QFile archive(archivePath);
    QVERIFY(archive.open(QIODevice::ReadOnly));
    const QString digest = QString::fromLatin1(
        QCryptographicHash::hash(archive.readAll(), QCryptographicHash::Sha256).toHex());
    const QString helper = QDir(QCoreApplication::applicationDirPath())
                               .filePath(QStringLiteral("dns-control-helper"));
    QTemporaryDir fixture;
    QVERIFY(fixture.isValid());
    const auto writeExecutable = [&](const QString &name, const QByteArray &contents) {
        QFile file(fixture.filePath(name));
        if (!file.open(QIODevice::WriteOnly) || file.write(contents) != contents.size())
            return false;
        file.close();
        return file.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner
                                   | QFile::ReadGroup | QFile::ExeGroup | QFile::ReadOther | QFile::ExeOther);
    };
    const QByteArray updateScript(
        "#!/bin/sh\n"
        "printf '%s\\n' \"$*\" >> /etc/update.log\n"
        "case \"$*\" in\n"
        " 'dnscrypt-proxy defaults'|'add dnscrypt-proxy default')\n"
        "  touch /etc/registered\n"
        "  if [ -e /etc/change-config ]; then rm /etc/change-config; "
        "printf '\\n# changed\\n' >> /opt/dnscrypt-proxy/dnscrypt-proxy.toml; fi\n"
        "  if [ -e /etc/change-executable ]; then rm /etc/change-executable; "
        "printf tampered >> /opt/dnscrypt-proxy/dnscrypt-proxy; fi\n"
        "  if [ -e /etc/fail-enable ]; then exit 1; fi;;\n"
        " '-f dnscrypt-proxy remove'|'delete dnscrypt-proxy default')\n"
        "  if [ -e /etc/fail-disable ]; then exit 1; fi; rm -f /etc/registered;;\n"
        " *) exit 2;;\n"
        "esac\n"
        "exit 0\n");
    const QByteArray startScript(
        "#!/bin/sh\n"
        "printf '%s %s\\n' \"$0\" \"$*\" >> /etc/start.log\n"
        "if [ -e /etc/fail-start ]; then exit 1; fi\n"
        "exit 0\n");
    QVERIFY(writeExecutable(QStringLiteral("update"), updateScript));
    QVERIFY(writeExecutable(QStringLiteral("start"), startScript));
    const QString script = QStringLiteral(
        "set -e; mkdir -p /opt/dnscrypt-proxy /etc/init.d; "
        "cp \"$4\" /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "for n in public-resolvers.md public-resolvers.md.minisig2 relays.md relays.md.minisig2; "
        "do cp \"$5/$n\" \"/opt/dnscrypt-proxy/$n\"; chmod 644 \"/opt/dnscrypt-proxy/$n\"; done; "
        "rm /opt/dnscrypt-proxy/relays.md.minisig2; "
        "set +e; \"$1\" install \"$6\" dnscrypt-proxy \"$2\" \"$3\"; "
        "code=$?; set -e; test \"$code\" -eq 90; test ! -e /etc/start.log; "
        "cp \"$5/relays.md.minisig2\" /opt/dnscrypt-proxy/relays.md.minisig2; "
        "chmod 644 /opt/dnscrypt-proxy/relays.md.minisig2; "
        "touch /etc/fail-enable; set +e; \"$1\" install \"$6\" dnscrypt-proxy \"$2\" \"$3\"; "
        "code=$?; set -e; test \"$code\" -eq 75; test -e /etc/registered; "
        "test -e /opt/dnscrypt-proxy/.dns-control-panel-owner; test ! -e /etc/start.log; "
        "rm /etc/fail-enable /etc/registered /etc/init.d/dnscrypt-proxy "
        "/opt/dnscrypt-proxy/dnscrypt-proxy /opt/dnscrypt-proxy/.dns-control-panel-owner; "
        "touch /etc/change-config /etc/fail-disable; "
        "set +e; \"$1\" install \"$6\" dnscrypt-proxy \"$2\" \"$3\"; "
        "code=$?; set -e; test \"$code\" -eq 93; test -e /etc/registered; "
        "test -e /etc/init.d/dnscrypt-proxy; test -e /opt/dnscrypt-proxy/.dns-control-panel-owner; "
        "test ! -e /etc/start.log; "
        "rm /etc/fail-disable /etc/registered /etc/init.d/dnscrypt-proxy "
        "/opt/dnscrypt-proxy/dnscrypt-proxy /opt/dnscrypt-proxy/.dns-control-panel-owner; "
        "cp \"$4\" /opt/dnscrypt-proxy/dnscrypt-proxy.toml; touch /etc/change-config; "
        "set +e; \"$1\" install \"$6\" dnscrypt-proxy \"$2\" \"$3\"; "
        "code=$?; set -e; test \"$code\" -eq 92; test ! -e /etc/registered; "
        "test ! -e /etc/init.d/dnscrypt-proxy; test ! -e /opt/dnscrypt-proxy/dnscrypt-proxy; "
        "test ! -e /opt/dnscrypt-proxy/.dns-control-panel-owner; test ! -e /etc/start.log; "
        "cp \"$4\" /opt/dnscrypt-proxy/dnscrypt-proxy.toml; : > /etc/update.log; "
        "touch /etc/change-executable; "
        "set +e; \"$1\" install \"$6\" dnscrypt-proxy \"$2\" \"$3\"; "
        "code=$?; set -e; test \"$code\" -eq 93; test -e /etc/registered; "
        "test -e /opt/dnscrypt-proxy/dnscrypt-proxy; test ! -e /etc/start.log; "
        "if grep -q 'remove\\|delete' /etc/update.log; then exit 1; fi; "
        "rm /etc/registered /etc/init.d/dnscrypt-proxy "
        "/opt/dnscrypt-proxy/dnscrypt-proxy /opt/dnscrypt-proxy/.dns-control-panel-owner; "
        "touch /etc/fail-start; set +e; \"$1\" install \"$6\" dnscrypt-proxy \"$2\" \"$3\"; "
        "code=$?; set -e; test \"$code\" -eq 75; test -e /etc/registered; "
        "test -e /opt/dnscrypt-proxy/.dns-control-panel-owner; "
        "rm /etc/fail-start /etc/registered /etc/start.log /etc/init.d/dnscrypt-proxy "
        "/opt/dnscrypt-proxy/dnscrypt-proxy /opt/dnscrypt-proxy/.dns-control-panel-owner; "
        "cp \"$4\" /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "\"$1\" install \"$6\" dnscrypt-proxy \"$2\" \"$3\"; "
        "test -e /etc/registered; test -f /opt/dnscrypt-proxy/dnscrypt-proxy; "
        "test -f /opt/dnscrypt-proxy/.dns-control-panel-owner; "
        "test \"$(stat -c '%a' /etc/init.d/dnscrypt-proxy)\" = 755; "
        "grep -q -- '-config /opt/dnscrypt-proxy/dnscrypt-proxy.toml' /etc/init.d/dnscrypt-proxy; "
        "if [ \"$6\" = openrc ]; then "
        "grep -q 'command_background=\"yes\"' /etc/init.d/dnscrypt-proxy; "
        "grep -q 'dnscrypt-proxy start' /etc/start.log; "
        "else grep -q -- '--exec /opt/dnscrypt-proxy/dnscrypt-proxy' /etc/start.log; fi");
    QStringList args = namespaces;
    args << QStringLiteral("--tmpfs") << QStringLiteral("/usr/sbin");
    for (const QString &name : {QStringLiteral("update-rc.d"), QStringLiteral("rc-update")})
        args << QStringLiteral("--ro-bind") << fixture.filePath(QStringLiteral("update"))
             << QStringLiteral("/usr/sbin/") + name;
    for (const QString &name : {QStringLiteral("start-stop-daemon"), QStringLiteral("rc-service"),
                                QStringLiteral("openrc-run")})
        args << QStringLiteral("--ro-bind") << fixture.filePath(QStringLiteral("start"))
             << QStringLiteral("/usr/sbin/") + name;
    args << QStringLiteral("--tmpfs") << QStringLiteral("/opt")
         << QStringLiteral("--tmpfs") << QStringLiteral("/run")
         << QStringLiteral("--tmpfs") << QStringLiteral("/tmp")
         << QStringLiteral("--tmpfs") << QStringLiteral("/etc")
         << QStringLiteral("--ro-bind") << QStringLiteral("/etc/passwd") << QStringLiteral("/etc/passwd")
         << QStringLiteral("--ro-bind") << QStringLiteral("/etc/group") << QStringLiteral("/etc/group")
         << QStringLiteral("--") << QStringLiteral("/bin/sh") << QStringLiteral("-c") << script
         << QStringLiteral("sh") << helper << archivePath << digest << samplePath << cacheDirectory << init;
    QProcess process;
    process.start(bwrap, args);
    QVERIFY2(process.waitForFinished(120000), "Isolated non-systemd installation did not finish.");
    QVERIFY2(process.exitStatus() == QProcess::NormalExit && process.exitCode() == 0,
             process.readAllStandardError().constData());
}

void PrivilegedHelperTest::readDnscryptConfig()
{
    const QString bwrap = QStringLiteral("/usr/bin/bwrap");
    if (geteuid() != 0 || !QFileInfo(bwrap).isExecutable())
        QSKIP("Root and bubblewrap are required for this fixture.");
    if (QProcess::execute(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                                  QStringLiteral("/"), QStringLiteral("/"), QStringLiteral("--"),
                                  QStringLiteral("/bin/true")}) != 0)
        QSKIP("Bubblewrap isolation could not be established.");
    const QString helper = QDir(QCoreApplication::applicationDirPath())
                               .filePath(QStringLiteral("dns-control-helper"));
    const QString script = QStringLiteral(
        "set -e; mkdir /opt/dnscrypt-proxy; "
        "printf 'server_names = [\"private-value\"]\\n' > /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "chmod 600 /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "\"$1\" read-dnscrypt-config > /tmp/output; "
        "cmp /tmp/output /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "digest=$(sha256sum /tmp/output); digest=${digest%% *}; "
        "printf changed > /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "set +e; \"$1\" backup-dnscrypt-config \"$digest\"; code=$?; set -e; test \"$code\" -eq 65; "
        "test ! -e /opt/dnscrypt-proxy/dnscrypt-proxy.toml.control-panel.backup; "
        "cp /tmp/output /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "\"$1\" backup-dnscrypt-config \"$digest\"; "
        "cmp /tmp/output /opt/dnscrypt-proxy/dnscrypt-proxy.toml.control-panel.backup; "
        "test \"$(stat -c '%u:%a' /opt/dnscrypt-proxy/dnscrypt-proxy.toml.control-panel.backup)\" = 0:600; "
        "set +e; \"$1\" backup-dnscrypt-config \"$digest\"; code=$?; set -e; test \"$code\" -eq 81; "
        "cmp /tmp/output /opt/dnscrypt-proxy/dnscrypt-proxy.toml.control-panel.backup; "
        "rm /opt/dnscrypt-proxy/dnscrypt-proxy.toml.control-panel.backup; "
        "ln -s /tmp/output /opt/dnscrypt-proxy/dnscrypt-proxy.toml.control-panel.backup; "
        "set +e; \"$1\" backup-dnscrypt-config \"$digest\"; code=$?; set -e; test \"$code\" -eq 81; "
        "test -L /opt/dnscrypt-proxy/dnscrypt-proxy.toml.control-panel.backup; "
        "cmp /tmp/output /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "chmod 620 /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "if \"$1\" read-dnscrypt-config > /tmp/output; then exit 1; fi; test ! -s /tmp/output; "
        "chmod 600 /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "mv /opt/dnscrypt-proxy/dnscrypt-proxy.toml /tmp/original; "
        "ln -s /tmp/original /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "if \"$1\" read-dnscrypt-config > /tmp/output; then exit 1; fi; test ! -s /tmp/output; "
        "rm /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "printf '\\377' > /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "if \"$1\" read-dnscrypt-config > /tmp/output; then exit 1; fi; test ! -s /tmp/output; "
        "chmod 777 /opt/dnscrypt-proxy; "
        "if \"$1\" read-dnscrypt-config > /tmp/output; then exit 1; fi; test ! -s /tmp/output");
    QProcess process;
    process.start(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                          QStringLiteral("/"), QStringLiteral("/"),
                          QStringLiteral("--tmpfs"), QStringLiteral("/tmp"),
                          QStringLiteral("--tmpfs"), QStringLiteral("/opt"),
                          QStringLiteral("--tmpfs"), QStringLiteral("/run"),
                          QStringLiteral("--"), QStringLiteral("/bin/sh"), QStringLiteral("-c"),
                          script, QStringLiteral("sh"), helper});
    QVERIFY(process.waitForFinished(15000));
    QVERIFY2(process.exitStatus() == QProcess::NormalExit && process.exitCode() == 0,
             process.readAllStandardError().constData());
}

void PrivilegedHelperTest::prepareDnscryptConfig()
{
    const QString bwrap = QStringLiteral("/usr/bin/bwrap");
    if (geteuid() != 0 || !QFileInfo(bwrap).isExecutable())
        QSKIP("Root and bubblewrap are required for this fixture.");
    if (QProcess::execute(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                                  QStringLiteral("/"), QStringLiteral("/"), QStringLiteral("--"),
                                  QStringLiteral("/bin/true")}) != 0)
        QSKIP("Bubblewrap isolation could not be established.");
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString path = directory.filePath(QStringLiteral("reviewed.toml"));
    QFile input(path);
    QVERIFY(input.open(QIODevice::WriteOnly));
    const QByteArray contents("listen_addresses = ['127.0.0.1:5353']\n");
    QCOMPARE(input.write(contents), qint64(contents.size()));
    input.close();
    const QString digest = QString::fromLatin1(
        QCryptographicHash::hash(contents, QCryptographicHash::Sha256).toHex());
    const QString helper = QDir(QFileInfo(QCoreApplication::arguments().at(0)).absolutePath())
                               .filePath(QStringLiteral("dns-control-helper"));
    const QString script = QStringLiteral(
        "set -e; "
        "if \"$1\" prepare-dnscrypt-config /tmp/reviewed.toml "
        "0000000000000000000000000000000000000000000000000000000000000000; then exit 1; fi; "
        "test ! -e /opt/dnscrypt-proxy; "
        "\"$1\" prepare-dnscrypt-config /tmp/reviewed.toml \"$2\"; "
        "cmp /tmp/reviewed.toml /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "test \"$(stat -c '%u:%a' /opt/dnscrypt-proxy/dnscrypt-proxy.toml)\" = 0:600; "
        "if \"$1\" prepare-dnscrypt-config /tmp/reviewed.toml \"$2\"; then exit 1; fi; "
        "cmp /tmp/reviewed.toml /opt/dnscrypt-proxy/dnscrypt-proxy.toml");
    QProcess process;
    process.start(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                          QStringLiteral("/"), QStringLiteral("/"),
                          QStringLiteral("--bind"), directory.path(), QStringLiteral("/tmp"),
                          QStringLiteral("--tmpfs"), QStringLiteral("/opt"),
                          QStringLiteral("--tmpfs"), QStringLiteral("/run"),
                          QStringLiteral("--"), QStringLiteral("/bin/sh"), QStringLiteral("-c"),
                          script, QStringLiteral("sh"), helper, digest});
    QVERIFY(process.waitForFinished(15000));
    QVERIFY2(process.exitStatus() == QProcess::NormalExit && process.exitCode() == 0,
             process.readAllStandardError().constData());
}

void PrivilegedHelperTest::installCreatesMissingOpt()
{
    const QString bwrap = QStringLiteral("/usr/bin/bwrap");
    if (geteuid() != 0 || !QFileInfo(bwrap).isExecutable()
        || !QFileInfo::exists(QStringLiteral("/usr/bin/systemctl")))
        QSKIP("Root, bubblewrap, and systemctl are required.");
    if (QSysInfo::currentCpuArchitecture() != QLatin1String("x86_64"))
        QSKIP("The fixture is an x86-64 ELF executable.");
    if (QProcess::execute(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                                  QStringLiteral("/"), QStringLiteral("/"), QStringLiteral("--"),
                                  QStringLiteral("/bin/true")}) != 0)
        QSKIP("Bubblewrap isolation could not be established.");
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString archive = directory.filePath(QStringLiteral("input.tar.gz"));
    QVERIFY(TestArchive::make(archive, {{"AdGuardHome/AdGuardHome", TestArchive::elf()}}));
    QFile input(archive);
    QVERIFY(input.open(QIODevice::ReadOnly));
    const QString digest = QString::fromLatin1(
        QCryptographicHash::hash(input.readAll(), QCryptographicHash::Sha256).toHex());
    const QString helper = QDir(QCoreApplication::applicationDirPath())
                               .filePath(QStringLiteral("dns-control-helper"));
    const QString script = QStringLiteral(
        "set -e; test ! -e /opt; "
        "ln -s /tmp /opt; set +e; \"$1\" install systemd AdGuardHome /input.tar.gz \"$2\"; "
        "code=$?; set -e; test \"$code\" -eq 78; test -L /opt; rm /opt; "
        "mkdir -m 777 /opt; chmod 777 /opt; "
        "set +e; \"$1\" install systemd AdGuardHome /input.tar.gz \"$2\"; "
        "code=$?; set -e; test \"$code\" -eq 78; test ! -e /opt/AdGuardHome; rmdir /opt; "
        "\"$1\" install systemd AdGuardHome /input.tar.gz \"$2\"; "
        "test -f /opt/AdGuardHome/AdGuardHome; "
        "test \"$(stat -c '%u %a' /opt)\" = '0 755'; "
        "set +e; \"$1\" install systemd AdGuardHome /input.tar.gz \"$2\"; "
        "code=$?; set -e; test \"$code\" -eq 81");
    QStringList arguments{QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                         QStringLiteral("/"), QStringLiteral("/"),
                         QStringLiteral("--tmpfs"), QStringLiteral("/"),
                         QStringLiteral("--ro-bind"), QStringLiteral("/usr"), QStringLiteral("/usr"),
                         QStringLiteral("--symlink"), QStringLiteral("usr/lib"), QStringLiteral("/lib"),
                         QStringLiteral("--symlink"), QStringLiteral("usr/lib64"), QStringLiteral("/lib64"),
                         QStringLiteral("--symlink"), QStringLiteral("usr/bin"), QStringLiteral("/bin"),
                         QStringLiteral("--dir"), QStringLiteral("/etc/systemd/system"),
                         QStringLiteral("--dir"), QStringLiteral("/etc/init.d"),
                         QStringLiteral("--dir"), QStringLiteral("/run"),
                         QStringLiteral("--dir"), QStringLiteral("/tmp"),
                         QStringLiteral("--ro-bind"), directory.path(), directory.path(),
                         QStringLiteral("--ro-bind"), QCoreApplication::applicationDirPath(),
                         QCoreApplication::applicationDirPath(),
                         QStringLiteral("--ro-bind"), archive, QStringLiteral("/input.tar.gz"),
                         QStringLiteral("--ro-bind"), QStringLiteral("/bin/true"),
                         QStringLiteral("/usr/bin/systemctl")};
    for (const QString &libraryPath : qEnvironmentVariable("LD_LIBRARY_PATH").split(
             QLatin1Char(':'), Qt::SkipEmptyParts)) {
        if (QDir::isAbsolutePath(libraryPath) && QDir(libraryPath).exists())
            arguments << QStringLiteral("--ro-bind") << libraryPath << libraryPath;
    }
    arguments << QStringLiteral("--") << QStringLiteral("/bin/sh") << QStringLiteral("-c")
              << script << QStringLiteral("sh") << helper << digest;
    QProcess process;
    process.start(bwrap, arguments);
    QVERIFY2(process.waitForFinished(10000), "Isolated installation did not finish.");
    const QByteArray output = process.readAllStandardError();
    QVERIFY2(process.exitStatus() == QProcess::NormalExit && process.exitCode() == 0,
             output.constData());
}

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
                                        QStringLiteral("invalid"),
                                        QStringLiteral("AdGuardHome"),
                                        QStringLiteral("/definitely/missing/archive.tar.gz"),
                                        QString(64, QLatin1Char('0'))}),
             geteuid() == 0 ? 64 : 77);
    QCOMPARE(QProcess::execute(helper, {QStringLiteral("install"),
                                        QStringLiteral("systemd"),
                                        QStringLiteral("AdGuardHome"),
                                        QStringLiteral("/definitely/missing/archive.tar.gz"),
                                        QStringLiteral("invalid-digest")}),
             geteuid() == 0 ? 64 : 77);
    QCOMPARE(QProcess::execute(helper, {QStringLiteral("uninstall"),
                                        QStringLiteral("systemd"),
                                        QStringLiteral("AdGuardHome"),
                                        QStringLiteral("invalid-choice")}),
             geteuid() == 0 ? 64 : 77);
}

void PrivilegedHelperTest::authorizedPortCheck()
{
    if (geteuid() != 0)
        QSKIP("The privileged helper requires root.");
    const QString helper = QDir(QCoreApplication::applicationDirPath())
                               .filePath(QStringLiteral("dns-control-helper"));
    QCOMPARE(QProcess::execute(helper, {QStringLiteral("check-port"), QStringLiteral("localhost"),
                                        QStringLiteral("53")}), 64);
    QCOMPARE(QProcess::execute(helper, {QStringLiteral("check-port"), QStringLiteral("127.0.0.1"),
                                        QStringLiteral("0")}), 64);
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    QVERIFY(fd >= 0);
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    QVERIFY(::bind(fd, reinterpret_cast<sockaddr *>(&local), sizeof(local)) == 0);
    socklen_t size = sizeof(local);
    QVERIFY(::getsockname(fd, reinterpret_cast<sockaddr *>(&local), &size) == 0);
    QProcess process;
    process.start(helper, {QStringLiteral("check-port"), QStringLiteral("127.0.0.1"),
                           QString::number(ntohs(local.sin_port))});
    QVERIFY(process.waitForFinished(5000));
    QCOMPARE(process.exitCode(), 0);
    const auto output = process.readAllStandardOutput().split(' ');
    QCOMPARE(output.size(), 4);
    QCOMPARE(output.at(0), QByteArray("1"));
    ::close(fd);
}

void PrivilegedHelperTest::installPreflight()
{
    const QString bwrap = QStringLiteral("/usr/bin/bwrap");
    if (geteuid() != 0 || !QFileInfo(bwrap).isExecutable()
        || !QFileInfo::exists(QStringLiteral("/usr/bin/systemctl")))
        QSKIP("Root, bubblewrap, and a systemctl mount point are required.");
    if (QSysInfo::currentCpuArchitecture() != QLatin1String("x86_64"))
        QSKIP("The archive fixture is an x86-64 ELF executable.");
    if (QProcess::execute(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                                  QStringLiteral("/"), QStringLiteral("/"), QStringLiteral("--"),
                                  QStringLiteral("/bin/true")}) != 0)
        QSKIP("Bubblewrap isolation could not be established.");

    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString adguardArchive = directory.filePath(QStringLiteral("adguard.tar.gz"));
    const QString dnscryptArchive = directory.filePath(QStringLiteral("dnscrypt.tar.gz"));
    QVERIFY(TestArchive::make(adguardArchive, {{"AdGuardHome/AdGuardHome", TestArchive::elf()}}));
    QVERIFY(TestArchive::make(dnscryptArchive, {
        {"linux-x86_64/dnscrypt-proxy", TestArchive::elf()},
        {"linux-x86_64/example-dnscrypt-proxy.toml", "listen_addresses = ['127.0.0.1:5353']\n"}
    }));
    const auto digestFile = [](const QString &path) {
        QFile input(path);
        if (!input.open(QIODevice::ReadOnly))
            return QString();
        return QString::fromLatin1(
            QCryptographicHash::hash(input.readAll(), QCryptographicHash::Sha256).toHex());
    };
    const QString adguardDigest = digestFile(adguardArchive);
    const QString dnscryptDigest = digestFile(dnscryptArchive);
    QVERIFY(!adguardDigest.isEmpty() && !dnscryptDigest.isEmpty());
    const QString helper = QDir(QFileInfo(QCoreApplication::arguments().at(0)).absolutePath())
                               .filePath(QStringLiteral("dns-control-helper"));
    const auto runInstall = [&](const QString &manager, const QString &service,
                                const QString &archive, const QString &digest) {
        QProcess process;
        process.start(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--share-net"),
                             QStringLiteral("--ro-bind"),
                             QStringLiteral("/"), QStringLiteral("/"),
                             QStringLiteral("--bind"), directory.path(), QStringLiteral("/opt"),
                             QStringLiteral("--bind"), directory.path(), QStringLiteral("/tmp"),
                             QStringLiteral("--tmpfs"), QStringLiteral("/etc"),
                             QStringLiteral("--tmpfs"), QStringLiteral("/run"),
                             QStringLiteral("--dir"), QStringLiteral("/etc/systemd"),
                             QStringLiteral("--dir"), QStringLiteral("/etc/systemd/system"),
                             QStringLiteral("--ro-bind"), manager, QStringLiteral("/usr/bin/systemctl"),
                             QStringLiteral("--"), helper, QStringLiteral("install"),
                             QStringLiteral("systemd"), service, archive, digest});
        if (!process.waitForFinished(10000)) {
            process.kill();
            process.waitForFinished();
            return -1;
        }
        return process.exitStatus() == QProcess::NormalExit ? process.exitCode() : -1;
    };

    QCOMPARE(runInstall(QStringLiteral("/dev/null"), QStringLiteral("AdGuardHome"),
                        QStringLiteral("/opt/adguard.tar.gz"), adguardDigest), 69);
    QVERIFY(!QFileInfo::exists(directory.filePath(QStringLiteral("AdGuardHome"))));
    QCOMPARE(runInstall(QStringLiteral("/bin/true"), QStringLiteral("dnscrypt-proxy"),
                        QStringLiteral("/opt/dnscrypt.tar.gz"), dnscryptDigest), 80);
    QVERIFY(!QFileInfo::exists(directory.filePath(QStringLiteral("dnscrypt-proxy"))));

    const QString serviceDirectory = directory.filePath(QStringLiteral("dnscrypt-proxy"));
    QVERIFY(QDir().mkdir(serviceDirectory));
    const QString configPath = serviceDirectory + QStringLiteral("/dnscrypt-proxy.toml");
    QVERIFY(QFile::link(dnscryptArchive, configPath));
    QCOMPARE(runInstall(QStringLiteral("/bin/true"), QStringLiteral("dnscrypt-proxy"),
                        QStringLiteral("/opt/dnscrypt.tar.gz"), dnscryptDigest), 80);
    QVERIFY(QFile::remove(configPath));
    QFile config(configPath);
    QVERIFY(config.open(QIODevice::WriteOnly));
    QByteArray contents("server_names = []\n");
    QCOMPARE(config.write(contents), qint64(contents.size()));
    config.close();
    QVERIFY(config.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::WriteGroup));
    QCOMPARE(runInstall(QStringLiteral("/bin/true"), QStringLiteral("dnscrypt-proxy"),
                        QStringLiteral("/opt/dnscrypt.tar.gz"), dnscryptDigest), 80);
    QVERIFY(!QFileInfo::exists(serviceDirectory + QStringLiteral("/dnscrypt-proxy")));
    QVERIFY(config.setPermissions(QFile::ReadOwner | QFile::WriteOwner));
    QCOMPARE(runInstall(QStringLiteral("/bin/true"), QStringLiteral("dnscrypt-proxy"),
                        QStringLiteral("/opt/dnscrypt.tar.gz"), dnscryptDigest), 86);
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    QVERIFY(fd >= 0);
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    QVERIFY(::bind(fd, reinterpret_cast<sockaddr *>(&local), sizeof(local)) == 0);
    socklen_t localSize = sizeof(local);
    QVERIFY(::getsockname(fd, reinterpret_cast<sockaddr *>(&local), &localSize) == 0);
    contents = QByteArray("listen_addresses = ['127.0.0.1:")
        + QByteArray::number(ntohs(local.sin_port)) + "']\n";
    QVERIFY(config.open(QIODevice::WriteOnly | QIODevice::Truncate));
    QCOMPARE(config.write(contents), qint64(contents.size()));
    config.close();
    QCOMPARE(runInstall(QStringLiteral("/bin/true"), QStringLiteral("dnscrypt-proxy"),
                        QStringLiteral("/opt/dnscrypt.tar.gz"), dnscryptDigest), 87);
    QVERIFY(!QFileInfo::exists(serviceDirectory + QStringLiteral("/dnscrypt-proxy")));
    ::close(fd);
    QVERIFY(config.open(QIODevice::Append));
    QCOMPARE(config.write("unknown_setting = true\n"), qint64(23));
    config.close();
    QCOMPARE(runInstall(QStringLiteral("/bin/true"), QStringLiteral("dnscrypt-proxy"),
                        QStringLiteral("/opt/dnscrypt.tar.gz"), dnscryptDigest), 89);
    QVERIFY(config.open(QIODevice::WriteOnly | QIODevice::Truncate));
    QCOMPARE(config.write(contents), qint64(contents.size()));
    config.close();
    QCOMPARE(runInstall(QStringLiteral("/bin/true"), QStringLiteral("dnscrypt-proxy"),
                        QStringLiteral("/opt/dnscrypt.tar.gz"), dnscryptDigest), 91);
    QVERIFY(!QFileInfo::exists(serviceDirectory + QStringLiteral("/dnscrypt-proxy")));
    QVERIFY(!QFileInfo::exists(serviceDirectory + QStringLiteral("/.dns-control-panel-owner")));
    const QString missingSample = directory.filePath(QStringLiteral("missing-sample.tar.gz"));
    QVERIFY(TestArchive::make(missingSample, {{"linux-x86_64/dnscrypt-proxy", TestArchive::elf()}}));
    QCOMPARE(runInstall(QStringLiteral("/bin/true"), QStringLiteral("dnscrypt-proxy"),
                        QStringLiteral("/opt/missing-sample.tar.gz"), digestFile(missingSample)), 65);
    const QString duplicateSample = directory.filePath(QStringLiteral("duplicate-sample.tar.gz"));
    QVERIFY(TestArchive::make(duplicateSample, {
        {"linux-x86_64/dnscrypt-proxy", TestArchive::elf()},
        {"one/example-dnscrypt-proxy.toml", "listen_addresses = ['127.0.0.1:5353']\n"},
        {"two/example-dnscrypt-proxy.toml", "listen_addresses = ['127.0.0.1:5353']\n"}
    }));
    QCOMPARE(runInstall(QStringLiteral("/bin/true"), QStringLiteral("dnscrypt-proxy"),
                        QStringLiteral("/opt/duplicate-sample.tar.gz"), digestFile(duplicateSample)), 65);
    QVERIFY(!QFileInfo::exists(serviceDirectory + QStringLiteral("/dnscrypt-proxy")));
    QVERIFY(config.open(QIODevice::ReadOnly));
    QCOMPARE(config.readAll(), contents);
    config.close();

    QFile failingManager(directory.filePath(QStringLiteral("failing-systemctl")));
    QVERIFY(failingManager.open(QIODevice::WriteOnly));
    const QByteArray script("#!/bin/sh\n"
                            "if [ \"$1\" = daemon-reload ]; then exit 0; fi\nexit 80\n");
    QCOMPARE(failingManager.write(script), qint64(script.size()));
    failingManager.close();
    QVERIFY(failingManager.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    QCOMPARE(runInstall(failingManager.fileName(), QStringLiteral("AdGuardHome"),
                        QStringLiteral("/opt/adguard.tar.gz"), adguardDigest), 75);
    QVERIFY(QFileInfo::exists(directory.filePath(QStringLiteral("AdGuardHome/AdGuardHome"))));
}

void PrivilegedHelperTest::installCollisions()
{
    const QString bwrap = QStringLiteral("/usr/bin/bwrap");
    if (geteuid() != 0 || !QFileInfo(bwrap).isExecutable()
        || !QFileInfo::exists(QStringLiteral("/usr/bin/systemctl")))
        QSKIP("Root, bubblewrap, and a systemctl mount point are required.");
    if (QSysInfo::currentCpuArchitecture() != QLatin1String("x86_64"))
        QSKIP("The archive fixture is an x86-64 ELF executable.");
    if (QProcess::execute(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                                  QStringLiteral("/"), QStringLiteral("/"), QStringLiteral("--"),
                                  QStringLiteral("/bin/true")}) != 0)
        QSKIP("Bubblewrap isolation could not be established.");
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString archive = directory.filePath(QStringLiteral("input.tar.gz"));
    QVERIFY(TestArchive::make(archive, {{"AdGuardHome/AdGuardHome", TestArchive::elf()}}));
    QFile input(archive);
    QVERIFY(input.open(QIODevice::ReadOnly));
    const QString digest = QString::fromLatin1(
        QCryptographicHash::hash(input.readAll(), QCryptographicHash::Sha256).toHex());
    input.close();
    const QString helper = QDir(QFileInfo(QCoreApplication::arguments().at(0)).absolutePath())
                               .filePath(QStringLiteral("dns-control-helper"));
    const QString script = QStringLiteral(
        "set -e; mkdir -p /etc/systemd/system /etc/init.d /opt/AdGuardHome; "
        "check() { set +e; \"$1\" install systemd AdGuardHome /opt/input.tar.gz \"$2\"; "
        "code=$?; set -e; test \"$code\" -eq 81; }; "
        "printf old > /opt/AdGuardHome/AdGuardHome; check \"$1\" \"$2\"; "
        "test \"$(cat /opt/AdGuardHome/AdGuardHome)\" = old; "
        "rm /opt/AdGuardHome/AdGuardHome; "
        "printf backup > /opt/AdGuardHome/AdGuardHome.control-panel.backup; check \"$1\" \"$2\"; "
        "test \"$(cat /opt/AdGuardHome/AdGuardHome.control-panel.backup)\" = backup; "
        "rm /opt/AdGuardHome/AdGuardHome.control-panel.backup; "
        "printf unit > /etc/systemd/system/AdGuardHome.service; check \"$1\" \"$2\"; "
        "test \"$(cat /etc/systemd/system/AdGuardHome.service)\" = unit; "
        "rm /etc/systemd/system/AdGuardHome.service; "
        "ln -s /missing /etc/init.d/AdGuardHome; check \"$1\" \"$2\"; "
        "test -L /etc/init.d/AdGuardHome; test ! -e /opt/AdGuardHome/AdGuardHome; "
        "test ! -e /opt/AdGuardHome/conf");
    QProcess process;
    process.start(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                         QStringLiteral("/"), QStringLiteral("/"),
                         QStringLiteral("--bind"), directory.path(), QStringLiteral("/opt"),
                         QStringLiteral("--bind"), directory.path(), QStringLiteral("/tmp"),
                         QStringLiteral("--tmpfs"), QStringLiteral("/etc"),
                         QStringLiteral("--tmpfs"), QStringLiteral("/run"),
                         QStringLiteral("--ro-bind"), QStringLiteral("/bin/true"),
                         QStringLiteral("/usr/bin/systemctl"), QStringLiteral("--"),
                         QStringLiteral("/bin/sh"), QStringLiteral("-c"), script,
                         QStringLiteral("sh"), helper, digest});
    QVERIFY2(process.waitForFinished(10000), "Isolated collision check did not finish.");
    QVERIFY2(process.exitStatus() == QProcess::NormalExit && process.exitCode() == 0,
             process.readAllStandardError().constData());
}

void PrivilegedHelperTest::operationLock()
{
    const QString bwrap = QStringLiteral("/usr/bin/bwrap");
    if (geteuid() != 0 || !QFileInfo(bwrap).isExecutable()
        || !QFileInfo(QStringLiteral("/usr/bin/flock")).isExecutable()
        || !QFileInfo::exists(QStringLiteral("/usr/bin/systemctl")))
        QSKIP("Root, bubblewrap, flock, and a systemctl mount point are required.");
    if (QProcess::execute(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                                  QStringLiteral("/"), QStringLiteral("/"), QStringLiteral("--"),
                                  QStringLiteral("/bin/true")}) != 0)
        QSKIP("Bubblewrap isolation could not be established.");
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    QFile manager(directory.filePath(QStringLiteral("systemctl")));
    QVERIFY(manager.open(QIODevice::WriteOnly));
    const QByteArray managerScript("#!/bin/sh\n"
                                   "if [ -f /etc/nested-test ]; then\n"
                                   "  helper=$(cat /etc/helper)\n"
                                   "  \"$helper\" systemd restart dnscrypt-proxy\n"
                                   "  printf '%s' \"$?\" > /etc/nested-code\n"
                                   "fi\n"
                                   "printf called > /etc/called\nexit 0\n");
    QCOMPARE(manager.write(managerScript), qint64(managerScript.size()));
    manager.close();
    QVERIFY(manager.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    const QString helper = QDir(QFileInfo(QCoreApplication::arguments().at(0)).absolutePath())
                               .filePath(QStringLiteral("dns-control-helper"));
    const QString script = QStringLiteral(
        "set -e; touch /run/dns-control-panel.lock; chmod 600 /run/dns-control-panel.lock; "
        "/usr/bin/flock -x /run/dns-control-panel.lock /bin/sh -c '"
        "set -e; set +e; \"$1\" systemd start AdGuardHome; code=$?; set -e; test \"$code\" -eq 84; "
        "set +e; \"$1\" uninstall systemd AdGuardHome keep-config; code=$?; set -e; test \"$code\" -eq 84; "
        "set +e; \"$1\" install systemd AdGuardHome /missing "
        "0000000000000000000000000000000000000000000000000000000000000000; "
        "code=$?; set -e; test \"$code\" -eq 84; test ! -e /etc/called' sh \"$1\"; "
        "printf '%s' \"$1\" > /etc/helper; touch /etc/nested-test; "
        "\"$1\" systemd start AdGuardHome; test -e /etc/called; "
        "test \"$(cat /etc/nested-code)\" -eq 84; rm /etc/called /etc/nested-test; "
        "chmod 666 /run/dns-control-panel.lock; "
        "set +e; \"$1\" systemd start AdGuardHome; code=$?; set -e; "
        "test \"$code\" -eq 85; test ! -e /etc/called; "
        "rm /run/dns-control-panel.lock; printf safe > /run/other; "
        "ln -s /run/other /run/dns-control-panel.lock; "
        "set +e; \"$1\" systemd start AdGuardHome; code=$?; set -e; "
        "test \"$code\" -eq 85; test \"$(cat /run/other)\" = safe; test ! -e /etc/called; "
        "rm /run/dns-control-panel.lock; chmod 600 /run/other; "
        "ln /run/other /run/dns-control-panel.lock; "
        "set +e; \"$1\" systemd start AdGuardHome; code=$?; set -e; "
        "test \"$code\" -eq 85; test \"$(cat /run/other)\" = safe; test ! -e /etc/called; "
        "rm /run/dns-control-panel.lock; chmod 777 /run; "
        "set +e; \"$1\" systemd start AdGuardHome; code=$?; set -e; "
        "test \"$code\" -eq 85; test ! -e /run/dns-control-panel.lock; test ! -e /etc/called");
    QProcess process;
    process.start(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                         QStringLiteral("/"), QStringLiteral("/"),
                         QStringLiteral("--tmpfs"), QStringLiteral("/run"),
                         QStringLiteral("--tmpfs"), QStringLiteral("/etc"),
                         QStringLiteral("--ro-bind"), manager.fileName(), QStringLiteral("/usr/bin/systemctl"),
                         QStringLiteral("--"), QStringLiteral("/bin/sh"), QStringLiteral("-c"),
                         script, QStringLiteral("sh"), helper});
    QVERIFY2(process.waitForFinished(10000), "Isolated lock check did not finish.");
    QVERIFY2(process.exitStatus() == QProcess::NormalExit && process.exitCode() == 0,
             process.readAllStandardError().constData());
}

void PrivilegedHelperTest::ownedUninstall()
{
    const QString bwrap = QStringLiteral("/usr/bin/bwrap");
    if (geteuid() != 0 || !QFileInfo(bwrap).isExecutable()
        || !QFileInfo::exists(QStringLiteral("/usr/bin/systemctl")))
        QSKIP("Root, bubblewrap, and a systemctl mount point are required.");
    if (QSysInfo::currentCpuArchitecture() != QLatin1String("x86_64"))
        QSKIP("The archive fixture is an x86-64 ELF executable.");
    if (QProcess::execute(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                                  QStringLiteral("/"), QStringLiteral("/"), QStringLiteral("--"),
                                  QStringLiteral("/bin/true")}) != 0)
        QSKIP("Bubblewrap isolation could not be established.");
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString adguard = directory.filePath(QStringLiteral("adguard.tar.gz"));
    const QString dnscrypt = directory.filePath(QStringLiteral("dnscrypt.tar.gz"));
    QVERIFY(TestArchive::make(adguard, {{"AdGuardHome/AdGuardHome", TestArchive::elf()}}));
    QVERIFY(TestArchive::make(dnscrypt, {
        {"linux-x86_64/dnscrypt-proxy", TestArchive::elf()},
        {"linux-x86_64/example-dnscrypt-proxy.toml", "listen_addresses = ['127.0.0.1:5353']\n"}
    }));
    const auto digestFile = [](const QString &path) {
        QFile input(path);
        if (!input.open(QIODevice::ReadOnly))
            return QString();
        return QString::fromLatin1(
            QCryptographicHash::hash(input.readAll(), QCryptographicHash::Sha256).toHex());
    };
    const QString adguardDigest = digestFile(adguard);
    const QString dnscryptDigest = digestFile(dnscrypt);
    QVERIFY(!adguardDigest.isEmpty() && !dnscryptDigest.isEmpty());
    QFile manager(directory.filePath(QStringLiteral("manager")));
    QVERIFY(manager.open(QIODevice::WriteOnly));
    const QByteArray managerScript("#!/bin/sh\n"
                                   "printf '%s\\n' \"$1\" >> /etc/manager.log\n"
                                   "if [ \"$1\" = stop ] && [ -f /etc/fail-stop ]; then exit 1; fi\n"
                                   "if [ \"$1\" = enable ] && [ -f /etc/sabotage-record ]; then "
                                   "printf invalid > /opt/AdGuardHome/.dns-control-panel-owner; fi\n"
                                   "exit 0\n");
    QCOMPARE(manager.write(managerScript), qint64(managerScript.size()));
    manager.close();
    QVERIFY(manager.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    const QString helper = QDir(QFileInfo(QCoreApplication::arguments().at(0)).absolutePath())
                               .filePath(QStringLiteral("dns-control-helper"));
    const QString script = QStringLiteral(
        "set -e; mkdir -p /etc/systemd/system /etc/init.d /opt/dnscrypt-proxy; "
        "printf \"listen_addresses = ['127.0.0.1:5353']\\n\" > /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "\"$1\" install systemd AdGuardHome /tmp/adguard.tar.gz \"$2\"; "
        "test -f /opt/AdGuardHome/.dns-control-panel-owner; "
        "cp /opt/AdGuardHome/AdGuardHome /tmp/saved-exec; "
        "cp /etc/systemd/system/AdGuardHome.service /tmp/saved-unit; "
        "cp /opt/AdGuardHome/.dns-control-panel-owner /tmp/saved-owner; "
        "printf kept > /opt/AdGuardHome/conf/keep; "
        "printf backup > /opt/AdGuardHome/AdGuardHome.control-panel.backup; "
        ": > /etc/manager.log; "
        "check() { set +e; \"$1\" uninstall \"$2\" AdGuardHome delete-config; "
        "code=$?; set -e; test \"$code\" -eq 82; test ! -s /etc/manager.log; }; "
        "printf tamper >> /opt/AdGuardHome/AdGuardHome; check \"$1\" systemd; "
        "cp /tmp/saved-exec /opt/AdGuardHome/AdGuardHome; "
        "printf tamper >> /etc/systemd/system/AdGuardHome.service; check \"$1\" systemd; "
        "cp /tmp/saved-unit /etc/systemd/system/AdGuardHome.service; "
        "chmod g+w /opt/AdGuardHome/.dns-control-panel-owner; check \"$1\" systemd; "
        "chmod g-w /opt/AdGuardHome/.dns-control-panel-owner; "
        "printf invalid > /opt/AdGuardHome/.dns-control-panel-owner; check \"$1\" systemd; "
        "cp /tmp/saved-owner /opt/AdGuardHome/.dns-control-panel-owner; "
        "check \"$1\" sysvinit; "
        "touch /etc/fail-stop; set +e; \"$1\" uninstall systemd AdGuardHome keep-config; "
        "code=$?; set -e; test \"$code\" -eq 75; rm /etc/fail-stop; "
        "test -f /opt/AdGuardHome/AdGuardHome; test -f /opt/AdGuardHome/.dns-control-panel-owner; "
        "\"$1\" uninstall systemd AdGuardHome keep-config; "
        "test ! -e /opt/AdGuardHome/AdGuardHome; test ! -e /etc/systemd/system/AdGuardHome.service; "
        "test ! -e /opt/AdGuardHome/.dns-control-panel-owner; test -f /opt/AdGuardHome/conf/keep; "
        "test \"$(cat /opt/AdGuardHome/AdGuardHome.control-panel.backup)\" = backup; "
        "printf executable > /opt/dnscrypt-proxy/dnscrypt-proxy; "
        "printf unit > /etc/systemd/system/dnscrypt-proxy.service; "
        "exehash=$(sha256sum /opt/dnscrypt-proxy/dnscrypt-proxy); exehash=${exehash%% *}; "
        "unithash=$(sha256sum /etc/systemd/system/dnscrypt-proxy.service); unithash=${unithash%% *}; "
        "printf 'dns-control-panel-v1\\nsystemd\\ndnscrypt-proxy\\n%s\\n%s\\n' \"$exehash\" \"$unithash\" "
        "> /opt/dnscrypt-proxy/.dns-control-panel-owner; chmod 600 /opt/dnscrypt-proxy/.dns-control-panel-owner; "
        "\"$1\" uninstall systemd dnscrypt-proxy delete-config; "
        "test ! -e /opt/dnscrypt-proxy/dnscrypt-proxy; "
        "test ! -e /opt/dnscrypt-proxy/dnscrypt-proxy.toml; "
        "test ! -e /opt/dnscrypt-proxy/.dns-control-panel-owner; "
        "printf \"listen_addresses = ['127.0.0.1:5353']\\n\" > /opt/dnscrypt-proxy/dnscrypt-proxy.toml; : > /etc/manager.log; "
        "set +e; \"$1\" install systemd dnscrypt-proxy /tmp/dnscrypt.tar.gz \"$3\"; "
        "code=$?; set -e; test \"$code\" -eq 91; "
        "test ! -s /etc/manager.log; "
        "test ! -e /opt/dnscrypt-proxy/dnscrypt-proxy; "
        "test ! -e /etc/systemd/system/dnscrypt-proxy.service; "
        "rm /opt/AdGuardHome/AdGuardHome.control-panel.backup; "
        "touch /etc/sabotage-record; set +e; \"$1\" install systemd AdGuardHome /tmp/adguard.tar.gz \"$2\"; "
        "code=$?; set -e; test \"$code\" -eq 83; "
        ": > /etc/manager.log; set +e; \"$1\" uninstall systemd AdGuardHome keep-config; "
        "code=$?; set -e; test \"$code\" -eq 82; test ! -s /etc/manager.log; "
        "test -f /opt/AdGuardHome/AdGuardHome; test -f /etc/systemd/system/AdGuardHome.service");
    QProcess process;
    process.start(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                         QStringLiteral("/"), QStringLiteral("/"),
                         QStringLiteral("--bind"), directory.path(), QStringLiteral("/tmp"),
                         QStringLiteral("--tmpfs"), QStringLiteral("/opt"),
                         QStringLiteral("--tmpfs"), QStringLiteral("/etc"),
                         QStringLiteral("--tmpfs"), QStringLiteral("/run"),
                         QStringLiteral("--ro-bind"), manager.fileName(), QStringLiteral("/usr/bin/systemctl"),
                         QStringLiteral("--"), QStringLiteral("/bin/sh"), QStringLiteral("-c"), script,
                         QStringLiteral("sh"), helper, adguardDigest, dnscryptDigest});
    QVERIFY2(process.waitForFinished(15000), "Isolated ownership check did not finish.");
    QVERIFY2(process.exitStatus() == QProcess::NormalExit && process.exitCode() == 0,
             process.readAllStandardError().constData());
}

void PrivilegedHelperTest::ownedUninstallNonSystemd()
{
    const QString bwrap = QStringLiteral("/usr/bin/bwrap");
    if (geteuid() != 0 || !QFileInfo(bwrap).isExecutable()
        || QFileInfo(QStringLiteral("/sbin")).canonicalFilePath() != QLatin1String("/usr/sbin"))
        QSKIP("Root, bubblewrap, and merged /sbin are required for this fixture.");
    if (QSysInfo::currentCpuArchitecture() != QLatin1String("x86_64"))
        QSKIP("The archive fixture is an x86-64 ELF executable.");
    if (QProcess::execute(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                                  QStringLiteral("/"), QStringLiteral("/"), QStringLiteral("--"),
                                  QStringLiteral("/bin/true")}) != 0)
        QSKIP("Bubblewrap isolation could not be established.");
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString archive = directory.filePath(QStringLiteral("input.tar.gz"));
    QVERIFY(TestArchive::make(archive, {{"AdGuardHome/AdGuardHome", TestArchive::elf()}}));
    QFile input(archive);
    QVERIFY(input.open(QIODevice::ReadOnly));
    const QString digest = QString::fromLatin1(
        QCryptographicHash::hash(input.readAll(), QCryptographicHash::Sha256).toHex());
    input.close();
    QFile update(directory.filePath(QStringLiteral("update")));
    QVERIFY(update.open(QIODevice::WriteOnly));
    const QByteArray updateScript("#!/bin/sh\nprintf '%s\\n' \"$@\" > /etc/update-args\nexit 0\n");
    QCOMPARE(update.write(updateScript), qint64(updateScript.size()));
    update.close();
    QVERIFY(update.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    const QString helper = QDir(QFileInfo(QCoreApplication::arguments().at(0)).absolutePath())
                               .filePath(QStringLiteral("dns-control-helper"));
    QFile daemon(directory.filePath(QStringLiteral("daemon")));
    QVERIFY(daemon.open(QIODevice::WriteOnly));
    // Like the real tool, exit 1 when there is nothing to start or stop.
    const QByteArray daemonScript(
        "#!/bin/sh\n"
        "if [ -e /etc/running ]; then case \"$1\" in --start) exit 1;; esac; exit 0; fi\n"
        "case \"$1\" in --status) exit 3;; --stop) exit 1;; esac\n"
        "exit 0\n");
    QCOMPARE(daemon.write(daemonScript), qint64(daemonScript.size()));
    daemon.close();
    QVERIFY(daemon.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    const QString script = QStringLiteral(
        "set -e; mkdir -p /etc/init.d; "
        "\"$1\" install \"$2\" AdGuardHome /tmp/input.tar.gz \"$3\"; "
        "if [ \"$2\" = sysvinit ]; then "
        "grep -q -- '--logfile /var/log/AdGuardHome.log' /etc/init.d/AdGuardHome; "
        "\"$1\" sysvinit stop AdGuardHome; : > /etc/running; "
        "\"$1\" sysvinit start AdGuardHome; "
        "if \"$1\" sysvinit stop missing; then exit 1; fi; rm /etc/running; "
        "printf entry > /var/log/AdGuardHome.log; chmod 600 /var/log/AdGuardHome.log; "
        "test \"$(\"$1\" read-log AdGuardHome)\" = entry; "
        "ln -sf /etc/update-args /var/log/dnscrypt-proxy.log; "
        "if \"$1\" read-log dnscrypt-proxy; then exit 1; fi; "
        "if \"$1\" read-log ../../etc/shadow; then exit 1; fi; fi; "
        "printf kept > /opt/AdGuardHome/conf/keep; "
        "\"$1\" uninstall \"$2\" AdGuardHome keep-config; "
        "test ! -e /opt/AdGuardHome/AdGuardHome; test ! -e /etc/init.d/AdGuardHome; "
        "test ! -e /opt/AdGuardHome/.dns-control-panel-owner; test -f /opt/AdGuardHome/conf/keep; "
        "if [ \"$2\" = sysvinit ]; then "
        "test \"$(cat /etc/update-args)\" = \"$(printf '%s\\n' '-f' 'AdGuardHome' 'remove')\"; "
        "else test \"$(cat /etc/update-args)\" = \"$(printf '%s\\n' delete 'AdGuardHome' default)\"; fi");
    for (const QString &init : {QStringLiteral("sysvinit"), QStringLiteral("openrc")}) {
        QProcess process;
        process.start(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                             QStringLiteral("/"), QStringLiteral("/"),
                             QStringLiteral("--bind"), directory.path(), QStringLiteral("/tmp"),
                             QStringLiteral("--tmpfs"), QStringLiteral("/opt"),
                             QStringLiteral("--tmpfs"), QStringLiteral("/etc"),
                             QStringLiteral("--tmpfs"), QStringLiteral("/run"),
                             QStringLiteral("--tmpfs"), QStringLiteral("/usr/sbin"),
                             QStringLiteral("--tmpfs"), QStringLiteral("/var/log"),
                             QStringLiteral("--dev"), QStringLiteral("/dev"),
                             QStringLiteral("--ro-bind"), daemon.fileName(),
                             QStringLiteral("/usr/sbin/start-stop-daemon"),
                             QStringLiteral("--ro-bind"), QStringLiteral("/bin/true"),
                             QStringLiteral("/usr/sbin/rc-service"),
                             QStringLiteral("--ro-bind"), QStringLiteral("/bin/true"),
                             QStringLiteral("/usr/sbin/openrc-run"),
                             QStringLiteral("--ro-bind"), update.fileName(),
                             QStringLiteral("/usr/sbin/update-rc.d"),
                             QStringLiteral("--ro-bind"), update.fileName(),
                             QStringLiteral("/usr/sbin/rc-update"),
                             QStringLiteral("--"), QStringLiteral("/bin/sh"), QStringLiteral("-c"),
                             script, QStringLiteral("sh"), helper, init, digest});
        QVERIFY2(process.waitForFinished(15000), "Isolated init-system ownership check did not finish.");
        QVERIFY2(process.exitStatus() == QProcess::NormalExit && process.exitCode() == 0,
                 process.readAllStandardError().constData());
    }
}

void PrivilegedHelperTest::archiveSnapshot()
{
    const QString bwrap = QStringLiteral("/usr/bin/bwrap");
    if (geteuid() != 0 || !QFileInfo(bwrap).isExecutable()
        || !QFileInfo::exists(QStringLiteral("/usr/bin/systemctl")))
        QSKIP("Root, bubblewrap, and a systemctl mount point are required.");
    if (QSysInfo::currentCpuArchitecture() != QLatin1String("x86_64"))
        QSKIP("The archive fixture is an x86-64 ELF executable.");
    if (QProcess::execute(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                                  QStringLiteral("/"), QStringLiteral("/"), QStringLiteral("--"),
                                  QStringLiteral("/bin/true")}) != 0)
        QSKIP("Bubblewrap isolation could not be established.");

    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString archive = directory.filePath(QStringLiteral("input.tar.gz"));
    const QByteArray executable = TestArchive::elf();
    QVERIFY(TestArchive::make(archive, {{"AdGuardHome/AdGuardHome", executable}}));
    QFile file(archive);
    const QString helper = QDir(QFileInfo(QCoreApplication::arguments().at(0)).absolutePath())
                               .filePath(QStringLiteral("dns-control-helper"));
    const auto runInstall = [&](const QString &expected) {
        QProcess process;
        process.start(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                             QStringLiteral("/"), QStringLiteral("/"),
                             QStringLiteral("--bind"), directory.path(), QStringLiteral("/opt"),
                             QStringLiteral("--bind"), directory.path(), QStringLiteral("/tmp"),
                             QStringLiteral("--tmpfs"), QStringLiteral("/etc"),
                             QStringLiteral("--tmpfs"), QStringLiteral("/run"),
                             QStringLiteral("--dir"), QStringLiteral("/etc/systemd"),
                             QStringLiteral("--dir"), QStringLiteral("/etc/systemd/system"),
                             QStringLiteral("--ro-bind"), QStringLiteral("/bin/true"),
                             QStringLiteral("/usr/bin/systemctl"), QStringLiteral("--"), helper,
                             QStringLiteral("install"), QStringLiteral("systemd"),
                             QStringLiteral("AdGuardHome"), QStringLiteral("/opt/input.tar.gz"),
                             expected});
        if (!process.waitForFinished(10000)) {
            process.kill();
            process.waitForFinished();
            return -1;
        }
        return process.exitStatus() == QProcess::NormalExit ? process.exitCode() : -1;
    };
    QCOMPARE(runInstall(QString(64, QLatin1Char('0'))), 65);
    QVERIFY(!QFileInfo::exists(directory.filePath(QStringLiteral("AdGuardHome"))));
    QByteArray wrongCpu = executable;
    wrongCpu[18] = static_cast<char>(183);
    QVERIFY(TestArchive::make(archive, {{"AdGuardHome/AdGuardHome", wrongCpu}}));
    QVERIFY(file.open(QIODevice::ReadOnly));
    const QString wrongDigest = QString::fromLatin1(
        QCryptographicHash::hash(file.readAll(), QCryptographicHash::Sha256).toHex());
    file.close();
    QCOMPARE(runInstall(wrongDigest), 65);
    QVERIFY(!QFileInfo::exists(directory.filePath(QStringLiteral("AdGuardHome"))));
    QVERIFY(TestArchive::make(archive, {{"AdGuardHome/AdGuardHome", executable}}));
    QVERIFY(file.open(QIODevice::ReadOnly));
    const QString restoredDigest = QString::fromLatin1(
        QCryptographicHash::hash(file.readAll(), QCryptographicHash::Sha256).toHex());
    file.close();
    const QString serviceDirectory = directory.filePath(QStringLiteral("AdGuardHome"));
    QVERIFY(QDir().mkdir(serviceDirectory));
    QVERIFY(QFile::setPermissions(serviceDirectory, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner
                                                    | QFile::WriteGroup | QFile::ExeGroup));
    QCOMPARE(runInstall(restoredDigest), 78);
    QVERIFY(!QFileInfo::exists(serviceDirectory + QStringLiteral("/AdGuardHome")));
    QVERIFY(QDir().rmdir(serviceDirectory));
    QCOMPARE(runInstall(restoredDigest), 0);
    QFile installed(directory.filePath(QStringLiteral("AdGuardHome/AdGuardHome")));
    QVERIFY(installed.open(QIODevice::ReadOnly));
    QCOMPARE(installed.readAll(), executable);
    installed.close();
    QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Append));
    QCOMPARE(file.write("changed"), qint64(7));
    file.close();
    QCOMPARE(runInstall(restoredDigest), 65);
    QVERIFY(installed.open(QIODevice::ReadOnly));
    QCOMPARE(installed.readAll(), executable);
}

void PrivilegedHelperTest::nonSystemdPrerequisites()
{
    const QString bwrap = QStringLiteral("/usr/bin/bwrap");
    if (geteuid() != 0 || !QFileInfo(bwrap).isExecutable()
        || QFileInfo(QStringLiteral("/sbin")).canonicalFilePath() != QLatin1String("/usr/sbin"))
        QSKIP("Root, bubblewrap, and merged /sbin are required for this fixture.");
    if (QSysInfo::currentCpuArchitecture() != QLatin1String("x86_64"))
        QSKIP("The archive fixture is an x86-64 ELF executable.");
    if (QProcess::execute(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                                  QStringLiteral("/"), QStringLiteral("/"), QStringLiteral("--"),
                                  QStringLiteral("/bin/true")}) != 0)
        QSKIP("Bubblewrap isolation could not be established.");

    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString archive = directory.filePath(QStringLiteral("input.tar.gz"));
    QVERIFY(TestArchive::make(archive, {{"AdGuardHome/AdGuardHome", TestArchive::elf()}}));
    QFile input(archive);
    QVERIFY(input.open(QIODevice::ReadOnly));
    const QString digest = QString::fromLatin1(
        QCryptographicHash::hash(input.readAll(), QCryptographicHash::Sha256).toHex());
    input.close();
    const QString helper = QDir(QFileInfo(QCoreApplication::arguments().at(0)).absolutePath())
                               .filePath(QStringLiteral("dns-control-helper"));
    const auto runInstall = [&](const QString &init, bool withTools) {
        QStringList args{QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                         QStringLiteral("/"), QStringLiteral("/"),
                         QStringLiteral("--bind"), directory.path(), QStringLiteral("/opt"),
                         QStringLiteral("--bind"), directory.path(), QStringLiteral("/tmp"),
                         QStringLiteral("--tmpfs"), QStringLiteral("/etc"),
                         QStringLiteral("--dir"), QStringLiteral("/etc/init.d"),
                         QStringLiteral("--tmpfs"), QStringLiteral("/run"),
                         QStringLiteral("--tmpfs"), QStringLiteral("/usr/sbin")};
        if (withTools) {
            const QStringList tools = init == QLatin1String("sysvinit")
                ? QStringList{QStringLiteral("start-stop-daemon"), QStringLiteral("update-rc.d")}
                : QStringList{QStringLiteral("rc-service"), QStringLiteral("rc-update"),
                              QStringLiteral("openrc-run")};
            for (const QString &tool : tools)
                args << QStringLiteral("--ro-bind") << QStringLiteral("/bin/true")
                     << QStringLiteral("/usr/sbin/") + tool;
        }
        args << QStringLiteral("--") << helper << QStringLiteral("install") << init
             << QStringLiteral("AdGuardHome") << QStringLiteral("/opt/input.tar.gz") << digest;
        QProcess process;
        process.start(bwrap, args);
        if (!process.waitForFinished(10000)) {
            process.kill();
            process.waitForFinished();
            return -1;
        }
        return process.exitStatus() == QProcess::NormalExit ? process.exitCode() : -1;
    };
    QCOMPARE(runInstall(QStringLiteral("sysvinit"), false), 69);
    QCOMPARE(runInstall(QStringLiteral("openrc"), false), 69);
    QVERIFY(!QFileInfo::exists(directory.filePath(QStringLiteral("AdGuardHome"))));
    QCOMPARE(runInstall(QStringLiteral("sysvinit"), true), 0);
    QVERIFY(QFile::remove(directory.filePath(QStringLiteral("AdGuardHome/AdGuardHome"))));
    QVERIFY(QFile::remove(directory.filePath(QStringLiteral("AdGuardHome/.dns-control-panel-owner"))));
    QCOMPARE(runInstall(QStringLiteral("openrc"), true), 0);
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
        "test \"$code\" -eq 82; "
        "test \"$(cat /etc/systemd/system/AdGuardHome.service)\" = unit; "
        "test \"$(cat /opt/AdGuardHome/AdGuardHome)\" = executable; "
        "set +e; \"$1\" uninstall sysvinit AdGuardHome keep-config; code=$?; set -e; "
        "test \"$code\" -eq 82; test -f /etc/init.d/AdGuardHome; "
        "test \"$(cat /opt/AdGuardHome/AdGuardHome)\" = executable");
    QProcess process;
    process.start(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                         QStringLiteral("/"), QStringLiteral("/"),
                         QStringLiteral("--tmpfs"), QStringLiteral("/opt"),
                         QStringLiteral("--tmpfs"), QStringLiteral("/etc"),
                         QStringLiteral("--tmpfs"), QStringLiteral("/run"),
                         QStringLiteral("--ro-bind"), QStringLiteral("/bin/false"),
                         QStringLiteral("/usr/bin/systemctl"), QStringLiteral("--"),
                         QStringLiteral("/bin/sh"), QStringLiteral("-c"), script,
                         QStringLiteral("sh"), helper});
    QVERIFY2(process.waitForFinished(10000), "Isolated uninstall check did not finish.");
    QVERIFY2(process.exitStatus() == QProcess::NormalExit && process.exitCode() == 0,
             process.readAllStandardError().constData());
}

void PrivilegedHelperTest::uninstallFailuresPreserveRemainingFiles()
{
    const QString bwrap = QStringLiteral("/usr/bin/bwrap");
    if (geteuid() != 0 || !QFileInfo(bwrap).isExecutable()
        || !QFileInfo::exists(QStringLiteral("/usr/bin/systemctl"))
        || !QFileInfo::exists(QStringLiteral("/usr/sbin/update-rc.d")))
        QSKIP("Root, bubblewrap, and service-manager mount points are required.");
    if (QProcess::execute(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                                  QStringLiteral("/"), QStringLiteral("/"), QStringLiteral("--"),
                                  QStringLiteral("/bin/true")}) != 0)
        QSKIP("Bubblewrap isolation could not be established.");
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    QFile manager(directory.filePath(QStringLiteral("systemctl")));
    QVERIFY(manager.open(QIODevice::WriteOnly));
    const QByteArray managerScript("#!/bin/sh\n"
                                   "touch /etc/systemctl-called\n"
                                   "if [ \"$1\" = daemon-reload ] && [ -f /etc/fail-reload ]; "
                                   "then exit 1; fi\nexit 0\n");
    QCOMPARE(manager.write(managerScript), qint64(managerScript.size()));
    manager.close();
    QVERIFY(manager.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    QFile updateManager(directory.filePath(QStringLiteral("update-rc.d")));
    QVERIFY(updateManager.open(QIODevice::WriteOnly));
    const QByteArray updateScript("#!/bin/sh\nprintf '%s\\n' \"$@\" > /etc/update-args\n"
                                  "if [ -f /etc/fail-update ]; then exit 1; fi\nexit 0\n");
    QCOMPARE(updateManager.write(updateScript), qint64(updateScript.size()));
    updateManager.close();
    QVERIFY(updateManager.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    const QString helper = QDir(QFileInfo(QCoreApplication::arguments().at(0)).absolutePath())
                               .filePath(QStringLiteral("dns-control-helper"));
    const QString script = QStringLiteral(
        "set -e; mkdir -p /etc/systemd/system /etc/init.d /opt/other/conf; "
        "printf config > /opt/other/conf/keep; printf executable > /opt/other/AdGuardHome; "
        "ln -s other /opt/AdGuardHome; "
        "set +e; \"$1\" uninstall systemd AdGuardHome delete-config; code=$?; set -e; "
        "test \"$code\" -eq 78; test ! -e /etc/systemctl-called; "
        "test -f /opt/other/AdGuardHome; test -f /opt/other/conf/keep; "
        "rm /opt/AdGuardHome; mv /opt/other /opt/AdGuardHome; "
        "chmod g+w /opt/AdGuardHome; "
        "set +e; \"$1\" uninstall systemd AdGuardHome delete-config; code=$?; set -e; "
        "test \"$code\" -eq 78; test ! -e /etc/systemctl-called; "
        "test -f /opt/AdGuardHome/AdGuardHome; test -f /opt/AdGuardHome/conf/keep; "
        "chmod g-w /opt/AdGuardHome; "
        "set +e; \"$1\" uninstall systemd AdGuardHome delete-config; code=$?; set -e; "
        "test \"$code\" -eq 82; test ! -e /etc/systemctl-called; "
        "test -f /opt/AdGuardHome/AdGuardHome; test -f /opt/AdGuardHome/conf/keep; "
        "printf unit > /etc/systemd/system/AdGuardHome.service; "
        "set +e; \"$1\" uninstall systemd AdGuardHome delete-config; code=$?; set -e; "
        "test \"$code\" -eq 82; test ! -e /etc/systemctl-called; "
        "printf invalid > /opt/AdGuardHome/.dns-control-panel-owner; "
        "set +e; \"$1\" uninstall systemd AdGuardHome delete-config; code=$?; set -e; "
        "test \"$code\" -eq 82; test ! -e /etc/systemctl-called; "
        "rm /opt/AdGuardHome/.dns-control-panel-owner; "
        "ln -s /etc/systemd/system/AdGuardHome.service /opt/AdGuardHome/.dns-control-panel-owner; "
        "set +e; \"$1\" uninstall systemd AdGuardHome delete-config; code=$?; set -e; "
        "test \"$code\" -eq 82; test ! -e /etc/systemctl-called; "
        "test -f /opt/AdGuardHome/AdGuardHome; test -f /opt/AdGuardHome/conf/keep; "
        "test -f /etc/systemd/system/AdGuardHome.service");
    QProcess process;
    process.start(bwrap, {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"),
                         QStringLiteral("/"), QStringLiteral("/"),
                         QStringLiteral("--tmpfs"), QStringLiteral("/opt"),
                         QStringLiteral("--tmpfs"), QStringLiteral("/etc"),
                         QStringLiteral("--tmpfs"), QStringLiteral("/run"),
                         QStringLiteral("--ro-bind"), manager.fileName(), QStringLiteral("/usr/bin/systemctl"),
                         QStringLiteral("--ro-bind"), updateManager.fileName(),
                         QStringLiteral("/usr/sbin/update-rc.d"), QStringLiteral("--"),
                         QStringLiteral("/bin/sh"), QStringLiteral("-c"), script,
                         QStringLiteral("sh"), helper});
    QVERIFY2(process.waitForFinished(10000), "Isolated uninstall check did not finish.");
    QVERIFY2(process.exitStatus() == QProcess::NormalExit && process.exitCode() == 0,
             process.readAllStandardError().constData());
}

QTEST_MAIN(PrivilegedHelperTest)
#include "privilegedhelper_test.moc"
