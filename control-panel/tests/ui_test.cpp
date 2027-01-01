#include "mainwindow.h"
#include "archivecard.h"
#include "archivefixture.h"
#include "configcheckcard.h"
#include "configdraftdialog.h"
#include "integrationcard.h"
#include "portcheckcard.h"
#include "releasecard.h"
#include "servicecard.h"
#include "versioncard.h"

#include <QAbstractButton>
#include <QApplication>
#include <QComboBox>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QSettings>
#include <QSpinBox>
#include <QTcpServer>
#include <QTcpSocket>
#include <QUdpSocket>
#include <QTemporaryDir>
#include <QUdpSocket>
#include <QTextDocument>
#include <QTimer>
#include <QtTest>

#include <memory>

class UiTest : public QObject
{
    Q_OBJECT

private slots:
    void preview();
    void openRcStatus();
    void sysvStatus();
    void serviceConfirmation();
    void adGuardConnection();
    void archiveInspection();
    void adguardSignedArchive();
    void portChecks();
    void releaseChecks();
    void localVersionChecks();
    void configurationPathKeyboardFocus();
    void configurationDraftSave();
    void configurationDraftDiscard();
    void integrationHealth();
    void isolatedConfigCheck();
};

void UiTest::preview()
{
    QTemporaryDir settingsDir;
    QVERIFY(settingsDir.isValid());
    QCoreApplication::setOrganizationName(QStringLiteral("ControlPanelTest"));
    QCoreApplication::setApplicationName(QStringLiteral("ControlPanelTest"));
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settingsDir.path());

    MainWindow window;
    window.show();
    const auto cards = window.findChildren<ServiceCard *>();
    QCOMPARE(cards.size(), 2);
    for (const auto *card : cards) {
        const auto *label = card->findChild<QLabel *>();
        QVERIFY(label);
        QTRY_VERIFY_WITH_TIMEOUT(label->text() != QStringLiteral("Checking…"), 7000);
    }

    QLineEdit *address = nullptr;
    for (auto *edit : window.findChildren<QLineEdit *>()) {
        if (edit->accessibleName() == QStringLiteral("AdGuard Home interface address"))
            address = edit;
    }
    QVERIFY(address);
    QCOMPARE(address->text(), QStringLiteral("http://127.0.0.1:3000"));
    QComboBox *appearance = nullptr;
    for (auto *combo : window.findChildren<QComboBox *>()) {
        if (combo->accessibleName() == QStringLiteral("Appearance"))
            appearance = combo;
    }
    QVERIFY(appearance);
    appearance->setCurrentIndex(2);
    QCOMPARE(QSettings().value(QStringLiteral("appearance")).toInt(), 2);
    appearance->setCurrentIndex(0);
}

void UiTest::openRcStatus()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString path = directory.filePath(QStringLiteral("rc-service"));
    QFile script(path);
    QVERIFY(script.open(QIODevice::WriteOnly));
    const QByteArray contents("#!/bin/sh\n"
                              "if [ \"$1\" = --exists ]; then exit 0; fi\n"
                              "if [ \"$1\" = AdGuardHome ] && [ \"$2\" = status ]; then exit 0; fi\n"
                              "exit 1\n");
    QCOMPARE(script.write(contents), qint64(contents.size()));
    script.close();
    QVERIFY(script.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));

    ServiceBackend backend{InitSystem::OpenRC, path};
    ServiceCard running(QStringLiteral("AdGuard Home"), ServiceId::AdGuardHome, backend);
    ServiceCard unknown(QStringLiteral("dnscrypt-proxy"), ServiceId::DnscryptProxy, backend);
    const auto *runningLabel = running.findChild<QLabel *>();
    const auto *unknownLabel = unknown.findChild<QLabel *>();
    QVERIFY(runningLabel);
    QVERIFY(unknownLabel);
    QTRY_COMPARE_WITH_TIMEOUT(runningLabel->text(), QStringLiteral("Service state: running"), 7000);
    QTRY_VERIFY_WITH_TIMEOUT(unknownLabel->text().startsWith(QStringLiteral("Service state is unknown")), 7000);
    const auto buttons = running.findChildren<QPushButton *>();
    QVERIFY(!buttons.isEmpty());
    QVERIFY(buttons.first()->isEnabled());

    ServiceCard missing(QStringLiteral("AdGuard Home"), ServiceId::AdGuardHome,
                        {InitSystem::OpenRC, QStringLiteral("/bin/false")});
    const auto *missingLabel = missing.findChild<QLabel *>();
    QVERIFY(missingLabel);
    QTRY_VERIFY_WITH_TIMEOUT(missingLabel->text().startsWith(QStringLiteral("Service not found")), 7000);
    const auto missingButtons = missing.findChildren<QPushButton *>();
    QVERIFY(!missingButtons.isEmpty());
    QVERIFY(!missingButtons.first()->isEnabled());
}

void UiTest::sysvStatus()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString managerPath = directory.filePath(QStringLiteral("service"));
    QFile manager(managerPath);
    QVERIFY(manager.open(QIODevice::WriteOnly));
    const QByteArray managerContents("#!/bin/sh\n"
                                     "if [ \"$1\" = AdGuardHome ] && [ \"$2\" = status ]; then exit 3; fi\n"
                                     "exit 4\n");
    QCOMPARE(manager.write(managerContents), qint64(managerContents.size()));
    manager.close();
    QVERIFY(manager.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    QFile serviceScript(directory.filePath(QStringLiteral("AdGuardHome")));
    QVERIFY(serviceScript.open(QIODevice::WriteOnly));
    serviceScript.close();
    QVERIFY(serviceScript.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));

    ServiceBackend backend{InitSystem::SysVinit, managerPath, directory.path()};
    ServiceCard stopped(QStringLiteral("AdGuard Home"), ServiceId::AdGuardHome, backend);
    ServiceCard missing(QStringLiteral("dnscrypt-proxy"), ServiceId::DnscryptProxy, backend);
    const auto *stoppedLabel = stopped.findChild<QLabel *>();
    const auto *missingLabel = missing.findChild<QLabel *>();
    QVERIFY(stoppedLabel);
    QVERIFY(missingLabel);
    QTRY_COMPARE_WITH_TIMEOUT(stoppedLabel->text(), QStringLiteral("Service state: stopped"), 7000);
    QVERIFY(missingLabel->text().startsWith(QStringLiteral("Service script not found")));
    QVERIFY(stopped.findChildren<QPushButton *>().first()->isEnabled());
    QVERIFY(!missing.findChildren<QPushButton *>().first()->isEnabled());
}

void UiTest::serviceConfirmation()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString managerPath = directory.filePath(QStringLiteral("service"));
    QFile manager(managerPath);
    QVERIFY(manager.open(QIODevice::WriteOnly));
    QCOMPARE(manager.write("#!/bin/sh\nexit 3\n"), qint64(17));
    manager.close();
    QVERIFY(manager.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    QFile serviceScript(directory.filePath(QStringLiteral("AdGuardHome")));
    QVERIFY(serviceScript.open(QIODevice::WriteOnly));
    serviceScript.close();
    QVERIFY(serviceScript.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));

    const QString resultPath = directory.filePath(QStringLiteral("action"));
    const QString authPath = directory.filePath(QStringLiteral("authorize"));
    QFile auth(authPath);
    QVERIFY(auth.open(QIODevice::WriteOnly));
    const QByteArray authContents = QStringLiteral("#!/bin/sh\nprintf '%s\\n%s\\n%s\\n%s\\n' \"$1\" \"$2\" \"$3\" \"$4\" > '%1'\n")
                                        .arg(resultPath).toUtf8();
    QCOMPARE(auth.write(authContents), qint64(authContents.size()));
    auth.close();
    QVERIFY(auth.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));

    ServiceBackend backend{InitSystem::SysVinit, managerPath, directory.path(), authPath};
    const QString helperPath = directory.filePath(QStringLiteral("dns-control-helper"));
    QFile helper(helperPath);
    QVERIFY(helper.open(QIODevice::WriteOnly));
    helper.close();
    QVERIFY(helper.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    backend.privilegedHelper = helperPath;
    ServiceCard card(QStringLiteral("AdGuard Home"), ServiceId::AdGuardHome, backend);
    auto *start = card.findChildren<QPushButton *>().first();
    QTRY_VERIFY_WITH_TIMEOUT(start->isEnabled(), 7000);
    QTimer::singleShot(0, [] {
        for (auto *widget : QApplication::topLevelWidgets()) {
            if (auto *box = qobject_cast<QMessageBox *>(widget))
                box->button(QMessageBox::No)->click();
        }
    });
    start->click();
    QVERIFY(!QFileInfo::exists(resultPath));

    QTimer::singleShot(0, [] {
        for (auto *widget : QApplication::topLevelWidgets()) {
            if (auto *box = qobject_cast<QMessageBox *>(widget))
                box->button(QMessageBox::Yes)->click();
        }
    });
    start->click();
    QTRY_VERIFY_WITH_TIMEOUT(QFileInfo::exists(resultPath), 7000);
    QTRY_VERIFY_WITH_TIMEOUT(!card.isBusy(), 7000);
    QFile result(resultPath);
    QVERIFY(result.open(QIODevice::ReadOnly));
    QCOMPARE(result.readAll(), helperPath.toUtf8() + "\nsysvinit\nstart\nAdGuardHome\n");
}

void UiTest::adGuardConnection()
{
    QTemporaryDir settingsDir;
    QVERIFY(settingsDir.isValid());
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settingsDir.path());
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));
    int statusCode = 200;
    int requests = 0;
    QByteArray lastRequest;
    connect(&server, &QTcpServer::newConnection, &server, [&] {
        while (server.hasPendingConnections()) {
            auto *socket = server.nextPendingConnection();
            auto request = std::make_shared<QByteArray>();
            connect(socket, &QTcpSocket::readyRead, socket, [&, socket, request] {
                request->append(socket->readAll());
                if (!request->contains("\r\n\r\n"))
                    return;
                lastRequest = *request;
                ++requests;
                const QByteArray code = QByteArray::number(statusCode);
                socket->write("HTTP/1.1 " + code + " Test\r\n"
                              "Location: /other\r\nSet-Cookie: session=test\r\n"
                              "Content-Length: 2\r\nConnection: close\r\n\r\n{}");
                socket->disconnectFromHost();
            });
        }
    });

    MainWindow window;
    window.show();
    QLineEdit *address = nullptr;
    for (auto *edit : window.findChildren<QLineEdit *>()) {
        if (edit->accessibleName() == QStringLiteral("AdGuard Home interface address"))
            address = edit;
    }
    QVERIFY(address);
    address->setText(QStringLiteral("http://127.0.0.1:%1").arg(server.serverPort()));
    QPushButton *check = nullptr;
    for (auto *button : window.findChildren<QPushButton *>()) {
        if (button->text() == QStringLiteral("Check connection"))
            check = button;
    }
    QVERIFY(check);
    QLabel *label = nullptr;
    for (auto *candidate : window.findChildren<QLabel *>()) {
        if (candidate->accessibleName() == QStringLiteral("Connection status"))
            label = candidate;
    }
    QVERIFY(label);
    QTest::mouseClick(check, Qt::LeftButton);
    QTRY_VERIFY_WITH_TIMEOUT(label->text().startsWith(QStringLiteral("The web interface responded")), 7000);
    QVERIFY(lastRequest.startsWith("GET /control/status HTTP/1.1"));
    QVERIFY(!lastRequest.toLower().contains("authorization:"));

    statusCode = 401;
    QTest::mouseClick(check, Qt::LeftButton);
    QTRY_VERIFY_WITH_TIMEOUT(label->text().contains(QStringLiteral("requires authorization")), 7000);
    QVERIFY(!lastRequest.toLower().contains("cookie:"));

    statusCode = 404;
    QTest::mouseClick(check, Qt::LeftButton);
    QTRY_VERIFY_WITH_TIMEOUT(label->text().contains(QStringLiteral("not found")), 7000);

    statusCode = 302;
    QTest::mouseClick(check, Qt::LeftButton);
    QTRY_VERIFY_WITH_TIMEOUT(label->text().contains(QStringLiteral("Redirects are not followed")), 7000);
    QCOMPARE(requests, 4);

    address->setText(QStringLiteral("http://user:secret@127.0.0.1/"));
    QVERIFY(label->text().contains(QStringLiteral("not checked")));
    QTest::mouseClick(check, Qt::LeftButton);
    QVERIFY(label->text().startsWith(QStringLiteral("Invalid address")));
    QCOMPARE(requests, 4);
}

void UiTest::archiveInspection()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString path = directory.filePath(QStringLiteral("invalid.tar.gz"));
    QFile file(path);
    QVERIFY(file.open(QIODevice::WriteOnly));
    QCOMPARE(file.write("not an archive"), qint64(14));
    file.close();

    ArchiveCard card(QStringLiteral("AdGuard Home"), ServiceId::AdGuardHome);
    QLabel *result = nullptr;
    for (auto *label : card.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("Archive inspection result"))
            result = label;
    }
    QVERIFY(result);
    QVERIFY(QMetaObject::invokeMethod(&card, "inspect", Qt::DirectConnection, Q_ARG(QString, path)));
    QTRY_VERIFY_WITH_TIMEOUT(result->text().startsWith(QStringLiteral("Inspection failed:")), 10000);
    QVERIFY(result->text().contains(QStringLiteral("No files were installed or extracted.")));
    QVERIFY(card.findChild<QPushButton *>()->isEnabled());
    const QString valid = directory.filePath(QStringLiteral("valid.tar.gz"));
    QVERIFY(TestArchive::make(valid, {{"AdGuardHome/AdGuardHome", TestArchive::elf()}}));
    QVERIFY(QMetaObject::invokeMethod(&card, "inspect", Qt::DirectConnection, Q_ARG(QString, valid)));
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("UNVERIFIED")), 10000);
    QVERIFY(result->text().contains(QStringLiteral("Inspection made no changes.")));
    QVERIFY(result->text().contains(QStringLiteral("Archive CPU type: x86_64")));

    ArchiveCard dnscrypt(QStringLiteral("dnscrypt-proxy"), ServiceId::DnscryptProxy);
    QLabel *dnsResult = nullptr;
    for (auto *label : dnscrypt.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("Archive inspection result"))
            dnsResult = label;
    }
    QVERIFY(dnsResult);
    const QString unsignedArchive =
        directory.filePath(QStringLiteral("dnscrypt-proxy-linux_x86_64-2.1.22.tar.gz"));
    QVERIFY(TestArchive::make(unsignedArchive, {{"linux-x86_64/dnscrypt-proxy", TestArchive::elf()}}));
    QVERIFY(QMetaObject::invokeMethod(&dnscrypt, "inspect", Qt::DirectConnection,
                                      Q_ARG(QString, unsignedArchive)));
    QTRY_VERIFY_WITH_TIMEOUT(dnsResult->text().contains(QStringLiteral("no accompanying .minisig")), 10000);
    QVERIFY(dnsResult->text().contains(QStringLiteral("UNVERIFIED")));
    QVERIFY(dnsResult->text().contains(QStringLiteral("2.1.22")));
}

void UiTest::adguardSignedArchive()
{
    const QString archive = qEnvironmentVariable("DNS_TEST_ADGUARD_ARCHIVE");
    if (archive.isEmpty() || !QFileInfo(QStringLiteral("/usr/bin/gpgv")).isExecutable())
        QSKIP("Official AdGuard fixture and gpgv were not provided.");
    ArchiveCard card(QStringLiteral("AdGuard Home"), ServiceId::AdGuardHome);
    QLabel *result = nullptr;
    for (auto *label : card.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("Archive inspection result"))
            result = label;
    }
    QVERIFY(result);
    QVERIFY(QMetaObject::invokeMethod(&card, "inspect", Qt::DirectConnection, Q_ARG(QString, archive)));
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("EXECUTABLE SIGNATURE VERIFIED")), 30000);
    QVERIFY(result->text().contains(QStringLiteral("ARCHIVE AND OTHER FILES ARE UNVERIFIED")));
    QVERIFY(result->text().contains(QStringLiteral("Inspection made no changes.")));
}

void UiTest::portChecks()
{
    QTcpServer tcp;
    QVERIFY(tcp.listen(QHostAddress::LocalHost));
    QUdpSocket udp;
    QVERIFY(udp.bind(QHostAddress(QHostAddress::LocalHost), tcp.serverPort(), QUdpSocket::DontShareAddress));
    PortCheckCard card;
    auto *address = card.findChild<QLineEdit *>();
    auto *port = card.findChild<QSpinBox *>();
    auto *button = card.findChild<QPushButton *>();
    QLabel *result = nullptr;
    for (auto *label : card.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("DNS port check result"))
            result = label;
    }
    QVERIFY(address && port && button && result);
    port->setValue(tcp.serverPort());
    button->click();
    QVERIFY(result->text().contains(QStringLiteral("TCP: In use")));
    QVERIFY(result->text().contains(QStringLiteral("UDP: In use")));
    address->setText(QStringLiteral("not-an-address"));
    QCOMPARE(result->text(), QStringLiteral("Not checked."));
    button->click();
    QVERIFY(result->text().startsWith(QStringLiteral("Enter a numeric")));
}

void UiTest::releaseChecks()
{
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));
    int status = 200;
    int requests = 0;
    QByteArray payload = R"({"tag_name":"v1.2.3","draft":false,"prerelease":false})";
    QByteArray lastRequest;
    connect(&server, &QTcpServer::newConnection, &server, [&] {
        while (server.hasPendingConnections()) {
            auto *socket = server.nextPendingConnection();
            auto request = std::make_shared<QByteArray>();
            connect(socket, &QTcpSocket::readyRead, socket, [&, socket, request] {
                request->append(socket->readAll());
                if (!request->contains("\r\n\r\n"))
                    return;
                lastRequest = *request;
                ++requests;
                socket->write("HTTP/1.1 " + QByteArray::number(status)
                              + " Test\r\nLocation: /redirect\r\nSet-Cookie: session=test\r\nContent-Length: "
                              + QByteArray::number(payload.size()) + "\r\nConnection: close\r\n\r\n" + payload);
                socket->disconnectFromHost();
            });
        }
    });
    const QUrl url(QStringLiteral("http://127.0.0.1:%1/latest").arg(server.serverPort()));
    ReleaseCard card(QStringLiteral("Releases"), url, QStringLiteral("Official release source"));
    auto *button = card.findChild<QPushButton *>();
    QLabel *result = nullptr;
    for (auto *label : card.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("Latest release result"))
            result = label;
    }
    QVERIFY(button && result);
    QCOMPARE(requests, 0);
    button->click();
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("Latest stable release: v1.2.3")), 7000);
    QVERIFY(result->text().contains(QStringLiteral("Use the local version check")));
    QVERIFY(lastRequest.startsWith("GET /latest HTTP/1.1"));
    QVERIFY(!lastRequest.toLower().contains("authorization:"));
    card.setLocalVersion(QStringLiteral("v1.2.2"));
    QVERIFY(result->text().contains(QStringLiteral("older than this release")));
    QVERIFY(result->text().contains(QStringLiteral("service may use a different executable")));
    card.setLocalVersion(QStringLiteral("1.2.3"));
    QVERIFY(result->text().contains(QStringLiteral("matching this release")));
    card.setLocalVersion(QStringLiteral("1.2.10"));
    QVERIFY(result->text().contains(QStringLiteral("newer than this stable release")));
    card.setLocalVersion(QStringLiteral("1.2.3-beta"));
    QVERIFY(result->text().contains(QStringLiteral("cannot be compared automatically")));
    card.setLocalVersion({});
    QVERIFY(result->text().contains(QStringLiteral("Use the local version check")));

    payload = R"({"tag_name":"v1.2.3","draft":false,"prerelease":true})";
    button->click();
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("unrecognized response")), 7000);
    QVERIFY(!lastRequest.toLower().contains("cookie:"));

    status = 302;
    button->click();
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("Redirects are not followed")), 7000);
    QCOMPARE(requests, 3);

    status = 429;
    button->click();
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("rate-limited")), 7000);

    status = 200;
    payload = R"({"tag_name":"v1.2.3\n","draft":false,"prerelease":false})";
    button->click();
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("unrecognized response")), 7000);

    payload = QByteArray(262145, 'x');
    button->click();
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("too large")), 7000);
    QVERIFY(button->isEnabled());
}

void UiTest::localVersionChecks()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString path = directory.filePath(QStringLiteral("program"));
    QFile script(path);
    auto writeScript = [&script](const QByteArray &contents) {
        if (!script.open(QIODevice::WriteOnly | QIODevice::Truncate))
            return false;
        const bool ok = script.write(contents) == contents.size();
        script.close();
        return ok && script.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    };
    QVERIFY(writeScript("#!/bin/sh\n[ \"$1\" = --version ] || exit 1\n"
                        "echo 'AdGuard Home, version v1.2.3'\n"));
    VersionCard adguard(QStringLiteral("AdGuard Home"), ServiceId::AdGuardHome);
    QSignalSpy versions(&adguard, &VersionCard::versionChanged);
    QLabel *result = nullptr;
    for (auto *label : adguard.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("Local version result"))
            result = label;
    }
    QVERIFY(result);
    QVERIFY(QMetaObject::invokeMethod(&adguard, "checkExecutable", Qt::DirectConnection,
                                      Q_ARG(QString, path)));
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("Reported version: v1.2.3")), 7000);
    QVERIFY(result->text().contains(QStringLiteral("may not be the executable used")));
    QCOMPARE(versions.size(), 2);
    QCOMPARE(versions.last().first().toString(), QStringLiteral("v1.2.3"));
    QVERIFY(writeScript("#!/bin/sh\necho 'secret output' >&2\nexit 1\n"));
    QVERIFY(QMetaObject::invokeMethod(&adguard, "checkExecutable", Qt::DirectConnection,
                                      Q_ARG(QString, path)));
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("check failed")), 7000);
    QVERIFY(!result->text().contains(QStringLiteral("secret")));
    QVERIFY(writeScript("#!/bin/sh\necho '2.1.22'\n"));
    QVERIFY(QMetaObject::invokeMethod(&adguard, "checkExecutable", Qt::DirectConnection,
                                      Q_ARG(QString, path)));
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("did not return a recognized")), 7000);
    QVERIFY(versions.last().first().toString().isEmpty());

    QVERIFY(writeScript("#!/bin/sh\nhead -c 8192 /dev/zero\n"));
    QVERIFY(QMetaObject::invokeMethod(&adguard, "checkExecutable", Qt::DirectConnection,
                                      Q_ARG(QString, path)));
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("too much output")), 7000);

    QVERIFY(writeScript("#!/bin/sh\necho '2.1.22'\n"));
    VersionCard dnscrypt(QStringLiteral("dnscrypt-proxy"), ServiceId::DnscryptProxy);
    QLabel *dnsResult = nullptr;
    for (auto *label : dnscrypt.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("Local version result"))
            dnsResult = label;
    }
    QVERIFY(dnsResult);
    QVERIFY(QMetaObject::invokeMethod(&dnscrypt, "checkExecutable", Qt::DirectConnection,
                                      Q_ARG(QString, path)));
    QTRY_VERIFY_WITH_TIMEOUT(dnsResult->text().contains(QStringLiteral("Reported version: 2.1.22")), 7000);
    QVERIFY(QMetaObject::invokeMethod(&dnscrypt, "checkExecutable", Qt::DirectConnection,
                                      Q_ARG(QString, directory.filePath(QStringLiteral("missing")))));
    QVERIFY(dnsResult->text().contains(QStringLiteral("Could not run")));
}

void UiTest::configurationPathKeyboardFocus()
{
    ConfigCheckCard card;
    card.show();
    QLineEdit *executable = nullptr;
    QLineEdit *config = nullptr;
    for (auto *edit : card.findChildren<QLineEdit *>()) {
        if (edit->accessibleName() == QStringLiteral("dnscrypt-proxy executable path"))
            executable = edit;
        if (edit->accessibleName() == QStringLiteral("dnscrypt-proxy configuration path"))
            config = edit;
    }
    QVERIFY(executable && config);
    QVERIFY(QTest::qWaitForWindowExposed(&card));
    QTest::keyClick(&card, Qt::Key_E, Qt::AltModifier);
    QTRY_COMPARE(QApplication::focusWidget(), executable);
    QTest::keyClick(&card, Qt::Key_C, Qt::AltModifier);
    QTRY_COMPARE(QApplication::focusWidget(), config);
}

void UiTest::configurationDraftSave()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString source = directory.filePath(QStringLiteral("source.toml"));
    const QString target = directory.filePath(QStringLiteral("draft.toml"));
    QFile input(source);
    QVERIFY(input.open(QIODevice::WriteOnly));
    const QByteArray original = QStringLiteral("# non-breaking space:\u00a0value\nlisten_addresses = []\n").toUtf8();
    QCOMPARE(input.write(original), qint64(original.size()));
    input.close();
    ConfigDraftDialog dialog;
    dialog.show();
    QVERIFY(QTest::qWaitForWindowExposed(&dialog));
    QPushButton *open = nullptr;
    QPushButton *save = nullptr;
    for (auto *button : dialog.findChildren<QPushButton *>()) {
        if (button->text() == QStringLiteral("Open file…"))
            open = button;
        if (button->text() == QStringLiteral("Save new copy…"))
            save = button;
    }
    QVERIFY(open && save);
    QTimer::singleShot(0, [&] {
        auto *chooser = qobject_cast<QFileDialog *>(QApplication::activeModalWidget());
        QVERIFY(chooser);
        chooser->selectFile(source);
        QMetaObject::invokeMethod(chooser, "accept");
    });
    open->click();
    QVERIFY(save->isEnabled());
    auto *editor = dialog.findChild<QPlainTextEdit *>();
    QVERIFY(editor);
    editor->moveCursor(QTextCursor::End);
    editor->insertPlainText(QStringLiteral("# draft\n"));
    QTimer::singleShot(0, [&] {
        auto *chooser = qobject_cast<QFileDialog *>(QApplication::activeModalWidget());
        QVERIFY(chooser);
        chooser->selectFile(target);
        QMetaObject::invokeMethod(chooser, "accept");
    });
    save->click();
    QFile output(target);
    QVERIFY(output.open(QIODevice::ReadOnly));
    QCOMPARE(output.readAll(), original + "# draft\n");
    QVERIFY(input.open(QIODevice::ReadOnly));
    QCOMPARE(input.readAll(), original);
    QVERIFY(!editor->document()->isModified());
}

void UiTest::configurationDraftDiscard()
{
    ConfigDraftDialog dialog;
    auto *editor = dialog.findChild<QPlainTextEdit *>();
    QVERIFY(editor);
    editor->setEnabled(true);
    editor->insertPlainText(QStringLiteral("private draft"));
    QVERIFY(editor->document()->isModified());
    dialog.show();
    QVERIFY(QTest::qWaitForWindowExposed(&dialog));
    QTimer::singleShot(0, [] {
        auto *question = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
        QVERIFY(question);
        question->button(QMessageBox::Cancel)->click();
    });
    dialog.close();
    QVERIFY(dialog.isVisible());
    QVERIFY(editor->document()->isModified());
    QTimer::singleShot(0, [] {
        auto *question = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
        QVERIFY(question);
        question->button(QMessageBox::Discard)->click();
    });
    QTest::keyClick(&dialog, Qt::Key_Escape);
    QVERIFY(!dialog.isVisible());
}

void UiTest::integrationHealth()
{
    IntegrationCard card;
    QLineEdit *address = nullptr;
    QSpinBox *port = nullptr;
    QLabel *health = nullptr;
    for (auto *edit : card.findChildren<QLineEdit *>()) {
        if (edit->accessibleName() == QStringLiteral("dnscrypt-proxy local address"))
            address = edit;
    }
    for (auto *spin : card.findChildren<QSpinBox *>()) {
        if (spin->accessibleName() == QStringLiteral("dnscrypt-proxy local port"))
            port = spin;
    }
    for (auto *label : card.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("Integration health status"))
            health = label;
    }
    QVERIFY(address && port && health);
    QUdpSocket server;
    QVERIFY(server.bind(QHostAddress::LocalHost, 0));
    port->setValue(server.localPort());
    QObject::connect(&server, &QUdpSocket::readyRead, &server, [&server] {
        while (server.hasPendingDatagrams()) {
            QByteArray query;
            query.resize(static_cast<qsizetype>(server.pendingDatagramSize()));
            QHostAddress source;
            quint16 sourcePort = 0;
            QVERIFY(server.readDatagram(query.data(), query.size(), &source, &sourcePort) >= 12);
            if (query.size() >= 3)
                query[2] = static_cast<char>(static_cast<unsigned char>(query.at(2)) | 0x80);
            QVERIFY(server.writeDatagram(query, source, sourcePort) >= 0);
        }
    });
    QVERIFY(QMetaObject::invokeMethod(&card, "runHealthCheck", Qt::DirectConnection));
    QTRY_VERIFY_WITH_TIMEOUT(health->text().contains(QStringLiteral("DNS response received")), 5000);
}

void UiTest::isolatedConfigCheck()
{
    if (!QFileInfo(QStringLiteral("/usr/bin/bwrap")).isExecutable()
        || !QFileInfo(QStringLiteral("/usr/bin/python3")).isExecutable())
        QSKIP("Bubblewrap and Python are required for the isolation test");
    const int probe = QProcess::execute(QStringLiteral("/usr/bin/bwrap"),
        {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"), QStringLiteral("/"),
         QStringLiteral("/"), QStringLiteral("--"), QStringLiteral("/bin/true")});
    if (probe != 0)
        QSKIP("Unprivileged Bubblewrap namespaces are unavailable");

    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString scriptPath = directory.filePath(QStringLiteral("validator"));
    QFile script(scriptPath);
    QVERIFY(script.open(QIODevice::WriteOnly));
    const QByteArray code(
        "#!/usr/bin/python3\n"
        "import os, socket, sys\n"
        "assert sys.argv[1] == '-config' and sys.argv[3] == '-check'\n"
        "assert 'DNS_CONTROL_PANEL_TEST_SECRET' not in os.environ\n"
        "try:\n"
        "    socket.socket()\n"
        "except PermissionError:\n"
        "    pass\n"
        "else:\n"
        "    sys.exit(7)\n"
        "try:\n"
        "    socket.socketpair()\n"
        "except PermissionError:\n"
        "    pass\n"
        "else:\n"
        "    sys.exit(9)\n"
        "try:\n"
        "    open(sys.argv[2], 'w').write('unsafe')\n"
        "except OSError:\n"
        "    pass\n"
        "else:\n"
        "    sys.exit(8)\n"
        "print('private validator output')\n");
    QCOMPARE(script.write(code), qint64(code.size()));
    script.close();
    QVERIFY(script.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    const QString configPath = directory.filePath(QStringLiteral("dnscrypt-proxy.toml"));
    QFile config(configPath);
    QVERIFY(config.open(QIODevice::WriteOnly));
    const QByteArray contents("private_setting = 'secret'\n");
    QCOMPARE(config.write(contents), qint64(contents.size()));
    config.close();

    ConfigCheckCard card;
    QLineEdit *executable = nullptr;
    QLineEdit *configEdit = nullptr;
    for (auto *edit : card.findChildren<QLineEdit *>()) {
        if (edit->accessibleName() == QStringLiteral("dnscrypt-proxy executable path"))
            executable = edit;
        if (edit->accessibleName() == QStringLiteral("dnscrypt-proxy configuration path"))
            configEdit = edit;
    }
    QLabel *result = nullptr;
    for (auto *label : card.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("Configuration check result"))
            result = label;
    }
    QVERIFY(executable && configEdit && result);
    executable->setText(scriptPath);
    configEdit->setText(configPath);
    qputenv("DNS_CONTROL_PANEL_TEST_SECRET", "private");
    QVERIFY(QMetaObject::invokeMethod(&card, "startCheck", Qt::DirectConnection));
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("reported that the configuration check succeeded")),
                             15000);
    QVERIFY(!result->text().contains(QStringLiteral("private")));
    QVERIFY(config.open(QIODevice::ReadOnly));
    QCOMPARE(config.readAll(), contents);
    config.close();
    qunsetenv("DNS_CONTROL_PANEL_TEST_SECRET");

    QVERIFY(script.open(QIODevice::WriteOnly | QIODevice::Truncate));
    const QByteArray failure("#!/bin/sh\necho 'secret error' >&2\nexit 1\n");
    QCOMPARE(script.write(failure), qint64(failure.size()));
    script.close();
    QVERIFY(QMetaObject::invokeMethod(&card, "startCheck", Qt::DirectConnection));
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("could not complete")), 15000);
    QVERIFY(!result->text().contains(QStringLiteral("secret error")));

    configEdit->setText(directory.filePath(QStringLiteral("missing.toml")));
    QVERIFY(result->text().contains(QStringLiteral("Not checked")));
    QVERIFY(QMetaObject::invokeMethod(&card, "startCheck", Qt::DirectConnection));
    QVERIFY(result->text().contains(QStringLiteral("readable configuration")));
}

QTEST_MAIN(UiTest)
#include "ui_test.moc"
