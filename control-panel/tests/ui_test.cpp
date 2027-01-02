#include "mainwindow.h"
#include "archivecard.h"
#include "archivefixture.h"
#include "changelogdialog.h"
#include "configcheckcard.h"
#include "configdraftdialog.h"
#include "configsettings.h"
#include "integrationcard.h"
#include "integrationbackup.h"
#include "portcheckcard.h"
#include "releasecard.h"
#include "releaseasset.h"
#include "servicecard.h"
#include "versioncard.h"

#include <QAbstractButton>
#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QDesktopServices>
#include <QDBusConnection>
#include <QDBusVariant>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QLabel>
#include <QInputDialog>
#include <QLibraryInfo>
#include <QLineEdit>
#include <QMenu>
#include <QMenuBar>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QPlainTextEdit>
#include <QProcess>
#include <QProcessEnvironment>
#include <QProgressBar>
#include <QPushButton>
#include <QSettings>
#include <QSystemTrayIcon>
#include <QScrollArea>
#include <QScopeGuard>
#include <QSpinBox>
#include <QStyle>
#include <QTabWidget>
#include <QStandardPaths>
#include <QSysInfo>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QUdpSocket>
#include <QTextDocument>
#include <QTimer>
#include <QTreeWidget>
#include <sys/stat.h>
#include <QtTest>

#include <memory>
#include <cstring>

class UrlCapture : public QObject
{
    Q_OBJECT
public:
    QUrl url;
public slots:
    void capture(const QUrl &value) { url = value; }
};

class FakeXfconf : public QObject
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.xfce.Xfconf")
public slots:
    QDBusVariant GetProperty(const QString &channel, const QString &property)
    {
        return QDBusVariant(channel == QLatin1String("xsettings")
                            && property == QLatin1String("/Net/ThemeName")
                                ? QVariant(QStringLiteral("MX-Example-Dark")) : QVariant(QString()));
    }
};

class FakeAppearancePortal : public QObject
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.freedesktop.portal.Settings")
public:
    uint scheme = 1;
    int calls = 0;
public slots:
    QDBusVariant Read(const QString &, const QString &)
    {
        ++calls;
        return QDBusVariant(QVariant::fromValue(QDBusVariant(QVariant::fromValue(scheme))));
    }
};

class FixtureReply : public QNetworkReply
{
public:
    FixtureReply(const QNetworkRequest &request, QByteArray body, QObject *parent, int status = 200)
        : QNetworkReply(parent), m_body(std::move(body))
    {
        setRequest(request);
        setUrl(request.url());
        setOperation(QNetworkAccessManager::GetOperation);
        setAttribute(QNetworkRequest::HttpStatusCodeAttribute, status);
        open(QIODevice::ReadOnly | QIODevice::Unbuffered);
        QTimer::singleShot(0, this, [this] {
            emit readyRead();
            setFinished(true);
            emit finished();
        });
    }

    void abort() override { close(); }
    qint64 bytesAvailable() const override
    {
        return m_body.size() - m_position + QNetworkReply::bytesAvailable();
    }
    bool isSequential() const override { return true; }

protected:
    qint64 readData(char *data, qint64 maxSize) override
    {
        const qint64 size = qMin(maxSize, m_body.size() - m_position);
        if (size <= 0)
            return -1;
        std::memcpy(data, m_body.constData() + m_position, size);
        m_position += size;
        return size;
    }

private:
    QByteArray m_body;
    qint64 m_position = 0;
};

class ChangelogNetwork : public QNetworkAccessManager
{
public:
    QByteArray body;
    int status = 200;
    int requests = 0;
    QNetworkRequest lastRequest;

protected:
    QNetworkReply *createRequest(Operation, const QNetworkRequest &request, QIODevice *) override
    {
        ++requests;
        lastRequest = request;
        return new FixtureReply(request, body, this, status);
    }
};

class FixtureNetwork : public QNetworkAccessManager
{
public:
    QByteArray archive;

protected:
    QNetworkReply *createRequest(Operation operation, const QNetworkRequest &request,
                                 QIODevice *outgoingData) override
    {
        Q_UNUSED(operation);
        Q_UNUSED(outgoingData);
        const QByteArray metadata = R"({"tag_name":"v1.2.3","draft":false,"prerelease":false,"assets":[{"name":"AdGuardHome_linux_amd64.tar.gz","browser_download_url":"https://github.com/test/archive.tar.gz"}]})";
        const bool isMetadata = request.url().host() == QLatin1String("api.github.com");
        return new FixtureReply(request, isMetadata ? metadata : archive, this);
    }
};

class ProgressReply : public QNetworkReply
{
public:
    ProgressReply(const QNetworkRequest &request, QObject *parent) : QNetworkReply(parent)
    {
        setRequest(request);
        setUrl(request.url());
        setOperation(QNetworkAccessManager::GetOperation);
        open(QIODevice::ReadOnly | QIODevice::Unbuffered);
    }

    void abort() override { close(); }
    void report(qint64 received, qint64 total) { emit downloadProgress(received, total); }
    void fail()
    {
        setError(QNetworkReply::ConnectionRefusedError, QStringLiteral("fixture failure"));
        setFinished(true);
        emit finished();
    }
    void redirect(const QUrl &target)
    {
        setAttribute(QNetworkRequest::HttpStatusCodeAttribute, 302);
        setHeader(QNetworkRequest::LocationHeader, target);
        setFinished(true);
        emit finished();
    }

protected:
    qint64 readData(char *, qint64) override { return -1; }
};

class ProgressNetwork : public QNetworkAccessManager
{
public:
    ProgressReply *current = nullptr;

protected:
    QNetworkReply *createRequest(Operation, const QNetworkRequest &request, QIODevice *) override
    {
        if (request.url().host() == QLatin1String("api.github.com")) {
            const QByteArray metadata = R"({"tag_name":"v1.2.3","draft":false,"prerelease":false,"assets":[{"name":"AdGuardHome_linux_amd64.tar.gz","browser_download_url":"https://github.com/test/archive.tar.gz"}]})";
            return new FixtureReply(request, metadata, this);
        }
        current = new ProgressReply(request, this);
        return current;
    }
};

class UiTest : public QObject
{
    Q_OBJECT

private slots:
    void preview();
    void systemAppearance();
    void desktopAppearance();
    void menusAndTray();
    void trayLifecycle();
    void bundledPluginIsolation();
    void appRunExtraction();
    void openRcStatus();
    void sysvStatus();
    void serviceConfirmation();
    void dnscryptCacheClear();
    void adguardCacheClear();
    void adGuardConnection();
    void archiveInspection();
    void retainedDownloads();
    void adguardSignedArchive();
    void portChecks();
    void authorizedPortRecheck();
    void authorizedPortDiagnostics();
    void releaseChecks();
    void changelogReview();
    void releaseArchitectureSelection();
    void dnscryptReleaseArchitecture();
    void releaseDownloadConfirmation();
    void downloadProgress();
    void verifiedDownloadRetained();
    void localVersionChecks();
    void configurationPathKeyboardFocus();
    void configurationDraftSave();
    void configurationArchiveSample();
    void archiveBoundCheck();
    void structuredSettings();
    void structuredReleaseSample();
    void draftListenerWarning();
    void configurationDraftDiscard();
    void configurationDraftGuidance();
    void configurationReference();
    void archiveReference();
    void downloadedReleaseReference();
    void settingsComparison();
    void openSystemConfiguration();
    void applyAndRestoreSystemConfiguration();
    void integrationHealth();
    void integrationBackup();
    void integrationRestore();
    void isolatedConfigCheck();
};

void UiTest::appRunExtraction()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString appRun = directory.filePath(QStringLiteral("AppRun"));
    QVERIFY(QFile::copy(QFINDTESTDATA("../packaging/AppRun"), appRun));
    QVERIFY(QFile::setPermissions(appRun, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    QVERIFY(QDir().mkpath(directory.filePath(QStringLiteral("bin"))));
    const auto writeExecutable = [](const QString &path, const QByteArray &contents) {
        QFile file(path);
        return file.open(QIODevice::WriteOnly) && file.write(contents) == contents.size()
            && file.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    };
    const QString image = directory.filePath(QStringLiteral("preview.AppImage"));
    QVERIFY(writeExecutable(image, "#!/bin/sh\nprintf 'extract=%s\\n' \"$APPIMAGE_EXTRACT_AND_RUN\"\nprintf 'arg=%s\\n' \"$@\"\n"));
    QVERIFY(writeExecutable(directory.filePath(QStringLiteral("bin/dns-control-panel")),
                            "#!/bin/sh\nprintf 'gui=%s\\n' \"$APPDIR\"\nprintf 'arg=%s\\n' \"$@\"\n"));
    auto environment = QProcessEnvironment::systemEnvironment();
    environment.insert(QStringLiteral("APPIMAGE"), image);
    environment.remove(QStringLiteral("APPIMAGE_EXTRACT_AND_RUN"));
    QProcess process;
    process.setProcessEnvironment(environment);
    process.start(appRun, {QStringLiteral("argument with spaces")});
    QVERIFY(process.waitForFinished());
    QCOMPARE(process.exitCode(), 0);
    QCOMPARE(process.readAllStandardOutput(), QByteArray("extract=1\narg=argument with spaces\n"));

    environment.insert(QStringLiteral("APPIMAGE_EXTRACT_AND_RUN"), QStringLiteral("1"));
    process.setProcessEnvironment(environment);
    process.start(appRun, {QStringLiteral("argument with spaces")});
    QVERIFY(process.waitForFinished());
    QCOMPARE(process.exitCode(), 0);
    QCOMPARE(process.readAllStandardOutput(),
             ("gui=" + directory.path() + "\narg=argument with spaces\n").toUtf8());

    environment.remove(QStringLiteral("APPIMAGE"));
    environment.remove(QStringLiteral("APPIMAGE_EXTRACT_AND_RUN"));
    process.setProcessEnvironment(environment);
    process.start(appRun, {});
    QVERIFY(process.waitForFinished());
    QCOMPARE(process.exitCode(), 0);
    QCOMPARE(process.readAllStandardOutput(), ("gui=" + directory.path() + "\narg=\n").toUtf8());
}

void UiTest::bundledPluginIsolation()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString pluginRoot = QLibraryInfo::path(QLibraryInfo::PluginsPath);
    QVERIFY(QFileInfo::exists(pluginRoot + QStringLiteral("/platforms/libqoffscreen.so")));
    QVERIFY(QDir().mkpath(directory.filePath(QStringLiteral("usr"))));
    const QString bundledPlugins = directory.filePath(QStringLiteral("usr/plugins"));
    const QString foreignPlugins = directory.filePath(QStringLiteral("foreign-plugins"));
    QVERIFY(QFile::link(pluginRoot, bundledPlugins));
    QVERIFY(QFile::link(pluginRoot, foreignPlugins));

    QProcess process;
    process.setProcessChannelMode(QProcess::MergedChannels);
    auto environment = QProcessEnvironment::systemEnvironment();
    environment.insert(QStringLiteral("APPDIR"), directory.path());
    environment.insert(QStringLiteral("QT_PLUGIN_PATH"), foreignPlugins);
    environment.insert(QStringLiteral("QT_QPA_PLATFORM_PLUGIN_PATH"),
                       bundledPlugins + QStringLiteral("/platforms"));
    environment.insert(QStringLiteral("QT_QPA_PLATFORM"), QStringLiteral("offscreen"));
    environment.insert(QStringLiteral("QT_DEBUG_PLUGINS"), QStringLiteral("1"));
    process.setProcessEnvironment(environment);
    process.start(QCoreApplication::applicationDirPath() + QStringLiteral("/dns-control-panel"));
    QVERIFY(process.waitForStarted());
    const auto stopProcess = qScopeGuard([&process] {
        if (process.state() != QProcess::NotRunning) {
            process.kill();
            process.waitForFinished();
        }
    });

    QByteArray output;
    QElapsedTimer timer;
    timer.start();
    while (timer.elapsed() < 5000 && !output.contains("libqoffscreen.so\" loaded library")) {
        process.waitForReadyRead(200);
        output += process.readAll();
        if (process.state() == QProcess::NotRunning)
            break;
    }
    QVERIFY2(output.contains("libqoffscreen.so\" loaded library"), output.constData());
    QVERIFY2(output.contains(("checking directory path \"" + bundledPlugins + "/platforms\"").toUtf8()),
             output.constData());
    QVERIFY2(!output.contains(("checking directory path \"" + foreignPlugins).toUtf8()), output.constData());
    QVERIFY2(!output.contains(("checking directory path \"" + pluginRoot).toUtf8()), output.constData());
}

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
    QVERIFY(!window.windowIcon().pixmap(32, 32).isNull());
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
    auto *tabs = window.findChild<QTabWidget *>();
    QVERIFY(tabs);
    QCOMPARE(tabs->count(), 4);
    for (int i = 0; i < tabs->count(); ++i)
        QVERIFY(tabs->isTabEnabled(i));
    auto *installation = window.findChild<QGroupBox *>(QStringLiteral("adguardInstallation"));
    QVERIFY(installation);
    auto *installTabs = installation->findChild<QTabWidget *>(QStringLiteral("adguardInstallTabs"));
    QVERIFY(installTabs);
    QCOMPARE(installTabs->count(), 2);
    QCOMPARE(installTabs->tabText(0), QStringLiteral("Offline Install"));
    QCOMPARE(installTabs->tabText(1), QStringLiteral("Online Install"));
    auto *offline = installation->findChild<ArchiveCard *>();
    auto *online = installation->findChild<ReleaseCard *>();
    QVERIFY(offline && online);
    QVERIFY(installTabs->widget(0)->isAncestorOf(offline));
    QVERIFY(installTabs->widget(1)->isAncestorOf(online));
    QCOMPARE(installTabs->currentIndex(), 0);
    installTabs->setCurrentIndex(1);
    QCOMPARE(installTabs->currentWidget(), installTabs->widget(1));
    installTabs->setCurrentIndex(0);
    QCOMPARE(offline->title(), QStringLiteral("Offline: install from a local archive"));
    QCOMPARE(online->title(), QStringLiteral("Online: download and install"));
    bool offlineSteps = false;
    for (const auto *label : offline->findChildren<QLabel *>())
        offlineSteps |= label->text().contains(QStringLiteral("This path works offline"));
    bool onlineSteps = false;
    for (const auto *label : online->findChildren<QLabel *>())
        onlineSteps |= label->text().contains(QStringLiteral("Check the latest official release"));
    QVERIFY(offlineSteps && onlineSteps);
    auto *dnsInstallation = window.findChild<QGroupBox *>(QStringLiteral("dnscryptInstallation"));
    QVERIFY(dnsInstallation);
    auto *dnsTabs = dnsInstallation->findChild<QTabWidget *>(QStringLiteral("dnscryptInstallTabs"));
    QVERIFY(dnsTabs);
    QCOMPARE(dnsTabs->count(), 2);
    QCOMPARE(dnsTabs->tabText(0), QStringLiteral("Offline Install"));
    QCOMPARE(dnsTabs->tabText(1), QStringLiteral("Online Install"));
    auto *dnsOffline = dnsInstallation->findChild<ArchiveCard *>();
    auto *dnsOnline = dnsInstallation->findChild<ReleaseCard *>();
    QVERIFY(dnsOffline && dnsOnline);
    QVERIFY(dnsTabs->widget(0)->isAncestorOf(dnsOffline));
    QVERIFY(dnsTabs->widget(1)->isAncestorOf(dnsOnline));
    QCOMPARE(dnsTabs->currentIndex(), 0);
    dnsTabs->setCurrentIndex(1);
    QCOMPARE(dnsTabs->currentWidget(), dnsTabs->widget(1));
    dnsTabs->setCurrentIndex(0);
    auto *appearance = window.menuBar()->actions().first()->menu();
    QVERIFY(appearance);
    QCOMPARE(appearance->actions().size(), 3);
    const QString systemStyle = QApplication::style()->objectName();
    appearance->actions().at(2)->trigger();
    QCOMPARE(QSettings().value(QStringLiteral("appearance")).toInt(), 2);
    QCOMPARE(QApplication::style()->objectName(), QStringLiteral("fusion"));
    for (int i = 0; i < tabs->count(); ++i) {
        tabs->setCurrentIndex(i);
        auto *scroll = qobject_cast<QScrollArea *>(tabs->widget(i));
        QVERIFY(scroll);
        QCOMPARE(scroll->widget()->palette().color(QPalette::Window), QColor("#161b22"));
        QCOMPARE(scroll->widget()->palette().color(QPalette::WindowText), QColor("#f0f6fc"));
        const auto *label = scroll->widget()->findChild<QLabel *>();
        QVERIFY(label);
        QCOMPARE(label->palette().color(QPalette::WindowText), QColor("#f0f6fc"));
        const QImage page = scroll->widget()->grab().toImage();
        QCOMPARE(page.pixelColor(page.width() - 2, 2), QColor("#161b22"));
    }
    appearance->actions().at(1)->trigger();
    auto *firstPage = qobject_cast<QScrollArea *>(tabs->widget(0));
    QVERIFY(firstPage);
    QCOMPARE(firstPage->widget()->palette().color(QPalette::Window), QColor("#f6f8fa"));
    appearance->actions().at(0)->trigger();
    QCOMPARE(QApplication::style()->objectName(), systemStyle);
}

void UiTest::systemAppearance()
{
    QTemporaryDir settingsDir;
    QVERIFY(settingsDir.isValid());
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settingsDir.path());
    const QByteArray oldTheme = qgetenv("GTK_THEME");
    const auto restore = qScopeGuard([oldTheme] {
        if (oldTheme.isNull())
            qunsetenv("GTK_THEME");
        else
            qputenv("GTK_THEME", oldTheme);
    });
    qputenv("GTK_THEME", QByteArrayLiteral("Example-Dark"));
    MainWindow window;
    QTRY_COMPARE_WITH_TIMEOUT(QApplication::palette().color(QPalette::Window), QColor("#161b22"), 5000);
    auto *appearance = window.menuBar()->actions().first()->menu();
    QVERIFY(appearance);
    appearance->actions().at(1)->trigger();
    QCOMPARE(QApplication::palette().color(QPalette::Window), QColor("#f6f8fa"));
    appearance->actions().at(0)->trigger();
    QCOMPARE(QApplication::palette().color(QPalette::Window), QColor("#161b22"));
}

void UiTest::desktopAppearance()
{
    auto bus = QDBusConnection::sessionBus();
    if (!bus.isConnected())
        QSKIP("A session D-Bus is required.");
    FakeXfconf xfconf;
    if (!bus.registerService(QStringLiteral("org.xfce.Xfconf")))
        QSKIP("The Xfce settings service is already in use.");
    const auto releaseXfconf = qScopeGuard([&bus] {
        bus.unregisterObject(QStringLiteral("/org/xfce/Xfconf"));
        bus.unregisterService(QStringLiteral("org.xfce.Xfconf"));
    });
    QVERIFY(bus.registerObject(QStringLiteral("/org/xfce/Xfconf"), &xfconf,
                               QDBusConnection::ExportAllSlots));
    const QByteArray oldTheme = qgetenv("GTK_THEME");
    const auto restore = qScopeGuard([oldTheme] {
        if (oldTheme.isNull())
            qunsetenv("GTK_THEME");
        else
            qputenv("GTK_THEME", oldTheme);
    });
    qunsetenv("GTK_THEME");
    QTemporaryDir settingsDir;
    QVERIFY(settingsDir.isValid());
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settingsDir.path());
    QApplication::setPalette(QApplication::style()->standardPalette());
    QVERIFY(QApplication::palette().color(QPalette::Window) != QColor("#161b22"));
    {
        MainWindow window;
        QTRY_COMPARE_WITH_TIMEOUT(QApplication::palette().color(QPalette::Window),
                                  QColor("#161b22"), 5000);
    }
    FakeAppearancePortal portal;
    if (!bus.registerService(QStringLiteral("org.freedesktop.portal.Desktop")))
        QSKIP("The desktop portal service is already in use.");
    const auto releasePortal = qScopeGuard([&bus] {
        bus.unregisterObject(QStringLiteral("/org/freedesktop/portal/desktop"));
        bus.unregisterService(QStringLiteral("org.freedesktop.portal.Desktop"));
    });
    QVERIFY(bus.registerObject(QStringLiteral("/org/freedesktop/portal/desktop"), &portal,
                               QDBusConnection::ExportAllSlots));
    portal.scheme = 2;
    {
        MainWindow window;
        QTRY_COMPARE_WITH_TIMEOUT(QApplication::palette().color(QPalette::Window),
                                  QColor("#f6f8fa"), 5000);
        auto *appearance = window.menuBar()->actions().first()->menu();
        QVERIFY(appearance);
        appearance->actions().at(2)->trigger();
        QCOMPARE(QApplication::palette().color(QPalette::Window), QColor("#161b22"));
    }
    QSettings().remove(QStringLiteral("appearance"));
    portal.scheme = 1;
    QApplication::setPalette(QApplication::style()->standardPalette());
    QVERIFY(QApplication::palette().color(QPalette::Window) != QColor("#161b22"));
    {
        MainWindow window;
        QTRY_COMPARE_WITH_TIMEOUT(QApplication::palette().color(QPalette::Window),
                                  QColor("#161b22"), 5000);
    }
    QApplication::setPalette(QApplication::style()->standardPalette());
    {
        const int previousCalls = portal.calls;
        MainWindow window;
        auto *appearance = window.menuBar()->actions().first()->menu();
        QVERIFY(appearance);
        appearance->actions().at(1)->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(portal.calls > previousCalls, 5000);
        QTest::qWait(100);
        QCOMPARE(QApplication::palette().color(QPalette::Window), QColor("#f6f8fa"));
    }
}

void UiTest::menusAndTray()
{
    QTemporaryDir settingsDir;
    QVERIFY(settingsDir.isValid());
    QCoreApplication::setOrganizationName(QStringLiteral("ControlPanelTest"));
    QCoreApplication::setApplicationName(QStringLiteral("ControlPanelTest"));
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settingsDir.path());
    const bool quitOnClose = QApplication::quitOnLastWindowClosed();
    QApplication::setQuitOnLastWindowClosed(false);

    MainWindow window;
    window.show();
    auto *setting = window.findChild<QAction *>(QStringLiteral("closeToTray"));
    auto *help = window.findChild<QAction *>(QStringLiteral("helpAction"));
    auto *about = window.findChild<QAction *>(QStringLiteral("aboutAction"));
    auto *show = window.findChild<QAction *>(QStringLiteral("trayShow"));
    auto *quit = window.findChild<QAction *>(QStringLiteral("trayQuit"));
    auto *copy = window.findChild<QAction *>(QStringLiteral("copyAdGuardUrl"));
    auto *trayOpen = window.findChild<QAction *>(QStringLiteral("trayOpenUrl"));
    auto *original = window.findChild<QAction *>(QStringLiteral("trayIconOriginal"));
    auto *monochrome = window.findChild<QAction *>(QStringLiteral("trayIconMonochrome"));
    auto *tray = window.findChild<QSystemTrayIcon *>();
    auto *link = window.findChild<QLabel *>(QStringLiteral("adguardUrlLink"));
    auto *saveAddress = window.findChild<QPushButton *>(QStringLiteral("saveAdGuardAddress"));
    QLineEdit *address = nullptr;
    for (auto *edit : window.findChildren<QLineEdit *>()) {
        if (edit->accessibleName() == QStringLiteral("AdGuard Home interface address"))
            address = edit;
    }
    QVERIFY(setting && help && about && show && quit && copy && trayOpen && link && address
            && original && monochrome && tray && saveAddress);
    QVERIFY(!setting->isChecked());
    QVERIFY(original->isChecked());
    const QImage originalImage = window.windowIcon().pixmap(64, 64).toImage();
    const QImage monochromeImage = QIcon(QStringLiteral(":/dns-control-panel/tray-monochrome.png"))
                                       .pixmap(64, 64).toImage();
    QVERIFY(!monochromeImage.isNull());
    QVERIFY(monochromeImage != originalImage);
    const QImage asset(QStringLiteral(":/dns-control-panel/tray-monochrome.png"));
    QCOMPARE(asset.pixelColor(5, 5).alpha(), 0);
    QCOMPARE(asset.pixelColor(128, 40), QColor(Qt::white));
    monochrome->trigger();
    QVERIFY(monochrome->isChecked());
    QCOMPARE(QSettings().value(QStringLiteral("trayIcon")).toString(), QStringLiteral("monochrome"));
    QCOMPARE(tray->icon().pixmap(64, 64).toImage(), monochromeImage);
    QCOMPARE(window.windowIcon().pixmap(64, 64).toImage(), originalImage);

    const QString url = QStringLiteral("http://127.0.0.1/#/dashboard");
    address->setText(url);
    QVERIFY(link->text().contains(url));
    QVERIFY(trayOpen->text().contains(url));
    saveAddress->click();
    QCOMPARE(QSettings().value(QStringLiteral("adguard/address")).toString(), url);
    QApplication::clipboard()->clear();
    copy->trigger();
    QCOMPARE(QApplication::clipboard()->text(), url);
    QApplication::clipboard()->clear();
    bool contextMenuShown = false;
    QTimer::singleShot(0, [&contextMenuShown] {
        auto *menu = qobject_cast<QMenu *>(QApplication::activePopupWidget());
        if (menu && !menu->actions().isEmpty()) {
            contextMenuShown = true;
            menu->actions().first()->trigger();
            menu->close();
        }
    });
    QVERIFY(QMetaObject::invokeMethod(link, "customContextMenuRequested",
                                      Q_ARG(QPoint, QPoint(0, 0))));
    QVERIFY(contextMenuShown);
    QCOMPARE(QApplication::clipboard()->text(), url);
    UrlCapture capture;
    QDesktopServices::setUrlHandler(QStringLiteral("http"), &capture, "capture");
    QVERIFY(QMetaObject::invokeMethod(link, "linkActivated", Q_ARG(QString, QStringLiteral("#"))));
    QCOMPARE(capture.url, QUrl(url));
    capture.url.clear();
    trayOpen->trigger();
    QCOMPARE(capture.url, QUrl(url));
    QDesktopServices::unsetUrlHandler(QStringLiteral("http"));
    address->setText(QStringLiteral("http://user:secret@127.0.0.1/"));
    QVERIFY(!copy->isEnabled());
    QVERIFY(!trayOpen->isEnabled());
    QVERIFY(!link->text().contains(QStringLiteral("secret")));
    QVERIFY(!trayOpen->text().contains(QStringLiteral("secret")));
    QTimer::singleShot(0, [] {
        auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
        if (box)
            box->accept();
    });
    saveAddress->click();
    QCOMPARE(QSettings().value(QStringLiteral("adguard/address")).toString(), url);

    QString helpText;
    QTimer::singleShot(0, [&helpText] {
        auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
        if (box) {
            helpText = box->text();
            box->accept();
        }
    });
    help->trigger();
    QVERIFY(helpText.contains(QStringLiteral("disposable test systems")));
    QString aboutText;
    QTimer::singleShot(0, [&aboutText] {
        auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
        if (box) {
            aboutText = box->text();
            box->accept();
        }
    });
    about->trigger();
    QVERIFY(aboutText.contains(QStringLiteral(DNS_CONTROL_PANEL_VERSION)));

    setting->setChecked(true);
    QCOMPARE(QSettings().value(QStringLiteral("closeToTray")).toBool(), true);
    MainWindow second;
    QLineEdit *savedAddress = nullptr;
    for (auto *edit : second.findChildren<QLineEdit *>()) {
        if (edit->accessibleName() == QStringLiteral("AdGuard Home interface address"))
            savedAddress = edit;
    }
    QVERIFY(savedAddress);
    QCOMPARE(savedAddress->text(), url);
    auto *savedTrayUrl = second.findChild<QAction *>(QStringLiteral("trayOpenUrl"));
    QVERIFY(savedTrayUrl);
    QVERIFY(savedTrayUrl->text().contains(url));
    auto *saved = second.findChild<QAction *>(QStringLiteral("closeToTray"));
    QVERIFY(saved && saved->isChecked());
    auto *savedIcon = second.findChild<QAction *>(QStringLiteral("trayIconMonochrome"));
    auto *savedTray = second.findChild<QSystemTrayIcon *>();
    QVERIFY(savedIcon && savedIcon->isChecked() && savedTray);
    QCOMPARE(savedTray->icon().pixmap(64, 64).toImage(), monochromeImage);
    original->trigger();
    QCOMPARE(tray->icon().pixmap(64, 64).toImage(), originalImage);
    QCOMPARE(QSettings().value(QStringLiteral("trayIcon")).toString(), QStringLiteral("original"));
    QString warning;
    if (qEnvironmentVariableIsSet("DNS_TEST_REQUIRE_TRAY"))
        QVERIFY(QSystemTrayIcon::isSystemTrayAvailable());
    QSignalSpy closedSpy(qApp, &QApplication::lastWindowClosed);
    if (!QSystemTrayIcon::isSystemTrayAvailable()) {
        QTimer::singleShot(0, [&warning] {
            auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
            if (box) {
                warning = box->text();
                box->accept();
            }
        });
    }
    window.close();
    QVERIFY(!window.isVisible());
    if (QSystemTrayIcon::isSystemTrayAvailable()) {
        QCOMPARE(closedSpy.size(), 0);
        show->trigger();
        QVERIFY(window.isVisible());
        window.close();
        QVERIFY(!window.isVisible());
        quit->trigger();
        QVERIFY(!window.isVisible());
    } else {
        QVERIFY(warning.contains(QStringLiteral("No system tray is available")));
    }
    setting->setChecked(false);
    QApplication::setQuitOnLastWindowClosed(quitOnClose);
}

void UiTest::trayLifecycle()
{
    if (!qEnvironmentVariableIsSet("DNS_TEST_REQUIRE_TRAY"))
        QSKIP("Requires a system tray.");
    QVERIFY(QSystemTrayIcon::isSystemTrayAvailable());
    QTemporaryDir settingsDir;
    QVERIFY(settingsDir.isValid());
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settingsDir.path());
    MainWindow window;
    auto *setting = window.findChild<QAction *>(QStringLiteral("closeToTray"));
    auto *quit = window.findChild<QAction *>(QStringLiteral("trayQuit"));
    QVERIFY(setting && quit);
    setting->setChecked(true);
    window.show();
    bool stayedRunning = false;
    QTimer::singleShot(0, &window, [&window] { window.close(); });
    QTimer::singleShot(100, &window, [&] {
        stayedRunning = !window.isVisible();
        quit->trigger();
    });
    QTimer::singleShot(5000, &window, [] { QCoreApplication::exit(2); });
    const int result = QApplication::exec();
    QVERIFY(stayedRunning);
    QCOMPARE(result, 0);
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
    QVERIFY(buttons.size() > 2);
    QVERIFY(!buttons.first()->isEnabled());
    QVERIFY(buttons.at(1)->isEnabled());
    auto *runningIndicator = running.findChild<QLabel *>(QStringLiteral("serviceIndicator"));
    auto *unknownIndicator = unknown.findChild<QLabel *>(QStringLiteral("serviceIndicator"));
    QVERIFY(runningIndicator && unknownIndicator);
    QCOMPARE(runningIndicator->property("serviceState").toString(), QStringLiteral("running"));
    const QString initialColor = runningIndicator->property("indicatorColor").toString();
    QTRY_VERIFY_WITH_TIMEOUT(runningIndicator->property("indicatorColor").toString() != initialColor, 2000);
    QCOMPARE(unknownIndicator->property("serviceState").toString(), QStringLiteral("unknown"));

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
    QVERIFY(!stopped.findChildren<QPushButton *>().at(1)->isEnabled());
    QVERIFY(!missing.findChildren<QPushButton *>().first()->isEnabled());
    auto *indicator = stopped.findChild<QLabel *>(QStringLiteral("serviceIndicator"));
    auto *missingIndicator = missing.findChild<QLabel *>(QStringLiteral("serviceIndicator"));
    QVERIFY(indicator && missingIndicator);
    QCOMPARE(indicator->property("indicatorColor").toString(), QStringLiteral("#da3633"));
    QCOMPARE(missingIndicator->property("serviceState").toString(), QStringLiteral("stopped"));
    QTest::qWait(800);
    QCOMPARE(indicator->property("indicatorColor").toString(), QStringLiteral("#da3633"));
}

void UiTest::dnscryptCacheClear()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const auto makeExecutable = [&](const QString &name, const QByteArray &contents) {
        QFile file(directory.filePath(name));
        if (!file.open(QIODevice::WriteOnly) || file.write(contents) != contents.size())
            return false;
        file.close();
        return file.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    };
    QVERIFY(makeExecutable(QStringLiteral("service"), "#!/bin/sh\nexit 0\n"));
    QVERIFY(makeExecutable(QStringLiteral("dnscrypt-proxy"), "#!/bin/sh\nexit 0\n"));
    QVERIFY(makeExecutable(QStringLiteral("helper"), "#!/bin/sh\nexit 0\n"));
    QVERIFY(makeExecutable(QStringLiteral("authorize"),
        QStringLiteral("#!/bin/sh\nprintf '%s\\n' \"$@\" > '%1'\n")
            .arg(directory.filePath(QStringLiteral("action"))).toUtf8()));
    ServiceBackend backend{InitSystem::SysVinit, directory.filePath(QStringLiteral("service")),
                           directory.path(), directory.filePath(QStringLiteral("authorize"))};
    backend.privilegedHelper = directory.filePath(QStringLiteral("helper"));
    ServiceCard card(QStringLiteral("dnscrypt-proxy"), ServiceId::DnscryptProxy, backend);
    auto *button = card.findChild<QPushButton *>(QStringLiteral("clearDnscryptCache"));
    QVERIFY(button);
    QTRY_VERIFY_WITH_TIMEOUT(button->isEnabled(), 7000);
    QString warning;
    QTimer::singleShot(0, [&warning] {
        auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
        if (box) {
            warning = box->text();
            box->button(QMessageBox::No)->click();
        }
    });
    button->click();
    QVERIFY(warning.contains(QStringLiteral("interrupt DNS")));
    QVERIFY(!QFileInfo::exists(directory.filePath(QStringLiteral("action"))));
    QTimer closer;
    connect(&closer, &QTimer::timeout, &card, [] {
        auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
        if (!box)
            return;
        if (auto *yes = box->button(QMessageBox::Yes))
            yes->click();
        else
            box->accept();
    });
    closer.start(20);
    button->click();
    QTRY_VERIFY_WITH_TIMEOUT(QFileInfo::exists(directory.filePath(QStringLiteral("action"))), 7000);
    QTRY_VERIFY_WITH_TIMEOUT(!card.isBusy(), 7000);
    QFile action(directory.filePath(QStringLiteral("action")));
    QVERIFY(action.open(QIODevice::ReadOnly));
    QCOMPARE(action.readAll(), backend.privilegedHelper.toUtf8() + "\nsysvinit\nrestart\ndnscrypt-proxy\n");
}

void UiTest::adguardCacheClear()
{
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));
    QList<QByteArray> requests;
    bool rejectAuthenticated = false;
    connect(&server, &QTcpServer::newConnection, &server, [&] {
        while (auto *socket = server.nextPendingConnection()) {
            connect(socket, &QTcpSocket::readyRead, socket, [socket, &requests, &rejectAuthenticated] {
                QByteArray data = socket->property("request").toByteArray() + socket->readAll();
                socket->setProperty("request", data);
                if (!data.contains("\r\n\r\n"))
                    return;
                requests.append(data);
                const bool authenticated = data.toLower().contains("authorization: basic ");
                socket->write(authenticated
                    ? (rejectAuthenticated
                           ? "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                           : "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                    : "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"test\"\r\n"
                      "Content-Length: 0\r\nConnection: close\r\n\r\n");
                socket->disconnectFromHost();
            });
        }
    });
    MainWindow window;
    QLineEdit *address = nullptr;
    for (auto *edit : window.findChildren<QLineEdit *>()) {
        if (edit->accessibleName() == QStringLiteral("AdGuard Home interface address"))
            address = edit;
    }
    QVERIFY(address);
    address->setText(QStringLiteral("http://127.0.0.1:%1").arg(server.serverPort()));
    auto *button = window.findChild<QPushButton *>(QStringLiteral("clearAdGuardCache"));
    auto *adguardTray = window.findChild<QAction *>(QStringLiteral("trayClearAdGuardCache"));
    auto *dnscryptTray = window.findChild<QAction *>(QStringLiteral("trayClearDnscryptCache"));
    QVERIFY(button && adguardTray && dnscryptTray);
    bool confirmed = false;
    bool finished = false;
    QString resultTitle;
    QTimer closer;
    connect(&closer, &QTimer::timeout, &window, [&] {
        if (auto *input = qobject_cast<QInputDialog *>(QApplication::activeModalWidget())) {
            input->setTextValue(input->textEchoMode() == QLineEdit::Password
                                    ? QStringLiteral("example-password") : QStringLiteral("example-user"));
            input->accept();
        } else if (auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget())) {
            if (auto *yes = box->button(QMessageBox::Yes)) {
                confirmed = true;
                yes->click();
            } else {
                resultTitle = box->windowTitle();
                finished = true;
                box->accept();
            }
        }
    });
    closer.start(20);
    button->click();
    QTRY_VERIFY_WITH_TIMEOUT(finished, 7000);
    QCOMPARE(resultTitle, QStringLiteral("Cache cleared"));
    QVERIFY(confirmed);
    QCOMPARE(requests.size(), 2);
    QVERIFY(requests.first().startsWith("POST /control/cache_clear "));
    QVERIFY(requests.last().contains("Authorization: Basic ZXhhbXBsZS11c2VyOmV4YW1wbGUtcGFzc3dvcmQ="));
    QVERIFY(button->isEnabled());
    finished = false;
    adguardTray->trigger();
    QTRY_VERIFY_WITH_TIMEOUT(finished, 7000);
    QCOMPARE(resultTitle, QStringLiteral("Cache cleared"));
    QCOMPARE(requests.size(), 4);
    finished = false;
    rejectAuthenticated = true;
    button->click();
    QTRY_VERIFY_WITH_TIMEOUT(finished, 7000);
    QCOMPARE(resultTitle, QStringLiteral("Cache clear not confirmed"));
    QVERIFY(button->isEnabled());
    finished = false;
    address->setText(QStringLiteral("http://localhost:%1").arg(server.serverPort()));
    button->click();
    QTRY_VERIFY_WITH_TIMEOUT(finished, 7000);
    QCOMPARE(resultTitle, QStringLiteral("Cache not cleared"));
    QCOMPARE(requests.size(), 7);
    QVERIFY(!requests.last().toLower().contains("authorization:"));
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
    backend.inferred = true;
    ServiceCard card(QStringLiteral("AdGuard Home"), ServiceId::AdGuardHome, backend);
    auto *start = card.findChildren<QPushButton *>().first();
    QTRY_VERIFY_WITH_TIMEOUT(start->isEnabled(), 7000);
    bool inferredWarning = false;
    QTimer::singleShot(0, [&inferredWarning] {
        for (auto *widget : QApplication::topLevelWidgets()) {
            if (auto *box = qobject_cast<QMessageBox *>(widget)) {
                inferredWarning = box->text().contains(QStringLiteral("SysVinit was inferred"));
                box->button(QMessageBox::No)->click();
            }
        }
    });
    start->click();
    QVERIFY(inferredWarning);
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

    QPushButton *uninstall = nullptr;
    for (auto *button : card.findChildren<QPushButton *>()) {
        if (button->text().startsWith(QStringLiteral("Uninstall")))
            uninstall = button;
    }
    QVERIFY(uninstall);
    QVERIFY(uninstall->isEnabled());
    QString confirmation;
    QTimer::singleShot(0, [&confirmation] {
        auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
        if (box) {
            confirmation = box->text();
            box->reject();
        }
    });
    uninstall->click();
    QVERIFY(confirmation.contains(QStringLiteral("/etc/init.d/AdGuardHome")));
    QVERIFY(confirmation.contains(QStringLiteral("/opt/AdGuardHome/AdGuardHome")));
    QVERIFY(confirmation.contains(QStringLiteral("/opt/AdGuardHome/data")));
    QVERIFY(confirmation.contains(QStringLiteral("matching ownership record")));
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
    address->setText(QStringLiteral("http://127.0.0.1:%1/#/dashboard").arg(server.serverPort()));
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

void UiTest::retainedDownloads()
{
    QTemporaryDir home;
    QVERIFY(home.isValid());
    const QByteArray oldHome = qgetenv("HOME");
    const auto restore = qScopeGuard([oldHome] { qputenv("HOME", oldHome); });
    qputenv("HOME", QFile::encodeName(home.path()));
    QCOMPARE(QDir::homePath(), home.path());
    ArchiveCard adguard(QStringLiteral("Offline"), ServiceId::AdGuardHome);
    ArchiveCard dnscrypt(QStringLiteral("Offline"), ServiceId::DnscryptProxy);
    auto *files = adguard.findChild<QComboBox *>(QStringLiteral("retainedDownloads"));
    auto *dnsFiles = dnscrypt.findChild<QComboBox *>(QStringLiteral("retainedDownloads"));
    auto *status = adguard.findChild<QLabel *>(QStringLiteral("retainedDownloadStatus"));
    QVERIFY(files && dnsFiles && status);
    QCOMPARE(files->count(), 0);
    QVERIFY(status->text().contains(QStringLiteral("No retained archive")));
    QVERIFY(QDir(home.path()).mkdir(QStringLiteral("dns-control-download-test")));
    const QString dir = home.filePath(QStringLiteral("dns-control-download-test"));
    const QString archive = QDir(dir).filePath(QStringLiteral("AdGuardHome_linux_amd64.tar.gz"));
    QFile file(archive);
    QVERIFY(file.open(QIODevice::WriteOnly));
    file.write("not a valid archive");
    file.close();
    QFile dns(QDir(dir).filePath(QStringLiteral("dnscrypt-proxy-linux_x86_64-2.1.22.tar.gz")));
    QVERIFY(dns.open(QIODevice::WriteOnly));
    dns.write("archive");
    dns.close();
    const QString newDirectory = home.filePath(
        QStringLiteral("dns-control-downloads/dnscrypt-proxy-linux_x86_64-2.1.23.tar.gz-test"));
    QVERIFY(QDir().mkpath(newDirectory));
    const QString newArchive = QDir(newDirectory).filePath(
        QStringLiteral("dnscrypt-proxy-linux_x86_64-2.1.23.tar.gz"));
    QFile newFile(newArchive);
    QVERIFY(newFile.open(QIODevice::WriteOnly));
    QCOMPARE(newFile.write("archive"), qint64(7));
    newFile.close();
    QVERIFY(QFile::link(archive, QDir(dir).filePath(QStringLiteral("AdGuardHome_linux_link.tar.gz"))));
    QVERIFY(QMetaObject::invokeMethod(&adguard, "refreshDownloads"));
    QVERIFY(QMetaObject::invokeMethod(&dnscrypt, "refreshDownloads"));
    QCOMPARE(files->count(), 1);
    QCOMPARE(files->currentData().toString(), archive);
    QCOMPARE(dnsFiles->count(), 2);
    QVERIFY(dnsFiles->findData(newArchive) >= 0);
    QVERIFY(dnsFiles->findData(dns.fileName()) >= 0);
    QVERIFY(files->findData(newArchive) < 0);
    QVERIFY(status->text().contains(QStringLiteral("must be checked again")));
    QPushButton *inspect = nullptr;
    for (auto *button : adguard.findChildren<QPushButton *>()) {
        if (button->text() == QStringLiteral("Inspect selected download"))
            inspect = button;
    }
    QVERIFY(inspect && inspect->isEnabled());
    inspect->click();
    QLabel *report = nullptr;
    for (auto *label : adguard.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("Archive inspection result"))
            report = label;
    }
    QVERIFY(report);
    QTRY_VERIFY_WITH_TIMEOUT(report->text().startsWith(QStringLiteral("Inspection failed:")), 7000);
    QVERIFY(QFile::remove(archive));
    QVERIFY(QMetaObject::invokeMethod(&adguard, "refreshDownloads"));
    QCOMPARE(files->count(), 0);
    QVERIFY(!inspect->isEnabled());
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

    ServiceBackend backend{InitSystem::Systemd, QStringLiteral("/bin/true")};
    backend.authorizationProgram = QStringLiteral("/bin/true");
    dnscrypt.setBackend(backend);
    QPushButton *dnsInstall = nullptr;
    for (auto *button : dnscrypt.findChildren<QPushButton *>()) {
        if (button->text().startsWith(QStringLiteral("Install inspected archive")))
            dnsInstall = button;
    }
    QVERIFY(dnsInstall && dnsInstall->isEnabled());
    QString dnsConfirmation;
    QTimer::singleShot(0, [&dnsConfirmation] {
        auto *dialog = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
        if (dialog) {
            dnsConfirmation = dialog->text();
            dialog->reject();
        }
    });
    dnsInstall->click();
    QVERIFY(dnsConfirmation.contains(QStringLiteral("validates snapshots")));
    QVERIFY(dnsConfirmation.contains(QStringLiteral("resolver caches")));
    backend.init = InitSystem::SysVinit;
    dnscrypt.setBackend(backend);
    QString sysvConfirmation;
    QTimer::singleShot(0, [&sysvConfirmation] {
        auto *dialog = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
        if (dialog) {
            sysvConfirmation = dialog->text();
            dialog->reject();
        }
    });
    dnsInstall->click();
    QVERIFY(sysvConfirmation.contains(QStringLiteral("SysVinit")));
    QVERIFY(sysvConfirmation.contains(QStringLiteral("validates snapshots")));
    backend.init = InitSystem::OpenRC;
    dnscrypt.setBackend(backend);
    QString openrcConfirmation;
    QTimer::singleShot(0, [&openrcConfirmation] {
        auto *dialog = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
        if (dialog) {
            openrcConfirmation = dialog->text();
            dialog->reject();
        }
    });
    dnsInstall->click();
    QVERIFY(openrcConfirmation.contains(QStringLiteral("OpenRC")));
    QVERIFY(openrcConfirmation.contains(QStringLiteral("validates snapshots")));
    backend.init = InitSystem::Systemd;
    card.setBackend(backend);
    QPushButton *install = nullptr;
    for (auto *button : card.findChildren<QPushButton *>()) {
        if (button->text().startsWith(QStringLiteral("Install inspected archive")))
            install = button;
    }
    QVERIFY(install);
    QVERIFY(install->isEnabled());
    QString confirmation;
    QTimer::singleShot(0, [&confirmation] {
        auto *dialog = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
        if (dialog) {
            confirmation = dialog->text();
            dialog->reject();
        }
    });
    install->click();
    QVERIFY(confirmation.contains(QStringLiteral("Unverified: no signature found.")));
    QVERIFY(confirmation.contains(QStringLiteral("SHA-256:")));
    QVERIFY(confirmation.contains(QStringLiteral("required service-manager tools")));
    QVERIFY(confirmation.contains(QStringLiteral("cannot establish service ownership")));

    if (QFileInfo(QStringLiteral("/usr/bin/gpgv")).isExecutable()) {
        const QString invalidSignature = directory.filePath(QStringLiteral("bad-signature.tar.gz"));
        QVERIFY(TestArchive::make(invalidSignature,
                                  {{"AdGuardHome/AdGuardHome", TestArchive::elf()},
                                   {"AdGuardHome/AdGuardHome.sig", "invalid signature"}}));
        QVERIFY(QMetaObject::invokeMethod(&card, "inspect", Qt::DirectConnection,
                                          Q_ARG(QString, invalidSignature)));
        QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("SIGNATURE NOT VERIFIED")), 10000);
        QVERIFY(!install->isEnabled());
    }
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

void UiTest::authorizedPortRecheck()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString authorization = directory.filePath(QStringLiteral("authorize"));
    QFile script(authorization);
    QVERIFY(script.open(QIODevice::WriteOnly));
    QVERIFY(script.write("#!/bin/sh\necho '0 0 0 0'\n") > 0);
    script.close();
    QVERIFY(script.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    ServiceBackend backend;
    backend.authorizationProgram = authorization;
    backend.privilegedHelper = QStringLiteral("/bin/true");
    PortCheckCard card(backend);
    auto *ordinary = card.findChildren<QPushButton *>().at(0);
    auto *authorized = card.findChildren<QPushButton *>().at(1);
    auto *address = card.findChild<QLineEdit *>();
    QLabel *result = nullptr;
    for (auto *label : card.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("DNS port check result"))
            result = label;
    }
    QVERIFY(ordinary && authorized && address && result);
    authorized->setEnabled(true);
    QTimer::singleShot(0, [] {
        if (auto *dialog = qobject_cast<QMessageBox *>(QApplication::activeModalWidget()))
            dialog->button(QMessageBox::Yes)->click();
    });
    authorized->click();
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("TCP: Available")), 7000);
    QVERIFY(result->text().contains(QStringLiteral("Checked with authorization")));
    QVERIFY(!ordinary->isEnabled());
    QVERIFY(authorized->isEnabled());
    QCOMPARE(authorized->text(), QStringLiteral("Check again with authorization…"));
    const QString previous = result->text();
    ordinary->click();
    QCOMPARE(result->text(), previous);
    QTimer::singleShot(0, [] {
        if (auto *dialog = qobject_cast<QMessageBox *>(QApplication::activeModalWidget()))
            dialog->button(QMessageBox::No)->click();
    });
    authorized->click();
    QCOMPARE(result->text(), previous);
    QVERIFY(authorized->isEnabled());
    QVERIFY(script.open(QIODevice::WriteOnly | QIODevice::Truncate));
    QVERIFY(script.write("#!/bin/sh\necho '1 98 0 0'\n") > 0);
    script.close();
    QTimer::singleShot(0, [] {
        if (auto *dialog = qobject_cast<QMessageBox *>(QApplication::activeModalWidget()))
            dialog->button(QMessageBox::Yes)->click();
    });
    authorized->click();
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("TCP: In use")), 7000);
    QVERIFY(!ordinary->isEnabled());
    QVERIFY(authorized->isEnabled());
    address->setText(QStringLiteral("127.0.0.2"));
    QCOMPARE(result->text(), QStringLiteral("Not checked."));
    QVERIFY(ordinary->isEnabled());
    QVERIFY(!authorized->isEnabled());
    QCOMPARE(ordinary->text(), QStringLiteral("Check TCP and UDP"));
}

void UiTest::authorizedPortDiagnostics()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString authorization = directory.filePath(QStringLiteral("authorize"));
    ServiceBackend backend;
    backend.authorizationProgram = authorization;
    backend.privilegedHelper = QStringLiteral("/bin/true");
    const QList<QPair<QByteArray, QString>> cases{
        {"echo '0 0 0 0'; exit 0", QStringLiteral("TCP: Available")},
        {"echo '2 13 2 13'; exit 0", QStringLiteral("permission denied even after authorization")},
        {"exit 126", QStringLiteral("authentication dialog was dismissed")},
        {"echo 'private diagnostic' >&2; exit 127", QStringLiteral("could not authorize or execute")},
        {"exit 77", QStringLiteral("did not receive administrator privileges")},
        {"exit 64", QStringLiteral("helper rejected")},
        {"echo garbage; exit 0", QStringLiteral("unrecognized port-check response")},
        {"echo 'symbol lookup error: private diagnostic' >&2; exit 127",
         QStringLiteral("runtime libraries could not be loaded")}
    };
    for (const auto &test : cases) {
        QFile script(authorization);
        QVERIFY(script.open(QIODevice::WriteOnly | QIODevice::Truncate));
        QVERIFY(script.write("#!/bin/sh\n" + test.first + "\n") > 0);
        script.close();
        QVERIFY(script.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
        PortCheckCard card(backend);
        QPushButton *authorize = nullptr;
        QLabel *result = nullptr;
        for (auto *button : card.findChildren<QPushButton *>()) {
            if (button->text() == QStringLiteral("Check with authorization…"))
                authorize = button;
        }
        for (auto *label : card.findChildren<QLabel *>()) {
            if (label->accessibleName() == QStringLiteral("DNS port check result"))
                result = label;
        }
        QVERIFY(authorize && result);
        authorize->setEnabled(true);
        QTimer::singleShot(0, [] {
            if (auto *dialog = qobject_cast<QMessageBox *>(QApplication::activeModalWidget()))
                dialog->button(QMessageBox::Yes)->click();
        });
        authorize->click();
        QTRY_VERIFY2_WITH_TIMEOUT(result->text().contains(test.second),
                                 qPrintable(result->text()), 7000);
        QVERIFY(!result->text().contains(QStringLiteral("private diagnostic")));
        if (test.first.contains("exit 127"))
            QVERIFY(result->text().contains(QStringLiteral("Exit code: 127")));
    }
}

void UiTest::releaseArchitectureSelection()
{
    QCOMPARE(releaseArchiveName(ServiceId::AdGuardHome, QStringLiteral("x86_64"), QStringLiteral("v1.2.3")),
             QStringLiteral("AdGuardHome_linux_amd64.tar.gz"));
    QCOMPARE(releaseArchiveName(ServiceId::DnscryptProxy, QStringLiteral("arm64"), QStringLiteral("2.1.22")),
             QStringLiteral("dnscrypt-proxy-linux_arm64-2.1.22.tar.gz"));
    QCOMPARE(releaseArchiveName(ServiceId::AdGuardHome, QStringLiteral("i386"), QStringLiteral("v1.2.3")),
             QStringLiteral("AdGuardHome_linux_386.tar.gz"));
    QCOMPARE(releaseArchiveName(ServiceId::DnscryptProxy, QStringLiteral("x86_64"), QStringLiteral("v2.1.22")),
             QStringLiteral("dnscrypt-proxy-linux_x86_64-2.1.22.tar.gz"));
    QVERIFY(releaseArchiveName(ServiceId::AdGuardHome, QStringLiteral("arm"), QStringLiteral("v1.2.3")).isEmpty());
    QVERIFY(releaseArchiveName(ServiceId::DnscryptProxy, QStringLiteral("unknown"), QStringLiteral("v2.1.22")).isEmpty());
    QVERIFY(releaseArchiveName(ServiceId::DnscryptProxy, QStringLiteral("x86_64"), QStringLiteral("latest")).isEmpty());
}

void UiTest::dnscryptReleaseArchitecture()
{
    if (QSysInfo::currentCpuArchitecture() != QLatin1String("x86_64"))
        QSKIP("Fixture describes an x86-64 release.");
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));
    int requests = 0;
    QByteArray payload = R"({"tag_name":"2.1.22","draft":false,"prerelease":false,"assets":[{"name":"dnscrypt-proxy-linux_x86_64-2.1.21.tar.gz","browser_download_url":"https://github.com/test/old.tar.gz"},{"name":"dnscrypt-proxy-linux_arm64-2.1.22.tar.gz","browser_download_url":"https://github.com/test/arm.tar.gz"},{"name":"dnscrypt-proxy-linux_x86_64-2.1.22.tar.gz","browser_download_url":"https://github.com/test/correct.tar.gz"}]})";
    connect(&server, &QTcpServer::newConnection, &server, [&] {
        auto *socket = server.nextPendingConnection();
        connect(socket, &QTcpSocket::readyRead, socket, [&, socket] {
            socket->readAll();
            ++requests;
            socket->write("HTTP/1.1 200 OK\r\nContent-Length: " + QByteArray::number(payload.size())
                          + "\r\nConnection: close\r\n\r\n" + payload);
            socket->disconnectFromHost();
        });
    });
    ReleaseCard card(QStringLiteral("dnscrypt-proxy releases"),
                     QUrl(QStringLiteral("http://127.0.0.1:%1/latest").arg(server.serverPort())),
                     QStringLiteral("https://github.com/DNSCrypt/dnscrypt-proxy/releases"));
    auto *check = card.findChildren<QPushButton *>().at(0);
    auto *download = card.findChildren<QPushButton *>().at(1);
    QLabel *result = nullptr;
    for (auto *label : card.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("Latest release result"))
            result = label;
    }
    QVERIFY(result);
    check->click();
    QTRY_VERIFY_WITH_TIMEOUT(download->isEnabled(), 7000);
    QVERIFY(result->text().contains(QStringLiteral("Selected matching archive: dnscrypt-proxy-linux_x86_64-2.1.22.tar.gz")));

    payload = R"({"tag_name":"2.1.22","draft":false,"prerelease":false,"assets":[{"name":"dnscrypt-proxy-linux_x86_64-2.1.22.tar.gz","browser_download_url":"https://github.com/test/one.tar.gz"},{"name":"dnscrypt-proxy-linux_x86_64-2.1.22.tar.gz","browser_download_url":"https://github.com/test/two.tar.gz"}]})";
    check->click();
    QTRY_COMPARE_WITH_TIMEOUT(requests, 2, 7000);
    QTRY_VERIFY_WITH_TIMEOUT(check->isEnabled(), 7000);
    QVERIFY(!download->isEnabled());
    QVERIFY(result->text().contains(QStringLiteral("No unique matching archive")));
}

void UiTest::releaseChecks()
{
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));
    int status = 200;
    int requests = 0;
    QByteArray payload = R"({"tag_name":"v1.2.3","draft":false,"prerelease":false,"body":"<b>Configuration changed</b>"})";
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
    QPushButton *notes = nullptr;
    for (auto *candidate : card.findChildren<QPushButton *>()) {
        if (candidate->text() == QStringLiteral("Read latest release notes…"))
            notes = candidate;
    }
    QVERIFY(notes && notes->isEnabled());
    QTimer::singleShot(0, [] {
        auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
        QVERIFY(dialog);
        QTimer::singleShot(0, dialog, &QDialog::accept);
        auto *text = dialog->findChild<QPlainTextEdit *>();
        QVERIFY(text && text->isReadOnly());
        QCOMPARE(text->toPlainText(), QStringLiteral("<b>Configuration changed</b>"));
    });
    notes->click();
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
    QVERIFY(!notes->isEnabled());
    QVERIFY(!lastRequest.toLower().contains("cookie:"));

    status = 302;
    button->click();
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("Redirects are not followed")), 7000);
    QCOMPARE(requests, 3);

    status = 429;
    button->click();
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("rate-limited")), 7000);

    status = 503;
    button->click();
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("HTTP 503")), 7000);

    status = 200;
    payload = R"({"tag_name":"v1.2.3\n","draft":false,"prerelease":false})";
    button->click();
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("unrecognized response")), 7000);

    payload = QByteArray(262145, 'x');
    button->click();
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("too large")), 7000);
    QVERIFY(button->isEnabled());
    server.close();
    button->click();
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("network error")), 7000);
    QVERIFY(!result->text().contains(url.toString()));
}

void UiTest::changelogReview()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString snapshotPath = directory.filePath(QStringLiteral("reviewed.txt"));
    ChangelogNetwork network;
    network.body = "# Version 1.0.0\n- Original\n";
    ChangelogDialog dialog(&network, nullptr, snapshotPath);
    QPlainTextEdit *current = nullptr;
    QPlainTextEdit *reviewed = nullptr;
    QLabel *status = nullptr;
    QPushButton *fetch = nullptr;
    QPushButton *mark = nullptr;
    for (auto *edit : dialog.findChildren<QPlainTextEdit *>()) {
        if (edit->accessibleName() == QStringLiteral("Current upstream changelog"))
            current = edit;
        if (edit->accessibleName() == QStringLiteral("Last reviewed changelog"))
            reviewed = edit;
    }
    for (auto *label : dialog.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("Changelog review status"))
            status = label;
    }
    for (auto *button : dialog.findChildren<QPushButton *>()) {
        if (button->text() == QStringLiteral("Check changelog online"))
            fetch = button;
        if (button->text() == QStringLiteral("Mark current snapshot reviewed"))
            mark = button;
    }
    QVERIFY(current && reviewed && status && fetch && mark);
    QCOMPARE(network.requests, 0);
    QVERIFY(!mark->isEnabled());
    fetch->click();
    QTRY_VERIFY(mark->isEnabled());
    QCOMPARE(network.lastRequest.url(),
             QUrl(QStringLiteral("https://raw.githubusercontent.com/DNSCrypt/dnscrypt-proxy/master/ChangeLog")));
    QCOMPARE(network.lastRequest.attribute(QNetworkRequest::RedirectPolicyAttribute).toInt(),
             int(QNetworkRequest::ManualRedirectPolicy));
    QCOMPARE(current->toPlainText(), QString::fromUtf8(network.body));
    QVERIFY(status->text().contains(QStringLiteral("No previous snapshot")));
    mark->click();
    QCOMPARE(reviewed->toPlainText(), current->toPlainText());
    QFile snapshot(snapshotPath);
    QVERIFY(snapshot.open(QIODevice::ReadOnly));
    QCOMPARE(snapshot.readAll(), network.body);
    snapshot.close();
    {
        ChangelogDialog reopened(&network, nullptr, snapshotPath);
        bool found = false;
        for (auto *edit : reopened.findChildren<QPlainTextEdit *>()) {
            if (edit->accessibleName() == QStringLiteral("Last reviewed changelog")) {
                QCOMPARE(edit->toPlainText(), QString::fromUtf8(network.body));
                found = true;
            }
        }
        QVERIFY(found);
    }

    network.body = "# Version 1.1.0\n- New\n# Version 1.0.0\n- Amended\n";
    fetch->click();
    QTRY_VERIFY(status->text().contains(QStringLiteral("changed since")));
    QVERIFY(reviewed->toPlainText().contains(QStringLiteral("Original")));
    QVERIFY(current->toPlainText().contains(QStringLiteral("Amended")));
    QVERIFY(snapshot.open(QIODevice::ReadOnly));
    QCOMPARE(snapshot.readAll(), QByteArray("# Version 1.0.0\n- Original\n"));
    snapshot.close();
    network.status = 302;
    fetch->click();
    QTRY_VERIFY(status->text().contains(QStringLiteral("could not be fetched")));
    QVERIFY(!mark->isEnabled());
    QVERIFY(reviewed->toPlainText().contains(QStringLiteral("Original")));
    network.status = 200;
    network.body = QByteArray(1024 * 1024 + 1, 'x');
    fetch->click();
    QTRY_VERIFY(status->text().contains(QStringLiteral("exceeds 1 MiB")));
    QVERIFY(!mark->isEnabled());
    network.body = QByteArray("\xff", 1);
    fetch->click();
    QTRY_VERIFY(status->text().contains(QStringLiteral("could not be fetched")));
    QVERIFY(!mark->isEnabled());
    network.body = "# Version 1.1.0\n- Updated\n";
    ChangelogDialog unwritable(&network, nullptr, snapshotPath + QStringLiteral("/reviewed.txt"));
    QPushButton *otherFetch = nullptr;
    QPushButton *otherMark = nullptr;
    QLabel *otherStatus = nullptr;
    for (auto *button : unwritable.findChildren<QPushButton *>()) {
        if (button->text() == QStringLiteral("Check changelog online"))
            otherFetch = button;
        if (button->text() == QStringLiteral("Mark current snapshot reviewed"))
            otherMark = button;
    }
    for (auto *label : unwritable.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("Changelog review status"))
            otherStatus = label;
    }
    QVERIFY(otherFetch && otherMark && otherStatus);
    otherFetch->click();
    QTRY_VERIFY(otherMark->isEnabled());
    otherMark->click();
    QVERIFY(otherStatus->text().contains(QStringLiteral("Could not save")));
    QVERIFY(snapshot.open(QIODevice::ReadOnly));
    QCOMPARE(snapshot.readAll(), QByteArray("# Version 1.0.0\n- Original\n"));
}

void UiTest::releaseDownloadConfirmation()
{
    if (QSysInfo::currentCpuArchitecture() != QLatin1String("x86_64"))
        QSKIP("Fixture describes an x86-64 release.");
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));
    int requests = 0;
    QByteArray payload =
        R"({"tag_name":"v1.2.3","draft":false,"prerelease":false,"assets":[{"name":"AdGuardHome_linux_arm64.tar.gz","browser_download_url":"https://github.com/AdguardTeam/AdGuardHome/releases/download/v1.2.3/AdGuardHome_linux_arm64.tar.gz"},{"name":"AdGuardHome_linux_amd64.tar.gz","browser_download_url":"https://github.com/AdguardTeam/AdGuardHome/releases/download/v1.2.3/AdGuardHome_linux_amd64.tar.gz"}]})";
    connect(&server, &QTcpServer::newConnection, &server, [&] {
        auto *socket = server.nextPendingConnection();
        connect(socket, &QTcpSocket::readyRead, socket, [&, socket] {
            socket->readAll();
            ++requests;
            socket->write("HTTP/1.1 200 OK\r\nContent-Length: " + QByteArray::number(payload.size())
                          + "\r\nConnection: close\r\n\r\n" + payload);
            socket->disconnectFromHost();
        });
    });
    ReleaseCard card(QStringLiteral("AdGuard Home releases"),
                     QUrl(QStringLiteral("http://127.0.0.1:%1/latest").arg(server.serverPort())),
                     QStringLiteral("https://github.com/AdguardTeam/AdGuardHome/releases"));
    bool linkFound = false;
    for (const auto *label : card.findChildren<QLabel *>())
        linkFound |= label->openExternalLinks()
            && label->text().contains(QStringLiteral("https://github.com/AdguardTeam/AdGuardHome/releases"));
    QVERIFY(linkFound);
    auto *check = card.findChildren<QPushButton *>().at(0);
    auto *download = card.findChildren<QPushButton *>().at(1);
    check->click();
    QTRY_VERIFY_WITH_TIMEOUT(download->isEnabled(), 7000);
    QLabel *result = nullptr;
    for (auto *label : card.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("Latest release result"))
            result = label;
    }
    QVERIFY(result);
    QVERIFY(result->text().contains(QStringLiteral("System architecture: x86_64")));
    QVERIFY(result->text().contains(QStringLiteral("Selected matching archive: AdGuardHome_linux_amd64.tar.gz")));
    QCOMPARE(requests, 1);
    QTimer::singleShot(0, [] {
        if (auto *dialog = qobject_cast<QMessageBox *>(QApplication::activeModalWidget()))
            dialog->done(QMessageBox::No);
    });
    download->click();
    QCOMPARE(requests, 1);
    QVERIFY(download->isEnabled());
    payload = R"({"tag_name":"v1.2.3","draft":false,"prerelease":false,"assets":[{"name":"AdGuardHome_linux_arm64.tar.gz","browser_download_url":"https://github.com/test/arm64.tar.gz"}]})";
    check->click();
    QTRY_COMPARE_WITH_TIMEOUT(requests, 2, 7000);
    QTRY_VERIFY_WITH_TIMEOUT(check->isEnabled(), 7000);
    QVERIFY(!download->isEnabled());
    QVERIFY(result->text().contains(QStringLiteral("No unique matching archive")));
    payload = R"({"draft":true})";
    check->click();
    QTRY_COMPARE_WITH_TIMEOUT(requests, 3, 7000);
    QTRY_VERIFY_WITH_TIMEOUT(check->isEnabled(), 7000);
    QVERIFY(!download->isEnabled());
}

void UiTest::downloadProgress()
{
    if (QSysInfo::currentCpuArchitecture() != QLatin1String("x86_64"))
        QSKIP("Fixture describes an x86-64 release.");
    QTemporaryDir home;
    QVERIFY(home.isValid());
    const QByteArray oldHome = qgetenv("HOME");
    const bool hadHome = qEnvironmentVariableIsSet("HOME");
    const auto restoreHome = qScopeGuard([&] {
        if (hadHome)
            qputenv("HOME", oldHome);
        else
            qunsetenv("HOME");
    });
    QVERIFY(qputenv("HOME", home.path().toUtf8()));
    ProgressNetwork network;
    ReleaseCard card(QStringLiteral("AdGuard Home releases"),
                     QUrl(QStringLiteral("https://api.github.com/test")),
                     QStringLiteral("https://github.com/AdguardTeam/AdGuardHome/releases"),
                     nullptr, &network);
    auto *check = card.findChildren<QPushButton *>().at(0);
    auto *download = card.findChildren<QPushButton *>().at(1);
    auto *progress = card.findChild<QProgressBar *>();
    QVERIFY(progress);
    QVERIFY(progress->isHidden());
    check->click();
    QTRY_VERIFY_WITH_TIMEOUT(download->isEnabled(), 7000);
    QTimer::singleShot(0, [] {
        if (auto *dialog = qobject_cast<QMessageBox *>(QApplication::activeModalWidget()))
            dialog->button(QMessageBox::Yes)->click();
    });
    download->click();
    QVERIFY(network.current);
    QVERIFY(!progress->isHidden());
    QCOMPARE(progress->minimum(), 0);
    QCOMPARE(progress->maximum(), 0);
    network.current->report(50, 200);
    QCOMPARE(progress->maximum(), 100);
    QCOMPARE(progress->value(), 25);
    QVERIFY(progress->format().contains(QStringLiteral("archive")));
    network.current->report(60, -1);
    QCOMPARE(progress->maximum(), 0);
    network.current->redirect(QUrl(QStringLiteral("https://release-assets.githubusercontent.com/test")));
    QVERIFY(network.current);
    QCOMPARE(progress->maximum(), 0);
    network.current->report(75, 100);
    QCOMPARE(progress->value(), 75);
    network.current->fail();
    QVERIFY(progress->isHidden());
    QVERIFY(download->isEnabled());
}

void UiTest::verifiedDownloadRetained()
{
    if (QSysInfo::currentCpuArchitecture() != QLatin1String("x86_64"))
        QSKIP("Fixture describes an x86-64 release.");
    QFile archive(qEnvironmentVariable("DNS_TEST_ADGUARD_ARCHIVE"));
    if (!archive.open(QIODevice::ReadOnly) || !QFileInfo(QStringLiteral("/usr/bin/gpgv")).isExecutable())
        QSKIP("Official AdGuard fixture and gpgv were not provided.");
    QTemporaryDir home;
    QVERIFY(home.isValid());
    const QByteArray oldHome = qgetenv("HOME");
    const bool hadHome = qEnvironmentVariableIsSet("HOME");
    const auto restoreHome = qScopeGuard([&] {
        if (hadHome)
            qputenv("HOME", oldHome);
        else
            qunsetenv("HOME");
    });
    QVERIFY(qputenv("HOME", home.path().toUtf8()));
    FixtureNetwork network;
    network.archive = archive.readAll();
    QVERIFY(!network.archive.isEmpty());
    QString savedPath;
    {
        ReleaseCard card(QStringLiteral("AdGuard Home releases"),
                         QUrl(QStringLiteral("https://api.github.com/test")),
                         QStringLiteral("https://github.com/AdguardTeam/AdGuardHome/releases"),
                         nullptr, &network);
        auto *check = card.findChildren<QPushButton *>().at(0);
        auto *download = card.findChildren<QPushButton *>().at(1);
        auto *progress = card.findChild<QProgressBar *>();
        QVERIFY(progress);
        QLabel *result = nullptr;
        for (auto *label : card.findChildren<QLabel *>()) {
            if (label->accessibleName() == QStringLiteral("Latest release result"))
                result = label;
        }
        QVERIFY(result);
        check->click();
        QTRY_VERIFY_WITH_TIMEOUT(download->isEnabled(), 7000);
        QTimer::singleShot(0, [] {
            if (auto *dialog = qobject_cast<QMessageBox *>(QApplication::activeModalWidget()))
                dialog->button(QMessageBox::Yes)->click();
        });
        download->click();
        QTRY_VERIFY_WITH_TIMEOUT(check->isEnabled(), 15000);
        QVERIFY2(result->text().contains(QStringLiteral("AdGuard executable signature verified")),
                 qPrintable(result->text()));
        QVERIFY(progress->isHidden());
        const QStringList folders = QDir(home.path()).entryList(
            {QStringLiteral("dns-control-download-*")}, QDir::Dirs | QDir::NoDotAndDotDot);
        QCOMPARE(folders.size(), 1);
        savedPath = QDir(home.path()).filePath(folders.first()
                                               + QStringLiteral("/AdGuardHome_linux_amd64.tar.gz"));
        QVERIFY(result->text().contains(savedPath));
        QVERIFY(QFileInfo::exists(savedPath));
    }
    QFile retained(savedPath);
    QVERIFY(retained.open(QIODevice::ReadOnly));
    QCOMPARE(retained.readAll(), network.archive);
    network.archive.replace(0, 8, QByteArray("invalid!"));
    {
        ReleaseCard card(QStringLiteral("AdGuard Home releases"),
                         QUrl(QStringLiteral("https://api.github.com/test")),
                         QStringLiteral("https://github.com/AdguardTeam/AdGuardHome/releases"),
                         nullptr, &network);
        auto *check = card.findChildren<QPushButton *>().at(0);
        auto *download = card.findChildren<QPushButton *>().at(1);
        QLabel *result = nullptr;
        for (auto *label : card.findChildren<QLabel *>()) {
            if (label->accessibleName() == QStringLiteral("Latest release result"))
                result = label;
        }
        QVERIFY(result);
        check->click();
        QTRY_VERIFY_WITH_TIMEOUT(download->isEnabled(), 7000);
        QTimer::singleShot(0, [] {
            if (auto *dialog = qobject_cast<QMessageBox *>(QApplication::activeModalWidget()))
                dialog->button(QMessageBox::Yes)->click();
        });
        download->click();
        QTRY_VERIFY_WITH_TIMEOUT(check->isEnabled(), 15000);
        QVERIFY(result->text().contains(QStringLiteral("signature verification failed")));
    }
    QCOMPARE(QDir(home.path()).entryList({QStringLiteral("dns-control-download-*")},
                                        QDir::Dirs | QDir::NoDotAndDotDot).size(), 1);
    QVERIFY(QFileInfo::exists(savedPath));
    QVERIFY(qputenv("HOME", home.filePath(QStringLiteral("missing-home")).toUtf8()));
    {
        ReleaseCard card(QStringLiteral("AdGuard Home releases"),
                         QUrl(QStringLiteral("https://api.github.com/test")),
                         QStringLiteral("https://github.com/AdguardTeam/AdGuardHome/releases"),
                         nullptr, &network);
        auto *check = card.findChildren<QPushButton *>().at(0);
        auto *download = card.findChildren<QPushButton *>().at(1);
        QLabel *result = nullptr;
        for (auto *label : card.findChildren<QLabel *>()) {
            if (label->accessibleName() == QStringLiteral("Latest release result"))
                result = label;
        }
        QVERIFY(result);
        check->click();
        QTRY_VERIFY_WITH_TIMEOUT(download->isEnabled(), 7000);
        QTimer::singleShot(0, [] {
            if (auto *dialog = qobject_cast<QMessageBox *>(QApplication::activeModalWidget()))
                dialog->button(QMessageBox::Yes)->click();
        });
        download->click();
        QVERIFY(result->text().contains(QStringLiteral("Could not create a private download folder")));
        QVERIFY(download->isEnabled());
    }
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

void UiTest::configurationArchiveSample()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString archive = directory.filePath(QStringLiteral("release.tar.gz"));
    const QByteArray sample("# Official release sample\nlisten_addresses = ['127.0.0.1:53']\n");
    QVERIFY(TestArchive::make(archive, {{"linux-x86_64/example-dnscrypt-proxy.toml", sample}}));
    QFile file(archive);
    QVERIFY(file.open(QIODevice::ReadOnly));
    const QString digest = QString::fromLatin1(
        QCryptographicHash::hash(file.readAll(), QCryptographicHash::Sha256).toHex());
    ConfigDraftDialog dialog;
    dialog.loadArchiveSample(archive, digest);
    QPlainTextEdit *editor = nullptr;
    for (auto *edit : dialog.findChildren<QPlainTextEdit *>()) {
        if (edit->accessibleName() == QStringLiteral("dnscrypt-proxy configuration draft"))
            editor = edit;
    }
    QVERIFY(editor);
    QTRY_VERIFY_WITH_TIMEOUT(editor->isEnabled(), 7000);
    QCOMPARE(editor->toPlainText(), QString::fromUtf8(sample));
    QPushButton *check = nullptr;
    for (auto *button : dialog.findChildren<QPushButton *>()) {
        if (button->text() == QStringLiteral("Check draft…"))
            check = button;
    }
    QVERIFY(check && check->isEnabled());
    QString snapshotPath;
    QTimer::singleShot(0, [&] {
        auto *window = qobject_cast<QDialog *>(QApplication::activeModalWidget());
        QVERIFY(window);
        auto *card = window->findChild<ConfigCheckCard *>();
        QVERIFY(card);
        bool foundArchive = false;
        bool foundSnapshot = false;
        for (auto *edit : card->findChildren<QLineEdit *>()) {
            if (edit->accessibleName() == QStringLiteral("dnscrypt-proxy executable path")) {
                QCOMPARE(edit->text(), archive);
                QVERIFY(!edit->isEnabled());
                foundArchive = true;
            } else if (edit->accessibleName() == QStringLiteral("dnscrypt-proxy configuration path")) {
                QVERIFY(!edit->isEnabled());
                snapshotPath = edit->text();
                QFile snapshot(edit->text());
                QVERIFY(snapshot.open(QIODevice::ReadOnly));
                QCOMPARE(snapshot.readAll(), sample);
                foundSnapshot = true;
            }
        }
        QVERIFY(foundArchive && foundSnapshot);
        window->accept();
    });
    check->click();
    QVERIFY(!snapshotPath.isEmpty());
    QVERIFY(!QFileInfo::exists(snapshotPath));
    ConfigDraftDialog changed;
    changed.loadArchiveSample(archive, QString(64, QLatin1Char('0')));
    QLabel *status = nullptr;
    for (auto *label : changed.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("Draft status"))
            status = label;
    }
    QVERIFY(status);
    QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith(QStringLiteral("Could not load the sample")), 7000);
}

void UiTest::structuredSettings()
{
    QPlainTextEdit editor;
    QString original = QString::fromUtf8(
        "#############\n# Global #\n#############\n"
        "# comment\n\"a.b\" = 1 # keep\n[a]\nb = 2\n"
        "message = 'caf\xc3\xa9'\nvalues = [\n  'one',\n  'two',\n]\n"
        "commented = [\n  'one', # keep this comment\n]\n");
    editor.setPlainText(original);
    ConfigSettings settings(&editor);
    settings.show();
    settings.refresh();
    auto *sections = settings.findChild<QTabWidget *>();
    QVERIFY(sections);
    bool foundHeading = false;
    for (int i = 0; i < sections->count(); ++i)
        foundHeading |= sections->tabText(i) == QStringLiteral("Global");
    QVERIFY(foundHeading);
    const auto find = [&settings](const QString &name) -> QTreeWidgetItem * {
        for (auto *tree : settings.findChildren<QTreeWidget *>()) {
            const auto items = tree->findItems(name, Qt::MatchExactly, 0);
            if (!items.isEmpty())
                return items.first();
        }
        return nullptr;
    };
    auto *dotted = find(QStringLiteral("\"a.b\""));
    auto *nested = find(QStringLiteral("\"a\".\"b\""));
    QVERIFY(dotted && nested && dotted != nested);
    auto edit = [](QTreeWidgetItem *item, const QString &value) {
        QTimer::singleShot(0, [value] {
            auto *dialog = qobject_cast<QInputDialog *>(QApplication::activeModalWidget());
            QVERIFY(dialog);
            dialog->setTextValue(value);
            dialog->accept();
        });
        QVERIFY(QMetaObject::invokeMethod(item->treeWidget(), "itemDoubleClicked",
                                          Qt::DirectConnection,
                                          Q_ARG(QTreeWidgetItem *, item), Q_ARG(int, 0)));
        QCoreApplication::processEvents();
    };
    edit(dotted, QStringLiteral("3"));
    QCOMPARE(editor.toPlainText(), original.replace(QStringLiteral("\"a.b\" = 1"),
                                                     QStringLiteral("\"a.b\" = 3")));
    nested = find(QStringLiteral("\"a\".\"b\""));
    QVERIFY(nested);
    const QString before = editor.toPlainText();
    edit(nested, QStringLiteral("'wrong type'"));
    QCOMPARE(editor.toPlainText(), before);
    edit(nested, QStringLiteral("3\nother = true"));
    QCOMPARE(editor.toPlainText(), before);
    auto *values = find(QStringLiteral("\"a\".\"values\""));
    QVERIFY(values);
    edit(values, QStringLiteral("['three']"));
    QVERIFY(editor.toPlainText().contains(QStringLiteral("values = ['three']")));
    QVERIFY(editor.toPlainText().contains(QString::fromUtf8("message = 'caf\xc3\xa9'")));
    QVERIFY(editor.toPlainText().contains(QStringLiteral("# keep")));
    auto *commented = find(QStringLiteral("\"a\".\"commented\""));
    QVERIFY(commented);
    const QString withComment = editor.toPlainText();
    QVERIFY(QMetaObject::invokeMethod(commented->treeWidget(), "itemDoubleClicked",
                                      Qt::DirectConnection,
                                      Q_ARG(QTreeWidgetItem *, commented), Q_ARG(int, 0)));
    QCOMPARE(editor.toPlainText(), withComment);
    values = find(QStringLiteral("\"a\".\"values\""));
    QVERIFY(values);
    editor.moveCursor(QTextCursor::End);
    editor.insertPlainText(QStringLiteral("\n# changed elsewhere"));
    const QString changed = editor.toPlainText();
    QVERIFY(QMetaObject::invokeMethod(values->treeWidget(), "itemDoubleClicked",
                                      Qt::DirectConnection,
                                      Q_ARG(QTreeWidgetItem *, values), Q_ARG(int, 0)));
    QCOMPARE(editor.toPlainText(), changed);
    editor.setPlainText(QStringLiteral("# Keep answers\ncache = true # why\n"
                                       "# require_nolog = true\n\n## About x\n\nx = false\n"));
    settings.refresh();
    auto *essentials = qobject_cast<QTreeWidget *>(sections->widget(0));
    QVERIFY(essentials);
    const auto cache = essentials->findItems(QStringLiteral("\"cache\""), Qt::MatchExactly);
    const auto unset = essentials->findItems(QStringLiteral("\"require_nolog\""), Qt::MatchExactly);
    QVERIFY(cache.size() == 1 && unset.size() == 1);
    QVERIFY(unset.first()->isDisabled());
    auto *x = find(QStringLiteral("\"x\""));
    QVERIFY(x);
    QCOMPARE(x->text(2), QStringLiteral("About x"));
    // Click the painted switch, as a user would.
    essentials->resize(800, 400);
    sections->setCurrentIndex(0);
    const QRect row = essentials->visualItemRect(cache.first());
    QTest::mouseClick(essentials->viewport(), Qt::LeftButton, Qt::NoModifier,
                      QPoint(essentials->columnViewportPosition(1) + 20, row.center().y()));
    QCOMPARE(editor.toPlainText(), QStringLiteral("# Keep answers\ncache = false # why\n"
                                                  "# require_nolog = true\n\n## About x\n\nx = false\n"));
    QCoreApplication::processEvents();
    x = find(QStringLiteral("\"x\""));
    QVERIFY(x);
    x->setCheckState(1, Qt::Checked);
    QVERIFY(editor.toPlainText().endsWith(QStringLiteral("x = true\n")));
    QCoreApplication::processEvents();

    editor.setPlainText(QStringLiteral("invalid = ["));
    settings.refresh();
    auto *status = settings.findChild<QLabel *>();
    QVERIFY(status && status->text().contains(QStringLiteral("not valid TOML")));
}

void UiTest::structuredReleaseSample()
{
    QFile sample(qEnvironmentVariable("DNS_TEST_DNSCRYPT_SAMPLE"));
    if (!sample.open(QIODevice::ReadOnly))
        QSKIP("A dnscrypt-proxy release sample was not provided.");
    QPlainTextEdit editor;
    editor.setPlainText(QString::fromUtf8(sample.readAll()));
    ConfigSettings settings(&editor);
    settings.refresh();
    bool foundListen = false;
    bool foundHeading = false;
    for (auto *tree : settings.findChildren<QTreeWidget *>())
        foundListen |= !tree->findItems(QStringLiteral("\"listen_addresses\""), Qt::MatchExactly, 0).isEmpty();
    auto *sections = settings.findChild<QTabWidget *>();
    QVERIFY(sections);
    for (int i = 0; i < sections->count(); ++i)
        foundHeading |= sections->tabText(i) == QStringLiteral("Server Selection");
    QVERIFY(foundListen);
    QVERIFY(foundHeading);
}

void UiTest::draftListenerWarning()
{
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost, 0));
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString archive = directory.filePath(QStringLiteral("release.tar.gz"));
    const QByteArray sample = QByteArray("listen_addresses = ['127.0.0.1:")
        + QByteArray::number(server.serverPort()) + "']\n";
    QVERIFY(TestArchive::make(archive, {{"linux/example-dnscrypt-proxy.toml", sample}}));
    QFile file(archive);
    QVERIFY(file.open(QIODevice::ReadOnly));
    const QString digest = QString::fromLatin1(
        QCryptographicHash::hash(file.readAll(), QCryptographicHash::Sha256).toHex());
    ConfigDraftDialog dialog;
    dialog.loadArchiveSample(archive, digest);
    QLabel *status = nullptr;
    QPlainTextEdit *editor = nullptr;
    for (auto *label : dialog.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("Draft listen port status"))
            status = label;
    }
    for (auto *edit : dialog.findChildren<QPlainTextEdit *>()) {
        if (edit->accessibleName() == QStringLiteral("dnscrypt-proxy configuration draft"))
            editor = edit;
    }
    QVERIFY(status && editor);
    QTRY_VERIFY_WITH_TIMEOUT(status->text().contains(QStringLiteral("in use")), 7000);
    QVERIFY(status->text().contains(QStringLiteral("owning service is not identified")));
    editor->setPlainText(QStringLiteral("invalid = ["));
    QTRY_VERIFY_WITH_TIMEOUT(status->text().contains(QStringLiteral("unknown")), 7000);
    server.close();
    editor->setPlainText(QString::fromUtf8(sample));
    QTRY_VERIFY_WITH_TIMEOUT(status->text().contains(QStringLiteral("were available")), 7000);
}

void UiTest::archiveBoundCheck()
{
    if (!QFileInfo(QStringLiteral("/usr/bin/bwrap")).isExecutable()
        || QProcess::execute(QStringLiteral("/usr/bin/bwrap"),
            {QStringLiteral("--unshare-all"), QStringLiteral("--ro-bind"), QStringLiteral("/"),
             QStringLiteral("/"), QStringLiteral("--"), QStringLiteral("/bin/true")}) != 0)
        QSKIP("Unprivileged Bubblewrap namespaces are unavailable.");
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString archive = directory.filePath(QStringLiteral("release.tar.gz"));
    const QString configPath = directory.filePath(QStringLiteral("draft.toml"));
    QFile config(configPath);
    QVERIFY(config.open(QIODevice::WriteOnly));
    QCOMPARE(config.write("draft\n"), qint64(6));
    config.close();
    QFile success(QStringLiteral("/bin/true"));
    QFile failure(QStringLiteral("/bin/false"));
    QVERIFY(success.open(QIODevice::ReadOnly));
    QVERIFY(failure.open(QIODevice::ReadOnly));
    const QByteArray trueBinary = success.readAll();
    const QByteArray falseBinary = failure.readAll();
    const auto makeArchive = [&](const QByteArray &binary) {
        return TestArchive::make(archive, {{"linux/dnscrypt-proxy", binary}});
    };
    const auto digest = [&] {
        QFile file(archive);
        if (!file.open(QIODevice::ReadOnly))
            return QString();
        return QString::fromLatin1(QCryptographicHash::hash(file.readAll(),
                                                            QCryptographicHash::Sha256).toHex());
    };
    QVERIFY(makeArchive(trueBinary));
    ConfigCheckCard card;
    card.setDraftSnapshot(configPath, archive, digest());
    QLabel *result = nullptr;
    for (auto *label : card.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("Configuration check result"))
            result = label;
    }
    QVERIFY(result);
    QVERIFY(QMetaObject::invokeMethod(&card, "startCheck", Qt::DirectConnection));
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("check succeeded")), 15000);
    QVERIFY(makeArchive(falseBinary));
    QVERIFY(QMetaObject::invokeMethod(&card, "startCheck", Qt::DirectConnection));
    QTRY_VERIFY_WITH_TIMEOUT(result->text().contains(QStringLiteral("Could not extract")), 15000);
    ConfigCheckCard rejected;
    rejected.setDraftSnapshot(configPath, archive, digest());
    QLabel *failureResult = nullptr;
    for (auto *label : rejected.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("Configuration check result"))
            failureResult = label;
    }
    QVERIFY(failureResult);
    QVERIFY(QMetaObject::invokeMethod(&rejected, "startCheck", Qt::DirectConnection));
    QTRY_VERIFY_WITH_TIMEOUT(failureResult->text().contains(QStringLiteral("could not complete")), 15000);
    QVERIFY(config.open(QIODevice::ReadOnly));
    QCOMPARE(config.readAll(), QByteArray("draft\n"));
}

void UiTest::configurationDraftGuidance()
{
    ConfigDraftDialog dialog;
    auto *menuBar = dialog.findChild<QMenuBar *>();
    QVERIFY(menuBar);
    QCOMPARE(menuBar->actions().size(), 1);
    const auto actions = menuBar->actions().first()->menu()->actions();
    QCOMPARE(actions.size(), 4);
    QAction *referenceHelp = nullptr;
    for (auto *action : actions) {
        if (action->text() == QStringLiteral("Reference samples"))
            referenceHelp = action;
    }
    QVERIFY(referenceHelp);
    QString guidance;
    QTimer::singleShot(0, [&] {
        auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
        QVERIFY(box);
        guidance = box->text();
        box->accept();
    });
    referenceHelp->trigger();
    QVERIFY(guidance.contains(QStringLiteral("saved when it was working")));
    QVERIFY(guidance.contains(QStringLiteral("unedited example")));
    QVERIFY(guidance.contains(QStringLiteral("does not validate, apply or restore")));
    for (auto *button : dialog.findChildren<QPushButton *>()) {
        if (button->text() == QStringLiteral("Open reference sample…"))
            QVERIFY(button->toolTip().contains(QStringLiteral("saved working configuration")));
        if (button->text() == QStringLiteral("Compare with release example…"))
            QVERIFY(button->toolTip().contains(QStringLiteral("unedited example")));
    }
    QPlainTextEdit *editor = nullptr;
    for (auto *edit : dialog.findChildren<QPlainTextEdit *>()) {
        if (edit->accessibleName() == QStringLiteral("dnscrypt-proxy configuration draft"))
            editor = edit;
    }
    QVERIFY(editor);
    editor->setEnabled(true);
    editor->setPlainText(QStringLiteral("cache = true\n[query_log]\nformat = 'tsv'\n"
                                        "[\"<b>x\"]\ny = 1\n"));
    QTabWidget *modes = nullptr;
    QTabWidget *sections = nullptr;
    auto *settings = dialog.findChild<ConfigSettings *>();
    QVERIFY(settings);
    settings->refresh();
    for (auto *tabs : dialog.findChildren<QTabWidget *>()) {
        if (tabs->accessibleName() == QStringLiteral("Configuration editing modes"))
            modes = tabs;
        else
            sections = tabs;
    }
    QVERIFY(modes && sections);
    QVERIFY(!modes->tabToolTip(0).isEmpty() && !modes->tabToolTip(1).isEmpty());
    QCOMPARE(sections->count(), 4);
    QCOMPARE(sections->tabText(0), QStringLiteral("Essentials"));
    for (int i = 0; i < sections->count(); ++i) {
        QVERIFY(!sections->tabToolTip(i).isEmpty());
        QVERIFY(!sections->tabToolTip(i).contains(QStringLiteral("<b>x")));
        if (sections->tabText(i).contains(QStringLiteral("query_log")))
            QVERIFY(sections->tabToolTip(i).contains(QStringLiteral("browsing activity")));
    }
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
    QPushButton *prepare = nullptr;
    for (auto *button : dialog.findChildren<QPushButton *>()) {
        if (button->text() == QStringLiteral("Open file…"))
            open = button;
        if (button->text() == QStringLiteral("Save new copy…"))
            save = button;
        if (button->text() == QStringLiteral("Prepare initial system configuration…"))
            prepare = button;
    }
    QVERIFY(open && save && prepare);
    QVERIFY(!prepare->isEnabled());
    QTimer::singleShot(0, [&] {
        auto *chooser = qobject_cast<QFileDialog *>(QApplication::activeModalWidget());
        QVERIFY(chooser);
        chooser->selectFile(source);
        QMetaObject::invokeMethod(chooser, "accept");
    });
    open->click();
    QVERIFY(save->isEnabled());
    QVERIFY(prepare->isEnabled());
    QPlainTextEdit *editor = nullptr;
    for (auto *candidate : dialog.findChildren<QPlainTextEdit *>()) {
        if (candidate->accessibleName() == QStringLiteral("dnscrypt-proxy configuration draft"))
            editor = candidate;
    }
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
    QPlainTextEdit *editor = nullptr;
    for (auto *candidate : dialog.findChildren<QPlainTextEdit *>()) {
        if (candidate->accessibleName() == QStringLiteral("dnscrypt-proxy configuration draft"))
            editor = candidate;
    }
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

void UiTest::configurationReference()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString samplePath = directory.filePath(QStringLiteral("sample.toml"));
    const QByteArray sample("# Official sample description\n[sources]\n"
                            "token = 'private-search-token'\n"
                            "# private-search-token appears twice\n");
    QFile file(samplePath);
    QVERIFY(file.open(QIODevice::WriteOnly));
    QCOMPARE(file.write(sample), qint64(sample.size()));
    file.close();
    ConfigDraftDialog dialog;
    dialog.show();
    QVERIFY(QTest::qWaitForWindowExposed(&dialog));
    QPlainTextEdit *draft = nullptr;
    QPlainTextEdit *reference = nullptr;
    QLineEdit *search = nullptr;
    QLabel *searchStatus = nullptr;
    QLabel *draftStatus = nullptr;
    QLabel *referenceStatus = nullptr;
    QPushButton *openReference = nullptr;
    QPushButton *findReference = nullptr;
    QPushButton *findDraft = nullptr;
    for (auto *editor : dialog.findChildren<QPlainTextEdit *>()) {
        if (editor->accessibleName() == QStringLiteral("dnscrypt-proxy configuration draft"))
            draft = editor;
        if (editor->accessibleName() == QStringLiteral("dnscrypt-proxy reference sample"))
            reference = editor;
    }
    for (auto *edit : dialog.findChildren<QLineEdit *>()) {
        if (edit->accessibleName() == QStringLiteral("Find configuration text"))
            search = edit;
    }
    for (auto *label : dialog.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("Search status"))
            searchStatus = label;
        if (label->accessibleName() == QStringLiteral("Draft status"))
            draftStatus = label;
        if (label->accessibleName() == QStringLiteral("Reference sample status"))
            referenceStatus = label;
    }
    for (auto *button : dialog.findChildren<QPushButton *>()) {
        if (button->text() == QStringLiteral("Open reference sample…"))
            openReference = button;
        if (button->text() == QStringLiteral("Find in reference"))
            findReference = button;
        if (button->text() == QStringLiteral("Find in draft"))
            findDraft = button;
    }
    QVERIFY(draft && reference && search && searchStatus && draftStatus && referenceStatus
            && openReference && findReference && findDraft);
    QVERIFY(!reference->isVisible());
    search->setText(QStringLiteral("private-search-token"));
    findReference->click();
    QVERIFY(searchStatus->text().contains(QStringLiteral("Open a file")));
    draft->setEnabled(true);
    draft->insertPlainText(QStringLiteral("unsaved draft"));
    QVERIFY(draft->document()->isModified());
    QTimer::singleShot(0, [&] {
        auto *chooser = qobject_cast<QFileDialog *>(QApplication::activeModalWidget());
        QVERIFY(chooser);
        chooser->selectFile(samplePath);
        QMetaObject::invokeMethod(chooser, "accept");
    });
    openReference->click();
    QVERIFY(reference->isReadOnly());
    QVERIFY(reference->isVisible());
    QCOMPARE(reference->toPlainText(), QString::fromUtf8(sample));
    QCOMPARE(draft->toPlainText(), QStringLiteral("unsaved draft"));
    QVERIFY(draft->document()->isModified());
    findReference->click();
    const int first = reference->textCursor().selectionStart();
    QVERIFY(first > 0);
    findReference->click();
    QVERIFY(reference->textCursor().selectionStart() > first);
    findReference->click();
    QCOMPARE(reference->textCursor().selectionStart(), first);
    QVERIFY(!searchStatus->text().contains(QStringLiteral("private-search-token")));
    QVERIFY(draftStatus->text().contains(QStringLiteral("Unsaved")));
    findDraft->click();
    QCOMPARE(searchStatus->text(), QStringLiteral("Text not found."));
    search->setText(QStringLiteral("DRAFT"));
    findDraft->click();
    QCOMPARE(draft->textCursor().selectedText(), QStringLiteral("draft"));
    const QString oversizedPath = directory.filePath(QStringLiteral("oversized.toml"));
    QFile oversized(oversizedPath);
    QVERIFY(oversized.open(QIODevice::WriteOnly));
    QCOMPARE(oversized.write(QByteArray(1024 * 1024 + 1, 'x')), qint64(1024 * 1024 + 1));
    oversized.close();
    QTimer::singleShot(0, [&] {
        auto *chooser = qobject_cast<QFileDialog *>(QApplication::activeModalWidget());
        QVERIFY(chooser);
        chooser->selectFile(oversizedPath);
        QMetaObject::invokeMethod(chooser, "accept");
    });
    openReference->click();
    QVERIFY(referenceStatus->text().contains(QStringLiteral("Could not read")));
    QVERIFY(referenceStatus->text().contains(samplePath));
    QCOMPARE(reference->toPlainText(), QString::fromUtf8(sample));
    QVERIFY(draft->document()->isModified());
    QVERIFY(file.open(QIODevice::ReadOnly));
    QCOMPARE(file.readAll(), sample);
    draft->document()->setModified(false);
}

void UiTest::archiveReference()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString archive = directory.filePath(QStringLiteral("dnscrypt-proxy-linux_x86_64-2.1.22.tar.gz"));
    const QByteArray sample("# Original example\nlisten_addresses = ['127.0.0.1:53']\n");
    QFile binary(QStringLiteral("/bin/true"));
    QVERIFY(binary.open(QIODevice::ReadOnly));
    QVERIFY(TestArchive::make(archive, {{"linux/dnscrypt-proxy", binary.readAll()},
                                        {"linux/example-dnscrypt-proxy.toml", sample}}));
    QFile file(archive);
    QVERIFY(file.open(QIODevice::ReadOnly));
    const QString digest = QString::fromLatin1(
        QCryptographicHash::hash(file.readAll(), QCryptographicHash::Sha256).toHex());
    file.close();

    ConfigDraftDialog dialog;
    dialog.loadArchiveSample(archive, digest);
    QPlainTextEdit *draft = nullptr;
    QPlainTextEdit *reference = nullptr;
    QLabel *status = nullptr;
    for (auto *edit : dialog.findChildren<QPlainTextEdit *>()) {
        if (edit->accessibleName() == QStringLiteral("dnscrypt-proxy configuration draft"))
            draft = edit;
        if (edit->accessibleName() == QStringLiteral("dnscrypt-proxy reference sample"))
            reference = edit;
    }
    for (auto *label : dialog.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("Reference sample status"))
            status = label;
    }
    auto *button = dialog.findChild<QPushButton *>(QStringLiteral("compareReleaseExample"));
    QVERIFY(draft && reference && status && button);
    QTRY_VERIFY_WITH_TIMEOUT(draft->isEnabled(), 7000);
    draft->setPlainText(QStringLiteral("listen_addresses = ['127.0.0.1:5353']\n"));
    draft->moveCursor(QTextCursor::End);
    draft->insertPlainText(QStringLiteral("# unsaved\n"));
    QVERIFY(draft->document()->isModified());
    const QString edited = draft->toPlainText();
    button->click();
    QTRY_VERIFY_WITH_TIMEOUT(button->isEnabled(), 7000);
    QCOMPARE(reference->toPlainText(), QString::fromUtf8(sample));
    QVERIFY(reference->isReadOnly());
    QVERIFY(reference->isEnabled());
    QCOMPARE(draft->toPlainText(), edited);
    QVERIFY(draft->document()->isModified());
    QVERIFY(status->text().contains(archive));
    QTest::keyClicks(reference, QStringLiteral("changed"));
    QCOMPARE(reference->toPlainText(), QString::fromUtf8(sample));

    QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
    QCOMPARE(file.write("changed"), qint64(7));
    file.close();
    button->click();
    QTRY_VERIFY_WITH_TIMEOUT(button->isEnabled(), 7000);
    QVERIFY(status->text().contains(QStringLiteral("Could not read")));
    QCOMPARE(reference->toPlainText(), QString::fromUtf8(sample));
    QCOMPARE(draft->toPlainText(), edited);

    QVERIFY(binary.seek(0));
    QVERIFY(TestArchive::make(archive, {{"linux/dnscrypt-proxy", binary.readAll()},
                                        {"linux/example-dnscrypt-proxy.toml", sample}}));
    ConfigDraftDialog unbound;
    unbound.show();
    QVERIFY(QTest::qWaitForWindowExposed(&unbound));
    QPlainTextEdit *unboundDraft = nullptr;
    QPlainTextEdit *unboundReference = nullptr;
    for (auto *edit : unbound.findChildren<QPlainTextEdit *>()) {
        if (edit->accessibleName() == QStringLiteral("dnscrypt-proxy configuration draft"))
            unboundDraft = edit;
        if (edit->accessibleName() == QStringLiteral("dnscrypt-proxy reference sample"))
            unboundReference = edit;
    }
    auto *choose = unbound.findChild<QPushButton *>(QStringLiteral("compareReleaseExample"));
    QVERIFY(unboundDraft && unboundReference && choose);
    unboundDraft->setEnabled(true);
    unboundDraft->setPlainText(edited);
    QTimer::singleShot(0, [&] {
        auto *chooser = qobject_cast<QFileDialog *>(QApplication::activeModalWidget());
        QVERIFY(chooser);
        chooser->selectFile(archive);
        QMetaObject::invokeMethod(chooser, "accept");
    });
    choose->click();
    QTRY_VERIFY_WITH_TIMEOUT(choose->isEnabled(), 10000);
    QCOMPARE(unboundReference->toPlainText(), QString::fromUtf8(sample));
    QCOMPARE(unboundDraft->toPlainText(), edited);
    QVERIFY(unboundReference->isReadOnly());
    unboundDraft->document()->setModified(false);
}

void UiTest::downloadedReleaseReference()
{
    QTemporaryDir home;
    QVERIFY(home.isValid());
    const QByteArray oldHome = qgetenv("HOME");
    const bool hadHome = qEnvironmentVariableIsSet("HOME");
    const auto restore = qScopeGuard([&] {
        if (hadHome)
            qputenv("HOME", oldHome);
        else
            qunsetenv("HOME");
    });
    QVERIFY(qputenv("HOME", QFile::encodeName(home.path())));
    QFile binary(QStringLiteral("/bin/true"));
    QVERIFY(binary.open(QIODevice::ReadOnly));
    const QByteArray executable = binary.readAll();
    QStringList archives;
    for (const QString &version : {QStringLiteral("2.1.21"), QStringLiteral("2.1.22")}) {
        const QString name = QStringLiteral("dnscrypt-proxy-linux_x86_64-%1.tar.gz").arg(version);
        const QString folder = home.filePath(QStringLiteral("dns-control-downloads/") + name + QStringLiteral("-test"));
        QVERIFY(QDir().mkpath(folder));
        const QString archive = QDir(folder).filePath(name);
        QVERIFY(TestArchive::make(archive, {{"linux/dnscrypt-proxy", executable},
            {"linux/example-dnscrypt-proxy.toml", ("# version " + version + "\n").toUtf8()}}));
        archives.append(archive);
        QFile saved(QDir(folder).filePath(QStringLiteral("example-dnscrypt-proxy.toml")));
        QVERIFY(saved.open(QIODevice::WriteOnly));
        QCOMPARE(saved.write("modified"), qint64(8));
    }

    ConfigDraftDialog dialog;
    QPlainTextEdit *draft = nullptr;
    QPlainTextEdit *reference = nullptr;
    for (auto *edit : dialog.findChildren<QPlainTextEdit *>()) {
        if (edit->accessibleName() == QStringLiteral("dnscrypt-proxy configuration draft"))
            draft = edit;
        if (edit->accessibleName() == QStringLiteral("dnscrypt-proxy reference sample"))
            reference = edit;
    }
    auto *button = dialog.findChild<QPushButton *>(QStringLiteral("compareReleaseExample"));
    QVERIFY(draft && reference && button);
    draft->setEnabled(true);
    draft->setPlainText(QStringLiteral("cache = true\n"));
    QTimer::singleShot(0, [&] {
        auto *choice = qobject_cast<QInputDialog *>(QApplication::activeModalWidget());
        QVERIFY(choice);
        auto *list = choice->findChild<QComboBox *>();
        QVERIFY(list);
        QVERIFY(list->findText(archives.at(0)) >= 0);
        const int index = list->findText(archives.at(1));
        QVERIFY(index >= 0);
        list->setCurrentIndex(index);
        choice->accept();
    });
    button->click();
    QTRY_VERIFY_WITH_TIMEOUT(button->isEnabled(), 10000);
    QCOMPARE(reference->toPlainText(), QStringLiteral("# version 2.1.22\n"));
    QVERIFY(reference->isReadOnly());
    QCOMPARE(draft->toPlainText(), QStringLiteral("cache = true\n"));
}

void UiTest::settingsComparison()
{
    const QString draft = QStringLiteral(
        "\"a.b\" = 'private-value'\n[old]\nkey = 4\n[common]\nvalue = 1\n");
    const QString reference = QStringLiteral(
        "[a]\nb = 'other-private-value'\n[new]\nkey = 4\n[common]\nvalue = 'text'\n");
    const QString result = compareConfigSettings(draft, reference);
    QVERIFY(result.contains(QStringLiteral("Only in draft: \"a.b\"")));
    QVERIFY(result.contains(QStringLiteral("Only in reference: \"a\".\"b\"")));
    QVERIFY(result.contains(QStringLiteral("Different TOML type: \"common\".\"value\"")));
    QVERIFY(!result.contains(QStringLiteral("private-value")));
    QVERIFY(!result.contains(QStringLiteral("other-private-value")));
    QVERIFY(compareConfigSettings(QStringLiteral("broken = ["), reference)
                .contains(QStringLiteral("draft TOML is invalid")));
    QVERIFY(compareConfigSettings(draft, QStringLiteral("broken = ["))
                .contains(QStringLiteral("reference TOML is invalid")));
    QVERIFY(compareConfigSettings(draft, draft).contains(QStringLiteral("No differences found")));
    QString many;
    for (int i = 0; i < 201; ++i)
        many += QStringLiteral("key%1 = 1\n").arg(i);
    QVERIFY(compareConfigSettings(many, QString()).contains(QStringLiteral("1 additional difference")));
    QVERIFY(compareConfigSettings(QString(1024 * 1024 + 1, QLatin1Char('x')), reference)
                .contains(QStringLiteral("at most 1 MiB")));

    ConfigDraftDialog dialog;
    QPlainTextEdit *editor = nullptr;
    QPlainTextEdit *sample = nullptr;
    QPushButton *compare = nullptr;
    for (auto *edit : dialog.findChildren<QPlainTextEdit *>()) {
        if (edit->accessibleName() == QStringLiteral("dnscrypt-proxy configuration draft"))
            editor = edit;
        if (edit->accessibleName() == QStringLiteral("dnscrypt-proxy reference sample"))
            sample = edit;
    }
    for (auto *button : dialog.findChildren<QPushButton *>()) {
        if (button->text() == QStringLiteral("Compare setting names…"))
            compare = button;
    }
    QVERIFY(editor && sample && compare);
    editor->setEnabled(true);
    sample->setEnabled(true);
    editor->setPlainText(draft);
    sample->setPlainText(reference);
    QTimer::singleShot(0, [&] {
        auto *modal = qobject_cast<QDialog *>(QApplication::activeModalWidget());
        QVERIFY(modal);
        QTimer::singleShot(0, modal, &QDialog::accept);
        auto *output = modal->findChild<QPlainTextEdit *>();
        QVERIFY(output && output->isReadOnly());
        QCOMPARE(output->toPlainText(), result);
    });
    compare->click();
    QCOMPARE(editor->toPlainText(), draft);
    QCOMPARE(sample->toPlainText(), reference);
}

void UiTest::openSystemConfiguration()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    QFile authorization(directory.filePath(QStringLiteral("authorization")));
    QVERIFY(authorization.open(QIODevice::WriteOnly));
    QCOMPARE(authorization.write("#!/bin/sh\nexec \"$@\"\n"), qint64(20));
    authorization.close();
    QVERIFY(authorization.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    QFile helper(directory.filePath(QStringLiteral("helper")));
    QVERIFY(helper.open(QIODevice::WriteOnly));
    const QByteArray systemContents("server_names = [\"private-value\"]\n");
    const QByteArray digest = QCryptographicHash::hash(systemContents, QCryptographicHash::Sha256).toHex();
    const QByteArray script = QByteArray("#!/bin/sh\ncase \"$1\" in\n"
                            "read-dnscrypt-config) printf 'server_names = [\"private-value\"]\\n' ;;\n"
                            "backup-dnscrypt-config) [ \"$2\" = ") + digest + " ] || exit 65 ;;\n"
                            "*) exit 1 ;;\nesac\n";
    QCOMPARE(helper.write(script), qint64(script.size()));
    helper.close();
    QVERIFY(helper.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    ConfigDraftDialog dialog(nullptr, authorization.fileName(), helper.fileName());
    QPlainTextEdit *editor = nullptr;
    QLabel *status = nullptr;
    QPushButton *open = nullptr;
    QPushButton *prepare = nullptr;
    QPushButton *backup = nullptr;
    for (auto *edit : dialog.findChildren<QPlainTextEdit *>()) {
        if (edit->accessibleName() == QStringLiteral("dnscrypt-proxy configuration draft"))
            editor = edit;
    }
    for (auto *label : dialog.findChildren<QLabel *>()) {
        if (label->accessibleName() == QStringLiteral("Draft status"))
            status = label;
    }
    for (auto *button : dialog.findChildren<QPushButton *>()) {
        if (button->text() == QStringLiteral("Open system configuration…"))
            open = button;
        if (button->text() == QStringLiteral("Prepare initial system configuration…"))
            prepare = button;
        if (button->text() == QStringLiteral("Back up opened system configuration…"))
            backup = button;
    }
    QVERIFY(editor && status && open && prepare && backup);
    QVERIFY(!backup->isEnabled());
    auto authorize = [] {
        auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
        QVERIFY(box);
        box->button(QMessageBox::Yes)->click();
    };
    QTimer::singleShot(0, authorize);
    open->click();
    QTRY_VERIFY_WITH_TIMEOUT(status->text().contains(QStringLiteral("System configuration opened")), 5000);
    QCOMPARE(editor->toPlainText(), QStringLiteral("server_names = [\"private-value\"]\n"));
    QVERIFY(editor->isEnabled());
    QVERIFY(!prepare->isEnabled());
    QVERIFY(backup->isEnabled());
    QVERIFY(!editor->document()->isModified());
    QTimer::singleShot(0, authorize);
    backup->click();
    QTRY_VERIFY_WITH_TIMEOUT(status->text().contains(QStringLiteral("backup created")), 5000);
    QVERIFY(backup->isEnabled());
    QVERIFY(helper.open(QIODevice::WriteOnly | QIODevice::Truncate));
    const QByteArray stale("#!/bin/sh\nexit 65\n");
    QCOMPARE(helper.write(stale), qint64(stale.size()));
    helper.close();
    QTimer::singleShot(0, authorize);
    backup->click();
    QTRY_VERIFY_WITH_TIMEOUT(status->text().contains(QStringLiteral("changed since it was opened")), 5000);
    QCOMPARE(editor->toPlainText(), QString::fromUtf8(systemContents));

    QVERIFY(helper.open(QIODevice::WriteOnly | QIODevice::Truncate));
    QCOMPARE(helper.write("#!/bin/sh\nexit 1\n"), qint64(17));
    helper.close();
    QTimer::singleShot(0, authorize);
    open->click();
    QTRY_VERIFY_WITH_TIMEOUT(status->text().contains(QStringLiteral("previous draft was not changed")), 5000);
    QCOMPARE(editor->toPlainText(), QStringLiteral("server_names = [\"private-value\"]\n"));
    QVERIFY(editor->isEnabled());
    QVERIFY(helper.open(QIODevice::WriteOnly | QIODevice::Truncate));
    const QByteArray invalid("#!/bin/sh\nprintf '\\377'\n");
    QCOMPARE(helper.write(invalid), qint64(invalid.size()));
    helper.close();
    QTimer::singleShot(0, authorize);
    open->click();
    QTRY_VERIFY_WITH_TIMEOUT(status->text().contains(QStringLiteral("previous draft was not changed")), 5000);
    QCOMPARE(editor->toPlainText(), QStringLiteral("server_names = [\"private-value\"]\n"));
}

void UiTest::applyAndRestoreSystemConfiguration()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString archive = directory.filePath(QStringLiteral("release.tar.gz"));
    QVERIFY(TestArchive::make(archive, {{"linux-x86_64/example-dnscrypt-proxy.toml",
                                        QByteArray("listen_addresses = ['127.0.0.1:53']\n")}}));
    QFile archiveFile(archive);
    QVERIFY(archiveFile.open(QIODevice::ReadOnly));
    const QString archiveDigest = QString::fromLatin1(
        QCryptographicHash::hash(archiveFile.readAll(), QCryptographicHash::Sha256).toHex());
    QFile authorization(directory.filePath(QStringLiteral("authorization")));
    QVERIFY(authorization.open(QIODevice::WriteOnly));
    QCOMPARE(authorization.write("#!/bin/sh\nexec \"$@\"\n"), qint64(20));
    authorization.close();
    QVERIFY(authorization.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    const QByteArray original("setting = 1\n"), draft("setting = 2\n"), backup("setting = 3\n");
    const QByteArray oldDigest = QCryptographicHash::hash(original, QCryptographicHash::Sha256).toHex();
    const QByteArray draftDigest = QCryptographicHash::hash(draft, QCryptographicHash::Sha256).toHex();
    const QByteArray backupDigest = QCryptographicHash::hash(backup, QCryptographicHash::Sha256).toHex();
    QFile helper(directory.filePath(QStringLiteral("helper")));
    QVERIFY(helper.open(QIODevice::WriteOnly));
    const QByteArray script = QByteArray("#!/bin/sh\ncase \"$1\" in\n"
        "read-dnscrypt-config) printf 'setting = 1\\n' ;;\n"
        "read-dnscrypt-backup) printf 'setting = 3\\n' ;;\n"
        "apply-dnscrypt-config) [ \"$4\" = ") + oldDigest + " ] && [ \"$6\" = " + draftDigest
        + " ] && [ \"$(sha256sum \"$5\" | cut -d ' ' -f1)\" = \"$6\" ] || exit 1 ;;\n"
        "restore-dnscrypt-config) [ \"$4\" = " + draftDigest + " ] && [ \"$6\" = " + backupDigest
        + " ] || exit 1 ;;\n"
        "*) exit 1 ;;\nesac\n";
    QCOMPARE(helper.write(script), qint64(script.size()));
    helper.close();
    QVERIFY(helper.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    ConfigDraftDialog dialog(nullptr, authorization.fileName(), helper.fileName());
    dialog.loadArchiveSample(archive, archiveDigest);
    QLabel *status = nullptr;
    QPlainTextEdit *editor = nullptr;
    QPushButton *open = nullptr, *apply = nullptr, *restore = nullptr;
    for (auto *label : dialog.findChildren<QLabel *>())
        if (label->accessibleName() == QStringLiteral("Draft status"))
            status = label;
    for (auto *edit : dialog.findChildren<QPlainTextEdit *>())
        if (edit->accessibleName() == QStringLiteral("dnscrypt-proxy configuration draft"))
            editor = edit;
    for (auto *button : dialog.findChildren<QPushButton *>()) {
        if (button->text() == QStringLiteral("Open system configuration…")) open = button;
        if (button->text() == QStringLiteral("Apply system configuration…")) apply = button;
        if (button->text() == QStringLiteral("Review and restore backup…")) restore = button;
    }
    QVERIFY(status && editor && open && apply && restore);
    QTRY_VERIFY_WITH_TIMEOUT(status->text().contains(QStringLiteral("Release sample loaded")), 7000);
    QTimer::singleShot(0, [] {
        auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
        QVERIFY(box);
        box->button(QMessageBox::Yes)->click();
    });
    open->click();
    QTRY_VERIFY_WITH_TIMEOUT(apply->isEnabled() && restore->isEnabled(), 5000);
    editor->setPlainText(QString::fromUtf8(draft));
    QTimer::singleShot(0, [] {
        auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
        QVERIFY(box);
        box->button(QMessageBox::Yes)->click();
    });
    apply->click();
    QTRY_VERIFY_WITH_TIMEOUT(status->text().contains(QStringLiteral("Configuration applied")), 5000);
    bool reviewed = false;
    QTimer reviewTimer;
    connect(&reviewTimer, &QTimer::timeout, &dialog, [&] {
        auto *review = qobject_cast<QDialog *>(QApplication::activeModalWidget());
        if (!review || review->windowTitle() != QStringLiteral("Review private configuration backup"))
            return;
        auto *preview = review->findChild<QPlainTextEdit *>();
        QVERIFY(preview && preview->isReadOnly());
        QCOMPARE(preview->toPlainText(), QString::fromUtf8(backup));
        reviewed = true;
        reviewTimer.stop();
        review->accept();
    });
    reviewTimer.start(10);
    restore->click();
    QTRY_VERIFY_WITH_TIMEOUT(status->text().contains(QStringLiteral("Backup restored")), 5000);
    QVERIFY(reviewed);
    QCOMPARE(editor->toPlainText(), QString::fromUtf8(backup));
    QVERIFY(helper.open(QIODevice::WriteOnly | QIODevice::Truncate));
    QCOMPARE(helper.write("#!/bin/sh\nexit 93\n"), qint64(18));
    helper.close();
    QTimer::singleShot(0, [] {
        auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
        QVERIFY(box);
        box->button(QMessageBox::Yes)->click();
    });
    apply->click();
    QTRY_VERIFY_WITH_TIMEOUT(status->text().contains(QStringLiteral("outcome may be uncertain")), 5000);
    QVERIFY(!apply->isEnabled() && !restore->isEnabled());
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
            QCOMPARE(query.mid(12), QByteArray::fromHex("076578616d706c6503636f6d0000010001"));
            query[2] = static_cast<char>(0x81);
            query[3] = static_cast<char>(0x80);
            query[7] = 1;
            query.append(QByteArray::fromHex("c00c000100010000003c00045db8d822"));
            QByteArray wrongId = query;
            wrongId[0] ^= 1;
            QVERIFY(server.writeDatagram(wrongId, source, sourcePort) >= 0);
            QByteArray error = query;
            error[3] = static_cast<char>(0x83);
            QVERIFY(server.writeDatagram(error, source, sourcePort) >= 0);
            QVERIFY(server.writeDatagram(query.left(query.size() - 1), source, sourcePort) >= 0);
            QTimer::singleShot(100, &server, [&server, query, source, sourcePort] {
                server.writeDatagram(query, source, sourcePort);
            });
        }
    });
    QVERIFY(QMetaObject::invokeMethod(&card, "runHealthCheck", Qt::DirectConnection));
    QTest::qWait(50);
    QVERIFY(health->text().startsWith(QStringLiteral("Waiting")));
    QTRY_VERIFY_WITH_TIMEOUT(health->text().contains(QStringLiteral("DNS response received")), 5000);
}

void UiTest::integrationBackup()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString api = QStringLiteral("http://127.0.0.1:3000/control/dns_config");
    const QString endpoint = QStringLiteral("127.0.0.1:5353");
    const QJsonArray original{QStringLiteral("https://resolver.example/private-token")};
    QJsonObject backup;
    QCOMPARE(IntegrationBackup::load(directory.path(), &backup), IntegrationBackup::Result::NotFound);
    QCOMPARE(IntegrationBackup::save(directory.path(), api, endpoint, original),
             IntegrationBackup::Result::Ok);
    const QString backupPath = directory.filePath(QStringLiteral("integration/upstreams.json"));
    struct stat info {};
    QCOMPARE(::lstat(QFile::encodeName(backupPath).constData(), &info), 0);
    QCOMPARE(info.st_mode & 0777, mode_t(0600));
    QCOMPARE(::lstat(QFile::encodeName(directory.filePath(QStringLiteral("integration"))).constData(), &info), 0);
    QCOMPARE(info.st_mode & 0777, mode_t(0700));
    QCOMPARE(IntegrationBackup::load(directory.path(), &backup), IntegrationBackup::Result::Ok);
    QCOMPARE(backup.value(QStringLiteral("api_url")).toString(), api);
    QCOMPARE(backup.value(QStringLiteral("endpoint")).toString(), endpoint);
    QCOMPARE(backup.value(QStringLiteral("upstream_dns")).toArray(), original);
    QCOMPARE(IntegrationBackup::save(directory.path(), api, endpoint, QJsonArray{}),
             IntegrationBackup::Result::AlreadyExists);
    QVERIFY(QFile::setPermissions(backupPath, QFile::ReadOwner | QFile::WriteOwner | QFile::ReadGroup));
    QCOMPARE(IntegrationBackup::load(directory.path(), &backup), IntegrationBackup::Result::Invalid);
    QVERIFY(QFile::setPermissions(backupPath, QFile::ReadOwner | QFile::WriteOwner));
    QCOMPARE(IntegrationBackup::remove(directory.path()), IntegrationBackup::Result::Ok);
    QCOMPARE(IntegrationBackup::load(directory.path(), &backup), IntegrationBackup::Result::NotFound);

    const QString unrelated = directory.filePath(QStringLiteral("unrelated"));
    QFile file(unrelated);
    QVERIFY(file.open(QIODevice::WriteOnly));
    QCOMPARE(file.write("do not change"), qint64(13));
    file.close();
    QVERIFY(QFile::link(unrelated, backupPath));
    QCOMPARE(IntegrationBackup::save(directory.path(), api, endpoint, original),
             IntegrationBackup::Result::AlreadyExists);
    QVERIFY(IntegrationBackup::load(directory.path(), &backup) != IntegrationBackup::Result::Ok);
    QVERIFY(file.open(QIODevice::ReadOnly));
    QCOMPARE(file.readAll(), QByteArray("do not change"));
    file.close();
    QVERIFY(QFile::remove(backupPath));
    QFile invalid(backupPath);
    QVERIFY(invalid.open(QIODevice::WriteOnly));
    QCOMPARE(invalid.write("{}"), qint64(2));
    invalid.close();
    QVERIFY(invalid.setPermissions(QFile::ReadOwner | QFile::WriteOwner));
    QCOMPARE(IntegrationBackup::load(directory.path(), &backup), IntegrationBackup::Result::Invalid);
    QVERIFY(invalid.open(QIODevice::WriteOnly | QIODevice::Truncate));
    QCOMPARE(invalid.write(QByteArray(262145, 'x')), qint64(262145));
    invalid.close();
    QCOMPARE(IntegrationBackup::load(directory.path(), &backup), IntegrationBackup::Result::Invalid);
    QVERIFY(QFile::remove(backupPath));
    QVERIFY(QFile::setPermissions(directory.filePath(QStringLiteral("integration")),
                                  QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner | QFile::ReadGroup));
    QCOMPARE(IntegrationBackup::save(directory.path(), api, endpoint, original),
             IntegrationBackup::Result::Invalid);
    QTemporaryDir linkRoot;
    QVERIFY(linkRoot.isValid());
    QVERIFY(QFile::link(directory.filePath(QStringLiteral("integration")),
                        linkRoot.filePath(QStringLiteral("integration"))));
    QCOMPARE(IntegrationBackup::save(linkRoot.path(), api, endpoint, original),
             IntegrationBackup::Result::Invalid);
}

void UiTest::integrationRestore()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString oldOrganization = QCoreApplication::organizationName();
    const QString oldApplication = QCoreApplication::applicationName();
    const auto oldFormat = QSettings::defaultFormat();
    QCoreApplication::setOrganizationName(QStringLiteral("IntegrationTest"));
    QCoreApplication::setApplicationName(QStringLiteral("IntegrationTest"));
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, directory.filePath(QStringLiteral("settings")));
    const auto restoreApplication = qScopeGuard([&] {
        QCoreApplication::setOrganizationName(oldOrganization);
        QCoreApplication::setApplicationName(oldApplication);
        QSettings::setDefaultFormat(oldFormat);
    });
    const QByteArray oldDataHome = qgetenv("XDG_DATA_HOME");
    const bool hadDataHome = qEnvironmentVariableIsSet("XDG_DATA_HOME");
    qputenv("XDG_DATA_HOME", QFile::encodeName(directory.path()));
    const auto restoreEnvironment = qScopeGuard([&] {
        if (hadDataHome)
            qputenv("XDG_DATA_HOME", oldDataHome);
        else
            qunsetenv("XDG_DATA_HOME");
    });
    const QString backupRoot = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    QVERIFY(backupRoot.startsWith(directory.path() + QLatin1Char('/')));

    QTcpServer api;
    QVERIFY(api.listen(QHostAddress::LocalHost));
    const QJsonArray original{QStringLiteral("https://resolver.example/private-token")};
    QJsonArray current = original;
    int posts = 0;
    int requests = 0;
    bool ignorePosts = false;
    bool failPosts = false;
    bool unexpectedPostFields = false;
    QJsonArray fallback;
    QString upstreamFile;
    connect(&api, &QTcpServer::newConnection, &api, [&] {
        while (api.hasPendingConnections()) {
            auto *socket = api.nextPendingConnection();
            auto request = std::make_shared<QByteArray>();
            connect(socket, &QTcpSocket::readyRead, socket, [&, socket, request] {
                request->append(socket->readAll());
                const qsizetype headerEnd = request->indexOf("\r\n\r\n");
                if (headerEnd < 0)
                    return;
                qsizetype length = 0;
                for (const QByteArray &line : request->left(headerEnd).split('\n')) {
                    if (line.toLower().startsWith("content-length:"))
                        length = line.mid(15).trimmed().toLongLong();
                }
                if (request->size() < headerEnd + 4 + length)
                    return;
                ++requests;
                if (request->startsWith("POST ")) {
                    ++posts;
                    const QJsonDocument data = QJsonDocument::fromJson(request->mid(headerEnd + 4, length));
                    if (data.object().size() != 1 || !data.object().contains(QStringLiteral("upstream_dns")))
                        unexpectedPostFields = true;
                    if (!ignorePosts)
                        current = data.object().value(QStringLiteral("upstream_dns")).toArray();
                }
                const QByteArray response = QJsonDocument(QJsonObject{
                    {QStringLiteral("upstream_dns"), current},
                    {QStringLiteral("upstream_dns_file"), upstreamFile},
                    {QStringLiteral("fallback_dns"), fallback}}).toJson(QJsonDocument::Compact);
                const QByteArray status = failPosts && request->startsWith("POST ")
                                              ? "500 Error" : "200 OK";
                socket->write("HTTP/1.1 " + status + "\r\nContent-Length: "
                              + QByteArray::number(response.size())
                              + "\r\nConnection: close\r\n\r\n" + response);
                socket->disconnectFromHost();
            });
        }
    });
    QUdpSocket dns;
    QVERIFY(dns.bind(QHostAddress::LocalHost, 0));
    connect(&dns, &QUdpSocket::readyRead, &dns, [&] {
        while (dns.hasPendingDatagrams()) {
            QByteArray packet(dns.pendingDatagramSize(), Qt::Uninitialized);
            QHostAddress source;
            quint16 sourcePort = 0;
            if (dns.readDatagram(packet.data(), packet.size(), &source, &sourcePort) >= 12) {
                packet[2] = static_cast<char>(0x81);
                packet[3] = static_cast<char>(0x80);
                packet[7] = 1;
                packet.append(QByteArray::fromHex("c00c000100010000003c00045db8d822"));
                dns.writeDatagram(packet, source, sourcePort);
            }
        }
    });
    IntegrationCard card;
    QLineEdit *address = nullptr;
    QSpinBox *port = nullptr;
    QLabel *health = nullptr;
    QPushButton *apply = nullptr;
    QPushButton *restore = nullptr;
    for (auto *edit : card.findChildren<QLineEdit *>()) {
        if (edit->accessibleName() == QStringLiteral("AdGuard Home API address"))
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
    for (auto *button : card.findChildren<QPushButton *>()) {
        if (button->text().startsWith(QStringLiteral("Apply integration")))
            apply = button;
        if (button->text().startsWith(QStringLiteral("Restore previous")))
            restore = button;
    }
    QVERIFY(address && port && health && apply && restore);
    const QString apiAddress = QStringLiteral("http://127.0.0.1:%1").arg(api.serverPort());
    address->setText(apiAddress);
    port->setValue(dns.localPort());
    QVERIFY(QMetaObject::invokeMethod(&card, "runHealthCheck", Qt::DirectConnection));
    QTRY_VERIFY_WITH_TIMEOUT(apply->isEnabled(), 5000);
    auto answer = [](QMessageBox::StandardButton button) {
        QTimer::singleShot(0, [button] {
            auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
            if (box && box->button(button))
                box->button(button)->click();
        });
    };
    fallback = QJsonArray{QStringLiteral("192.0.2.1")};
    answer(QMessageBox::Apply);
    apply->click();
    QTRY_VERIFY_WITH_TIMEOUT(health->text().contains(QStringLiteral("fallback entries")), 5000);
    QCOMPARE(posts, 0);
    QJsonObject backup;
    QCOMPARE(IntegrationBackup::load(backupRoot, &backup), IntegrationBackup::Result::NotFound);
    fallback = {};
    upstreamFile = QStringLiteral("/some/upstream/file");
    answer(QMessageBox::Apply);
    apply->click();
    QTRY_VERIFY_WITH_TIMEOUT(apply->isEnabled(), 5000);
    QVERIFY(health->text().contains(QStringLiteral("upstream file")));
    QCOMPARE(posts, 0);
    upstreamFile.clear();
    answer(QMessageBox::Apply);
    apply->click();
    QTRY_VERIFY_WITH_TIMEOUT(health->text().contains(QStringLiteral("AdGuard Home reports upstream")), 5000);
    const QJsonArray integrated{QStringLiteral("127.0.0.1:%1").arg(dns.localPort())};
    QCOMPARE(current, integrated);
    QCOMPARE(IntegrationBackup::load(backupRoot, &backup), IntegrationBackup::Result::Ok);
    QCOMPARE(backup.value(QStringLiteral("upstream_dns")).toArray(), original);
    QVERIFY(!QSettings().contains(QStringLiteral("integration/backup")));
    const int firstRequests = requests;
    answer(QMessageBox::Ok);
    apply->click();
    QCOMPARE(requests, firstRequests);

    address->setText(QStringLiteral("http://127.0.0.1:1"));
    answer(QMessageBox::Ok);
    restore->click();
    QCOMPARE(requests, firstRequests);
    address->setText(apiAddress);
    current = QJsonArray{QStringLiteral("https://changed.example/dns-query")};
    answer(QMessageBox::Yes);
    restore->click();
    QTRY_VERIFY_WITH_TIMEOUT(health->text().contains(QStringLiteral("changed since")), 5000);
    QCOMPARE(posts, 1);
    QCOMPARE(IntegrationBackup::load(backupRoot, &backup), IntegrationBackup::Result::Ok);
    current = integrated;
    answer(QMessageBox::Yes);
    restore->click();
    QTRY_VERIFY_WITH_TIMEOUT(health->text().contains(QStringLiteral("restored and verified")), 5000);
    QCOMPARE(current, original);
    QCOMPARE(IntegrationBackup::load(backupRoot, &backup), IntegrationBackup::Result::NotFound);
    ignorePosts = true;
    answer(QMessageBox::Apply);
    apply->click();
    QTRY_VERIFY_WITH_TIMEOUT(health->text().contains(QStringLiteral("could not be verified")), 5000);
    QCOMPARE(IntegrationBackup::load(backupRoot, &backup), IntegrationBackup::Result::Ok);
    QVERIFY(!health->text().contains(QStringLiteral("private-token")));
    QCOMPARE(IntegrationBackup::remove(backupRoot), IntegrationBackup::Result::Ok);
    ignorePosts = false;
    failPosts = true;
    answer(QMessageBox::Apply);
    apply->click();
    QTRY_VERIFY_WITH_TIMEOUT(health->text().contains(QStringLiteral("may have been applied")), 5000);
    QCOMPARE(current, integrated);
    QCOMPARE(IntegrationBackup::load(backupRoot, &backup), IntegrationBackup::Result::Ok);
    QVERIFY(!unexpectedPostFields);
    QCOMPARE(IntegrationBackup::remove(backupRoot), IntegrationBackup::Result::Ok);
    QSettings settings;
    settings.setValue(QStringLiteral("integration/backup"), QStringLiteral("legacy-private-value"));
    QString message;
    QTimer::singleShot(0, [&] {
        auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
        if (box) {
            message = box->text();
            box->accept();
        }
    });
    const int beforeLegacy = requests;
    restore->click();
    QCOMPARE(requests, beforeLegacy);
    QVERIFY(message.contains(settings.fileName()));
    QVERIFY(!message.contains(QStringLiteral("legacy-private-value")));
    QVERIFY(settings.contains(QStringLiteral("integration/backup")));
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
