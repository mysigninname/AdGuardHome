#include "mainwindow.h"
#include "advicebutton.h"
#include "archivecard.h"
#include "configcheckcard.h"
#include "configdraftdialog.h"
#include "integrationcard.h"
#include "portcheckcard.h"
#include "releasecard.h"
#include "servicecard.h"
#include "versioncard.h"

#include <QApplication>
#include <QActionGroup>
#include <QCloseEvent>
#include <QClipboard>
#include <QComboBox>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDBusVariant>
#include <QDesktopServices>
#include <QDir>
#include <QFormLayout>
#include <QIcon>
#include <QHostAddress>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QMenuBar>
#include <QMenu>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPushButton>
#include <QScrollArea>
#include <QSettings>
#include <QSignalBlocker>
#include <QStyle>
#include <QStandardPaths>
#include <QSystemTrayIcon>
#include <QTimer>
#include <QTabWidget>
#include <QUrl>
#include <QVBoxLayout>

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent), m_systemPalette(QApplication::palette()),
      m_systemStyle(QApplication::style()->objectName()), m_address(new QLineEdit(this)),
      m_connectionStatus(new QLabel(tr("Connection not checked."), this)),
      m_checkConnection(new QPushButton(tr("Check connection"), this)),
      m_clearAdGuardCache(new QPushButton(tr("Clear AdGuard Home DNS cache…"), this)),
      m_network(new QNetworkAccessManager(this))
{
    m_network->setProxy(QNetworkProxy::NoProxy);
    setWindowTitle(tr("DNS Control Panel"));
    setWindowIcon(QIcon(QStringLiteral(":/dns-control-panel/icon.png")));
    resize(720, 600);
    setStyleSheet(QStringLiteral(
        "QPushButton[primaryAction=\"true\"] { background-color: #238636; color: white; "
        "border: 1px solid #1a7f37; border-radius: 4px; padding: 5px 10px; } "
        "QPushButton[primaryAction=\"true\"]:hover { background-color: #2ea043; } "
        "QPushButton[primaryAction=\"true\"]:disabled { background-color: #57635b; color: #dddddd; }"));
    auto *content = new QWidget(this);
    auto *layout = new QVBoxLayout(content);

    auto *intro = new QLabel(tr("Manage system services independently. Installation, removal, "
                                "updates, and integration are experimental and may disrupt DNS or "
                                "leave partial changes and cannot identify every existing installation. Use only on disposable test systems."),
                             content);
    intro->setWordWrap(true);
    layout->addWidget(intro);
    auto *tabs = new QTabWidget(content);
    tabs->setAccessibleName(tr("Control panel sections"));
    layout->addWidget(tabs);
    const auto addPage = [this, tabs](const QString &title) {
        auto *page = new QWidget(tabs);
        auto *pageLayout = new QVBoxLayout(page);
        auto *scroll = new QScrollArea(tabs);
        scroll->setWidgetResizable(true);
        scroll->setWidget(page);
        tabs->addTab(scroll, title);
        return pageLayout;
    };
    auto *overviewLayout = addPage(tr("Start here"));
    auto *adguardLayout = addPage(tr("AdGuard Home"));
    auto *dnscryptLayout = addPage(tr("dnscrypt-proxy"));
    auto *integrationLayout = addPage(tr("Integration"));
    overviewLayout->addWidget(adviceButton(tr("Suggested workflow"),
        tr("1. Check the detected service manager and DNS port.\n"
           "2. Choose either product tab to inspect a local archive or check official releases.\n"
           "3. Install or manage each service independently.\n"
           "4. Use Integration only if you want to connect them.\n\n"
           "All sections remain available; completing a step does not unlock or change anything."),
        content));
    auto *manager = new QComboBox(content);
    manager->addItems({tr("Automatic detection"), tr("systemd (manual)"),
                       tr("SysVinit (manual)"), tr("OpenRC (manual)")});
    manager->setAccessibleName(tr("Service manager"));
    auto *managerLayout = new QFormLayout;
    managerLayout->addRow(tr("Service &manager:"), manager);
    overviewLayout->addLayout(managerLayout);
    const auto detectedBackend = detectServiceBackend();
    switch (detectedBackend.init) {
    case InitSystem::Systemd: manager->setItemText(0, tr("Automatic: systemd")); break;
    case InitSystem::SysVinit:
        manager->setItemText(0, detectedBackend.inferred
            ? tr("Automatic: SysVinit (inferred)") : tr("Automatic: SysVinit"));
        break;
    case InitSystem::OpenRC: manager->setItemText(0, tr("Automatic: OpenRC")); break;
    case InitSystem::Unknown: manager->setItemText(0, tr("Automatic: unavailable")); break;
    }
    if (detectedBackend.inferred) {
        auto *notice = new QLabel(tr("SysVinit is inferred from system files because the running init "
                                     "executable could not be verified. Confirm it is active before "
                                     "making service changes."), content);
        notice->setWordWrap(true);
        overviewLayout->addWidget(notice);
    }
    auto *adguard = new ServiceCard(tr("AdGuard Home"), ServiceId::AdGuardHome, detectedBackend, content);
    auto *dnscrypt = new ServiceCard(tr("dnscrypt-proxy"), ServiceId::DnscryptProxy, detectedBackend, content);
    adguardLayout->addWidget(adguard);
    m_clearAdGuardCache->setObjectName(QStringLiteral("clearAdGuardCache"));
    adguardLayout->addWidget(m_clearAdGuardCache);
    connect(m_clearAdGuardCache, &QPushButton::clicked, this, &MainWindow::clearAdGuardCache);
    dnscryptLayout->addWidget(dnscrypt);
    overviewLayout->addWidget(new PortCheckCard(content));
    auto *adguardArchive = new ArchiveCard(tr("Offline: install from a local archive"), ServiceId::AdGuardHome, content);
    auto *dnscryptArchive = new ArchiveCard(tr("dnscrypt-proxy local archive"), ServiceId::DnscryptProxy, content);
    adguardArchive->setBackend(detectedBackend);
    dnscryptArchive->setBackend(detectedBackend);
    connect(manager, qOverload<int>(&QComboBox::currentIndexChanged), this,
            [this, manager, adguard, dnscrypt, adguardArchive, dnscryptArchive, detectedBackend,
             previous = 0](int index) mutable {
        const auto restoreSelection = [manager, previous] {
            const QSignalBlocker blocker(manager);
            manager->setCurrentIndex(previous);
        };
        if (adguard->isBusy() || dnscrypt->isBusy()) {
            restoreSelection();
            QMessageBox::information(this, tr("Service manager busy"),
                                     tr("Wait for the current service check or action to finish, then try again."));
            return;
        }
        ServiceBackend backend = detectedBackend;
        if (index != 0) {
            const InitSystem selected = index == 1 ? InitSystem::Systemd
                                        : index == 2 ? InitSystem::SysVinit : InitSystem::OpenRC;
            backend = backendForInitSystem(selected);
            if (backend.init == InitSystem::Unknown) {
                restoreSelection();
                QMessageBox::warning(this, tr("Service manager unavailable"),
                                     tr("The selected service manager's executable was not found."));
                return;
            }
            if (QMessageBox::question(this, tr("Confirm service manager"),
                                      tr("Use %1 without automatic verification for this session?\n\n"
                                         "Only continue if you know this is the active service manager. "
                                         "Selecting the wrong one can produce misleading status or affect "
                                         "the wrong services.").arg(manager->currentText()),
                                      QMessageBox::Yes | QMessageBox::No, QMessageBox::No)
                != QMessageBox::Yes) {
                restoreSelection();
                return;
            }
        }
        if (adguard->isBusy() || dnscrypt->isBusy()) {
            restoreSelection();
            QMessageBox::information(this, tr("Service manager busy"),
                                     tr("Wait for the current service check or action to finish, then try again."));
            return;
        }
        adguard->setBackend(backend);
        dnscrypt->setBackend(backend);
        adguardArchive->setBackend(backend);
        dnscryptArchive->setBackend(backend);
        previous = index;
    });

    auto *installation = new QGroupBox(tr("Install AdGuard Home"), content);
    installation->setObjectName(QStringLiteral("adguardInstallation"));
    auto *installationLayout = new QVBoxLayout(installation);
    auto *installIntro = new QLabel(tr("Choose one installation path. Both install AdGuard Home as a "
                                       "separate system service after review and authorization."), installation);
    installIntro->setWordWrap(true);
    installationLayout->addWidget(installIntro);
    installationLayout->addWidget(adviceButton(tr("Before installing AdGuard Home"),
        tr("Confirm the service manager and DNS port on the Start here tab. "
           "Use the offline path if you already have a compatible Linux release archive; "
           "inspection does not contact the internet. Alternatively, check the official "
           "release online and explicitly approve its download.\n\n"
           "Both paths require a separate installation confirmation. This preview cannot "
           "safely update or replace an existing installation, and its checks cannot detect "
           "every conflict. Back up the entire test system first."),
        installation));
    auto *installTabs = new QTabWidget(installation);
    installTabs->setObjectName(QStringLiteral("adguardInstallTabs"));
    installTabs->setAccessibleName(tr("AdGuard Home installation paths"));
    auto *offlinePage = new QWidget(installTabs);
    auto *offlineLayout = new QVBoxLayout(offlinePage);
    offlineLayout->addWidget(adguardArchive);
    offlineLayout->addStretch();
    installTabs->addTab(offlinePage, tr("Offline Install"));
    auto *onlinePage = new QWidget(installTabs);
    auto *onlineLayout = new QVBoxLayout(onlinePage);
    installTabs->addTab(onlinePage, tr("Online Install"));
    installationLayout->addWidget(installTabs);
    adguardLayout->addWidget(installation);
    auto *dnscryptInstallation = new QGroupBox(tr("Install dnscrypt-proxy"), content);
    dnscryptInstallation->setObjectName(QStringLiteral("dnscryptInstallation"));
    auto *dnscryptInstallationLayout = new QVBoxLayout(dnscryptInstallation);
    auto *dnscryptInstallTabs = new QTabWidget(dnscryptInstallation);
    dnscryptInstallTabs->setObjectName(QStringLiteral("dnscryptInstallTabs"));
    dnscryptInstallTabs->setAccessibleName(tr("dnscrypt-proxy installation paths"));
    auto *dnscryptOfflinePage = new QWidget(dnscryptInstallTabs);
    auto *dnscryptOfflineLayout = new QVBoxLayout(dnscryptOfflinePage);
    dnscryptOfflineLayout->addWidget(dnscryptArchive);
    dnscryptOfflineLayout->addStretch();
    dnscryptInstallTabs->addTab(dnscryptOfflinePage, tr("Offline Install"));
    auto *dnscryptOnlinePage = new QWidget(dnscryptInstallTabs);
    auto *dnscryptOnlineLayout = new QVBoxLayout(dnscryptOnlinePage);
    dnscryptInstallTabs->addTab(dnscryptOnlinePage, tr("Online Install"));
    dnscryptInstallationLayout->addWidget(dnscryptInstallTabs);
    dnscryptLayout->addWidget(dnscryptInstallation);
    dnscryptLayout->addWidget(new ConfigCheckCard(content));
    integrationLayout->addWidget(new IntegrationCard(content));
    auto *editDraft = new QPushButton(tr("Prepare or edit dnscrypt-proxy configuration…"), content);
    connect(editDraft, &QPushButton::clicked, this, [this] {
        ConfigDraftDialog dialog(this);
        dialog.exec();
    });
    dnscryptLayout->addWidget(editDraft);

    auto *adguardVersion = new VersionCard(tr("AdGuard Home local version"), ServiceId::AdGuardHome, content);
    auto *adguardRelease = new ReleaseCard(tr("Online: download and install"),
        QUrl(QStringLiteral("https://api.github.com/repos/AdguardTeam/AdGuardHome/releases/latest")),
        QStringLiteral("https://github.com/AdguardTeam/AdGuardHome/releases"), content);
    connect(adguardVersion, &VersionCard::versionChanged, adguardRelease, &ReleaseCard::setLocalVersion);
    onlineLayout->addWidget(adguardRelease);
    onlineLayout->addStretch();
    adguardLayout->addWidget(adguardVersion);
    auto *dnscryptVersion = new VersionCard(tr("dnscrypt-proxy local version"), ServiceId::DnscryptProxy, content);
    auto *dnscryptRelease = new ReleaseCard(tr("dnscrypt-proxy releases"),
        QUrl(QStringLiteral("https://api.github.com/repos/DNSCrypt/dnscrypt-proxy/releases/latest")),
        QStringLiteral("https://github.com/DNSCrypt/dnscrypt-proxy/releases"), content);
    connect(dnscryptVersion, &VersionCard::versionChanged, dnscryptRelease, &ReleaseCard::setLocalVersion);
    dnscryptLayout->addWidget(dnscryptVersion);
    dnscryptOnlineLayout->addWidget(dnscryptRelease);
    dnscryptOnlineLayout->addStretch();
    connect(manager, qOverload<int>(&QComboBox::currentIndexChanged), this,
            [manager, adguardRelease, dnscryptRelease, detectedBackend](int index) {
        if (manager->currentIndex() != index)
            return;
        ServiceBackend backend = detectedBackend;
        if (index == 1)
            backend = backendForInitSystem(InitSystem::Systemd);
        else if (index == 2)
            backend = backendForInitSystem(InitSystem::SysVinit);
        else if (index == 3)
            backend = backendForInitSystem(InitSystem::OpenRC);
        adguardRelease->setBackend(backend);
        dnscryptRelease->setBackend(backend);
    });

    auto *webGroup = new QGroupBox(tr("AdGuard Home web interface"), content);
    auto *webLayout = new QFormLayout(webGroup);
    QSettings settings;
    m_address->setText(settings.value(QStringLiteral("adguard/address"),
                                      QStringLiteral("http://127.0.0.1:3000")).toString());
    m_address->setClearButtonEnabled(true);
    m_address->setAccessibleName(tr("AdGuard Home interface address"));
    connect(m_address, &QLineEdit::textChanged, this, [this] {
        m_connectionStatus->setText(tr("Connection not checked for this address."));
    });
    webLayout->addRow(tr("&Address:"), m_address);
    auto *urlLink = new QLabel(webGroup);
    urlLink->setObjectName(QStringLiteral("adguardUrlLink"));
    urlLink->setTextInteractionFlags(Qt::LinksAccessibleByMouse | Qt::LinksAccessibleByKeyboard);
    urlLink->setContextMenuPolicy(Qt::CustomContextMenu);
    urlLink->setWordWrap(true);
    connect(urlLink, &QLabel::linkActivated, this, [this] { openAdGuard(); });
    webLayout->addRow(tr("Server URL:"), urlLink);
    auto *saveAddress = new QPushButton(tr("Save address"), webGroup);
    saveAddress->setObjectName(QStringLiteral("saveAdGuardAddress"));
    connect(saveAddress, &QPushButton::clicked, this, &MainWindow::saveAdGuardAddress);
    webLayout->addRow(saveAddress);
    auto *open = new QPushButton(tr("Open web interface"), webGroup);
    connect(open, &QPushButton::clicked, this, &MainWindow::openAdGuard);
    webLayout->addRow(open);
    connect(m_checkConnection, &QPushButton::clicked, this, &MainWindow::checkAdGuard);
    webLayout->addRow(m_checkConnection);
    m_connectionStatus->setAccessibleName(tr("Connection status"));
    m_connectionStatus->setWordWrap(true);
    webLayout->addRow(m_connectionStatus);
    webLayout->addRow(adviceButton(tr("AdGuard Home interface"),
        tr("The initial setup usually uses port 3000. After setup, enter the address used in your browser "
           "and select Save address. The tray uses this address too. The address is not detected "
           "automatically, and the interface may be unavailable while the service is stopped."),
        webGroup));
    adguardLayout->addWidget(webGroup);

    for (auto *pageLayout : {overviewLayout, adguardLayout, dnscryptLayout, integrationLayout})
        pageLayout->addStretch();
    setCentralWidget(content);

    int savedAppearance = settings.value(QStringLiteral("appearance"), 0).toInt();
    if (savedAppearance < 0 || savedAppearance > 2)
        savedAppearance = 0;
    m_appearance = savedAppearance;
    auto *appearance = menuBar()->addMenu(tr("&Appearance"));
    auto *appearanceActions = new QActionGroup(this);
    appearanceActions->setExclusive(true);
    const QStringList appearanceNames{tr("System"), tr("Light"), tr("Dark")};
    for (int i = 0; i < appearanceNames.size(); ++i) {
        auto *action = appearance->addAction(appearanceNames.at(i));
        action->setCheckable(true);
        action->setChecked(i == savedAppearance);
        action->setData(i);
        appearanceActions->addAction(action);
    }
    applyAppearance(savedAppearance);
    connect(appearanceActions, &QActionGroup::triggered, this, [this](QAction *action) {
        const int index = action->data().toInt();
        m_appearance = index;
        QSettings().setValue(QStringLiteral("appearance"), index);
        applyAppearance(index);
    });
    detectSystemAppearance();

    auto *settingsMenu = menuBar()->addMenu(tr("&Settings"));
    m_closeToTray = settingsMenu->addAction(tr("Close to system tray"));
    m_closeToTray->setObjectName(QStringLiteral("closeToTray"));
    m_closeToTray->setCheckable(true);
    m_closeToTray->setChecked(settings.value(QStringLiteral("closeToTray"), false).toBool());
    m_closeToTray->setToolTip(tr("Keep the control panel running when the window is closed, "
                                "if a system tray is available."));
    m_tray = new QSystemTrayIcon(windowIcon(), this);
    m_tray->setToolTip(tr("DNS Control Panel"));
    auto *trayIcons = settingsMenu->addMenu(tr("System tray icon"));
    auto *trayIconActions = new QActionGroup(this);
    trayIconActions->setExclusive(true);
    auto *originalIcon = trayIcons->addAction(tr("Original"));
    originalIcon->setObjectName(QStringLiteral("trayIconOriginal"));
    originalIcon->setCheckable(true);
    auto *monochromeIcon = trayIcons->addAction(tr("White (transparent background)"));
    monochromeIcon->setObjectName(QStringLiteral("trayIconMonochrome"));
    monochromeIcon->setCheckable(true);
    trayIconActions->addAction(originalIcon);
    trayIconActions->addAction(monochromeIcon);
    const bool monochrome = settings.value(QStringLiteral("trayIcon")).toString()
                            == QLatin1String("monochrome");
    originalIcon->setChecked(!monochrome);
    monochromeIcon->setChecked(monochrome);
    const QIcon monochromeTrayIcon(QStringLiteral(":/dns-control-panel/tray-monochrome.png"));
    m_tray->setIcon(monochrome ? monochromeTrayIcon : windowIcon());
    connect(trayIconActions, &QActionGroup::triggered, this,
            [this, monochromeIcon, monochromeTrayIcon](QAction *action) {
        const bool useMonochrome = action == monochromeIcon;
        m_tray->setIcon(useMonochrome ? monochromeTrayIcon : windowIcon());
        QSettings().setValue(QStringLiteral("trayIcon"),
                             useMonochrome ? QStringLiteral("monochrome") : QStringLiteral("original"));
    });
    auto *trayMenu = new QMenu(this);
    trayMenu->setObjectName(QStringLiteral("trayMenu"));
    auto *showAction = trayMenu->addAction(tr("Show DNS Control Panel"));
    showAction->setObjectName(QStringLiteral("trayShow"));
    connect(showAction, &QAction::triggered, this, &MainWindow::showFromTray);
    auto *webAction = trayMenu->addAction(QString());
    webAction->setObjectName(QStringLiteral("trayOpenUrl"));
    connect(webAction, &QAction::triggered, this, &MainWindow::openAdGuard);
    auto *copyWebAction = new QAction(tr("Copy AdGuard Home URL"), this);
    copyWebAction->setObjectName(QStringLiteral("copyAdGuardUrl"));
    trayMenu->addAction(copyWebAction);
    connect(copyWebAction, &QAction::triggered, this, [this] {
        const QUrl url = adGuardAddress();
        if (!url.isEmpty())
            QApplication::clipboard()->setText(url.toString());
    });
    connect(urlLink, &QLabel::customContextMenuRequested, this,
            [urlLink, copyWebAction](const QPoint &position) {
        QMenu menu(urlLink);
        menu.addAction(copyWebAction);
        menu.exec(urlLink->mapToGlobal(position));
    });
    const auto updateUrl = [this, urlLink, webAction, copyWebAction] {
        const QUrl url = adGuardAddress();
        const bool valid = !url.isEmpty();
        const QString address = url.toString();
        urlLink->setText(valid
            ? QStringLiteral("<a href=\"#\">%1</a>").arg(address.toHtmlEscaped())
            : tr("Enter a valid HTTP or HTTPS address above."));
        const QString menuAddress = QString(address).replace(QLatin1Char('&'), QStringLiteral("&&"));
        webAction->setText(valid ? tr("Open AdGuard Home: %1").arg(menuAddress)
                                 : tr("Open AdGuard Home (invalid address)"));
        webAction->setEnabled(valid);
        copyWebAction->setEnabled(valid);
    };
    connect(m_address, &QLineEdit::textChanged, this, updateUrl);
    updateUrl();
    trayMenu->addSeparator();
    auto *clearAdguardAction = trayMenu->addAction(tr("Clear AdGuard Home DNS cache…"));
    clearAdguardAction->setObjectName(QStringLiteral("trayClearAdGuardCache"));
    connect(clearAdguardAction, &QAction::triggered, this, [this] {
        showFromTray();
        clearAdGuardCache();
    });
    auto *clearDnscryptAction = trayMenu->addAction(tr("Clear dnscrypt-proxy DNS cache…"));
    clearDnscryptAction->setObjectName(QStringLiteral("trayClearDnscryptCache"));
    connect(clearDnscryptAction, &QAction::triggered, this, [this, dnscrypt] {
        showFromTray();
        dnscrypt->clearDnsCache();
    });
    trayMenu->addSeparator();
    auto *quitAction = trayMenu->addAction(tr("Quit DNS Control Panel"));
    quitAction->setObjectName(QStringLiteral("trayQuit"));
    connect(quitAction, &QAction::triggered, this, [this] {
        m_quitting = true;
        if (close())
            QApplication::quit();
        else
            m_quitting = false;
    });
    m_tray->setContextMenu(trayMenu);
    connect(m_tray, &QSystemTrayIcon::activated, this, [this](QSystemTrayIcon::ActivationReason reason) {
        if (reason == QSystemTrayIcon::Trigger || reason == QSystemTrayIcon::DoubleClick)
            showFromTray();
    });
    connect(m_closeToTray, &QAction::toggled, this, [this](bool enabled) {
        QSettings().setValue(QStringLiteral("closeToTray"), enabled);
        m_tray->setVisible(enabled);
    });
    m_tray->setVisible(m_closeToTray->isChecked());
    auto *trayMonitor = new QTimer(this);
    trayMonitor->setInterval(5000);
    connect(trayMonitor, &QTimer::timeout, this, [this] {
        if (m_hiddenToTray && !m_quitting && !QSystemTrayIcon::isSystemTrayAvailable()) {
            showFromTray();
            QMessageBox::warning(this, tr("System tray unavailable"),
                                 tr("The system tray is no longer available, so the control panel "
                                    "has been reopened."));
        }
    });
    trayMonitor->start();

    auto *help = menuBar()->addMenu(tr("&Help"));
    auto *guide = help->addAction(tr("Help"));
    guide->setObjectName(QStringLiteral("helpAction"));
    connect(guide, &QAction::triggered, this, [this] {
        QMessageBox::information(this, tr("DNS Control Panel help"),
            tr("Use Start here to choose your service manager and check DNS ports. "
               "The AdGuard Home and dnscrypt-proxy tabs install and manage each service "
               "independently. Integration is optional.\n\n"
               "Installation and service changes require authorization. This experimental "
               "preview is for disposable test systems; back up your system before making changes.\n\n"
               "Right-click the AdGuard Home server URL to copy it. "
               "Settings can keep the panel in the system tray when closed. "
               "Use the tray menu to reopen or quit it. Quitting the panel does not stop the services."));
    });
    auto *about = help->addAction(tr("About DNS Control Panel"));
    about->setObjectName(QStringLiteral("aboutAction"));
    connect(about, &QAction::triggered, this, [this] {
        QMessageBox::about(this, tr("About DNS Control Panel"),
            tr("DNS Control Panel %1\n\n"
               "An experimental desktop interface for managing AdGuard Home and dnscrypt-proxy "
               "as separate system services.\n\n"
               "The panel does not run the DNS services itself.")
                .arg(QStringLiteral(DNS_CONTROL_PANEL_VERSION)));
    });
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    if (!m_quitting && m_closeToTray->isChecked()) {
        if (QSystemTrayIcon::isSystemTrayAvailable()) {
            m_hiddenToTray = true;
            hide();
            event->ignore();
            return;
        }
        QMessageBox::warning(this, tr("System tray unavailable"),
                             tr("No system tray is available. The control panel will close instead. "
                                "The DNS services will continue running."));
    }
    QMainWindow::closeEvent(event);
}

void MainWindow::showFromTray()
{
    m_hiddenToTray = false;
    showNormal();
    raise();
    activateWindow();
}

void MainWindow::applyAppearance(int index)
{
    if (index == 0 && m_systemAppearance != 0)
        index = m_systemAppearance;
    const QString styleSheet = this->styleSheet();
    setStyleSheet({});
    if (index == 0) {
        QApplication::setStyle(m_systemStyle);
        QApplication::setPalette(m_systemPalette);
        setStyleSheet(styleSheet);
        return;
    }
    QApplication::setStyle(QStringLiteral("Fusion"));
    QPalette palette;
    const bool dark = index == 2;
    const QColor background(dark ? "#0d1117" : "#ffffff");
    const QColor surface(dark ? "#161b22" : "#f6f8fa");
    const QColor text(dark ? "#f0f6fc" : "#1f2328");
    const QColor disabled(dark ? "#8b949e" : "#656d76");
    const QColor accent(dark ? "#58a6ff" : "#0969da");
    palette.setColor(QPalette::Window, surface);
    palette.setColor(QPalette::WindowText, text);
    palette.setColor(QPalette::Base, background);
    palette.setColor(QPalette::AlternateBase, surface);
    palette.setColor(QPalette::Text, text);
    palette.setColor(QPalette::Button, surface);
    palette.setColor(QPalette::ButtonText, text);
    palette.setColor(QPalette::Highlight, accent);
    palette.setColor(QPalette::HighlightedText, dark ? QColor("#0d1117") : QColor("#ffffff"));
    palette.setColor(QPalette::Link, accent);
    palette.setColor(QPalette::Disabled, QPalette::Text, disabled);
    palette.setColor(QPalette::Disabled, QPalette::WindowText, disabled);
    palette.setColor(QPalette::Disabled, QPalette::ButtonText, disabled);
    QApplication::setPalette(palette);
    setStyleSheet(styleSheet);
}

void MainWindow::detectSystemAppearance()
{
    const auto applyDetected = [this](int appearance) {
        m_systemAppearance = appearance;
        if (m_appearance == 0)
            applyAppearance(0);
    };
    const auto themeAppearance = [](const QString &theme) {
        return theme.contains(QStringLiteral("dark"), Qt::CaseInsensitive) ? 2 : 0;
    };
    const auto fallback = [this, applyDetected, themeAppearance] {
        const QString overrideTheme = qEnvironmentVariable("GTK_THEME");
        if (!overrideTheme.isEmpty()) {
            applyDetected(themeAppearance(overrideTheme));
            return;
        }
        auto call = QDBusMessage::createMethodCall(
            QStringLiteral("org.xfce.Xfconf"), QStringLiteral("/org/xfce/Xfconf"),
            QStringLiteral("org.xfce.Xfconf"), QStringLiteral("GetProperty"));
        call.setArguments({QStringLiteral("xsettings"), QStringLiteral("/Net/ThemeName")});
        auto *watcher = new QDBusPendingCallWatcher(
            QDBusConnection::sessionBus().asyncCall(call, 1500), this);
        connect(watcher, &QDBusPendingCallWatcher::finished, this,
                [applyDetected, themeAppearance](QDBusPendingCallWatcher *finished) {
            const QDBusPendingReply<QDBusVariant> reply = *finished;
            int appearance = 0;
            const QString theme = reply.isError() ? QString() : reply.value().variant().toString();
            if (!theme.isEmpty())
                appearance = themeAppearance(theme);
            else {
                QSettings gtk(QDir(QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation))
                                  .filePath(QStringLiteral("gtk-3.0/settings.ini")),
                              QSettings::IniFormat);
                appearance = themeAppearance(gtk.value(QStringLiteral("Settings/gtk-theme-name")).toString());
                if (gtk.value(QStringLiteral("Settings/gtk-application-prefer-dark-theme")).toBool())
                    appearance = 2;
            }
            applyDetected(appearance);
            finished->deleteLater();
        });
    };
    auto call = QDBusMessage::createMethodCall(
        QStringLiteral("org.freedesktop.portal.Desktop"),
        QStringLiteral("/org/freedesktop/portal/desktop"),
        QStringLiteral("org.freedesktop.portal.Settings"), QStringLiteral("Read"));
    call.setArguments({QStringLiteral("org.freedesktop.appearance"), QStringLiteral("color-scheme")});
    auto *watcher = new QDBusPendingCallWatcher(
        QDBusConnection::sessionBus().asyncCall(call, 1500), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this,
            [applyDetected, fallback](QDBusPendingCallWatcher *finished) {
        const QDBusPendingReply<QDBusVariant> reply = *finished;
        QVariant value;
        if (!reply.isError())
            value = reply.value().variant();
        if (value.metaType() == QMetaType::fromType<QDBusVariant>())
            value = value.value<QDBusVariant>().variant();
        bool ok = false;
        const uint scheme = value.toUInt(&ok);
        if (ok && (scheme == 1 || scheme == 2))
            applyDetected(scheme == 1 ? 2 : 1);
        else
            fallback();
        finished->deleteLater();
    });
}

void MainWindow::openAdGuard()
{
    const QUrl url = adGuardAddress();
    if (url.isEmpty()) {
        QMessageBox::warning(this, tr("Invalid address"),
                             tr("Enter an HTTP or HTTPS address without credentials or a query, "
                                "for example http://127.0.0.1:3000."));
        return;
    }
    QSettings().setValue(QStringLiteral("adguard/address"), url.toString());
    if (!QDesktopServices::openUrl(url)) {
        QMessageBox::warning(this, tr("Could not open browser"),
                             tr("Open the address in a browser manually and check that "
                                "AdGuard Home is running."));
    }
}

void MainWindow::saveAdGuardAddress()
{
    const QUrl url = adGuardAddress();
    if (url.isEmpty()) {
        QMessageBox::warning(this, tr("Invalid address"),
                             tr("Enter an HTTP or HTTPS address without credentials or a query."));
        return;
    }
    QSettings settings;
    settings.setValue(QStringLiteral("adguard/address"), url.toString());
    settings.sync();
    if (settings.status() != QSettings::NoError) {
        QMessageBox::warning(this, tr("Address not saved"),
                             tr("Could not save the web address. Check the settings file permissions."));
        return;
    }
    m_connectionStatus->setText(tr("Address saved. Connection not checked."));
}

QUrl MainWindow::adGuardAddress() const
{
    const QUrl url = QUrl::fromUserInput(m_address->text().trimmed());
    if (!url.isValid() || (url.scheme() != QLatin1String("http") && url.scheme() != QLatin1String("https"))
        || url.host().isEmpty() || !url.userInfo().isEmpty() || url.hasQuery())
        return {};
    return url;
}

void MainWindow::clearAdGuardCache()
{
    if (m_clearingAdGuardCache)
        return;
    QUrl url = adGuardAddress();
    if (url.isEmpty()) {
        QMessageBox::warning(this, tr("Cache not cleared"),
                             tr("Enter a valid AdGuard Home address on the Start here page."));
        return;
    }
    url.setFragment({});
    QString path = url.path();
    if (!path.endsWith(QLatin1Char('/')))
        path.append(QLatin1Char('/'));
    url.setPath(path + QStringLiteral("control/cache_clear"));
    if (QMessageBox::question(this, tr("Clear AdGuard Home DNS cache"),
                              tr("Clear the DNS cache at %1? This does not clear other services' caches.")
                                  .arg(url.toString()),
                              QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
        return;
    m_clearingAdGuardCache = true;
    m_clearAdGuardCache->setEnabled(false);
    sendAdGuardCacheClear(url);
}

void MainWindow::sendAdGuardCacheClear(const QUrl &url, const QByteArray &authorization)
{
    QNetworkRequest request(url);
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    request.setAttribute(QNetworkRequest::CookieLoadControlAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::CookieSaveControlAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::AuthenticationReuseAttribute, QNetworkRequest::Manual);
    if (!authorization.isEmpty())
        request.setRawHeader("Authorization", authorization);
    auto *reply = m_network->post(request, QByteArray());
    auto *timer = new QTimer(reply);
    timer->setSingleShot(true);
    connect(timer, &QTimer::timeout, reply, &QNetworkReply::abort);
    connect(reply, &QNetworkReply::readyRead, reply, [reply] {
        if (reply->bytesAvailable() > 4096)
            reply->abort();
    });
    connect(reply, &QNetworkReply::finished, this, [this, reply, url, authenticated = !authorization.isEmpty()] {
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QByteArray body = reply->read(4097);
        const bool ok = reply->error() == QNetworkReply::NoError && status == 200
            && body.trimmed() == QByteArrayLiteral("OK");
        reply->deleteLater();
        if (status == 401 && !authenticated) {
            QHostAddress host;
            const bool local = host.setAddress(url.host()) && host.isLoopback();
            if (url.scheme() != QLatin1String("https") && !local) {
                m_clearingAdGuardCache = false;
                m_clearAdGuardCache->setEnabled(true);
                QMessageBox::warning(this, tr("Cache not cleared"),
                                     tr("Credentials are only sent over HTTPS or to a numeric loopback "
                                        "address such as 127.0.0.1."));
                return;
            }
            bool accepted = false;
            const QString username = QInputDialog::getText(this, tr("AdGuard Home sign-in"),
                tr("Username for %1:").arg(url.host()), QLineEdit::Normal, {}, &accepted);
            if (accepted && !username.isEmpty() && !username.contains(QLatin1Char(':'))) {
                const QString password = QInputDialog::getText(this, tr("AdGuard Home sign-in"),
                    tr("Password:"), QLineEdit::Password, {}, &accepted);
                if (accepted) {
                    sendAdGuardCacheClear(url, QByteArrayLiteral("Basic ")
                        + (username.toUtf8() + ':' + password.toUtf8()).toBase64());
                    return;
                }
            }
            m_clearingAdGuardCache = false;
            m_clearAdGuardCache->setEnabled(true);
            QMessageBox::information(this, tr("Cache not cleared"), tr("Sign-in was cancelled or invalid."));
            return;
        }
        m_clearingAdGuardCache = false;
        m_clearAdGuardCache->setEnabled(true);
        if (ok)
            QMessageBox::information(this, tr("Cache cleared"), tr("AdGuard Home reported its DNS cache was cleared."));
        else
            QMessageBox::warning(this, tr("Cache clear not confirmed"),
                                 tr("AdGuard Home did not confirm the cache clear (HTTP status %1). "
                                    "Check the address, credentials and connection. The operation may have occurred.")
                                     .arg(status));
    });
    timer->start(10000);
}

void MainWindow::checkAdGuard()
{
    QUrl url = adGuardAddress();
    if (url.isEmpty()) {
        m_connectionStatus->setText(tr("Invalid address. Enter an HTTP or HTTPS address without "
                                       "credentials or a query."));
        return;
    }

    QSettings().setValue(QStringLiteral("adguard/address"), url.toString());
    url.setFragment(QString());
    QString path = url.path();
    if (!path.endsWith(QLatin1Char('/')))
        path.append(QLatin1Char('/'));
    url.setPath(path + QStringLiteral("control/status"));
    QNetworkRequest request(url);
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    request.setAttribute(QNetworkRequest::CookieLoadControlAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::CookieSaveControlAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::AuthenticationReuseAttribute, QNetworkRequest::Manual);
    request.setRawHeader("Accept", "application/json");

    m_address->setEnabled(false);
    m_checkConnection->setEnabled(false);
    m_connectionStatus->setText(tr("Checking connection…"));
    auto *reply = m_network->get(request);
    auto *timeout = new QTimer(reply);
    timeout->setSingleShot(true);
    connect(timeout, &QTimer::timeout, reply, &QNetworkReply::abort);
    connect(reply, &QNetworkReply::readyRead, reply, [reply] {
        if (reply->bytesAvailable() > 65536)
            reply->abort();
        else
            reply->readAll();
    });
    connect(reply, &QNetworkReply::finished, this, [this, reply] {
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        if (reply->error() == QNetworkReply::NoError && status >= 200 && status < 300) {
            m_connectionStatus->setText(tr("The web interface responded. Open it to manage AdGuard Home."));
        } else if (status == 401 || status == 403) {
            m_connectionStatus->setText(tr("The interface requires authorization. Open it in your browser to sign in."));
        } else if (status == 404) {
            m_connectionStatus->setText(tr("The status endpoint was not found. Check the address and port; "
                                           "initial setup may not be complete."));
        } else if (status >= 300 && status < 400) {
            m_connectionStatus->setText(tr("The interface redirected the request. Redirects are not followed; "
                                           "check the configured address."));
        } else {
            m_connectionStatus->setText(tr("Could not check the interface. Check that the service is running, "
                                           "the address is correct, and HTTPS certificates are trusted."));
        }
        m_address->setEnabled(true);
        m_checkConnection->setEnabled(true);
        reply->deleteLater();
    });
    timeout->start(5000);
}
