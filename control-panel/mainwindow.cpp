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
#include <QComboBox>
#include <QDesktopServices>
#include <QFormLayout>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QMenuBar>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPushButton>
#include <QScrollArea>
#include <QSettings>
#include <QSignalBlocker>
#include <QStyle>
#include <QTimer>
#include <QTabWidget>
#include <QUrl>
#include <QVBoxLayout>

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent), m_systemPalette(QApplication::palette()),
      m_systemStyle(QApplication::style()->objectName()), m_address(new QLineEdit(this)),
      m_connectionStatus(new QLabel(tr("Connection not checked."), this)),
      m_checkConnection(new QPushButton(tr("Check connection"), this)),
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
    installationLayout->addWidget(adguardArchive);
    adguardLayout->addWidget(installation);
    dnscryptLayout->addWidget(dnscryptArchive);
    dnscryptLayout->addWidget(new ConfigCheckCard(content));
    integrationLayout->addWidget(new IntegrationCard(content));
    auto *editDraft = new QPushButton(tr("Edit dnscrypt-proxy configuration draft…"), content);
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
    installationLayout->addWidget(adguardRelease);
    adguardLayout->addWidget(adguardVersion);
    auto *dnscryptVersion = new VersionCard(tr("dnscrypt-proxy local version"), ServiceId::DnscryptProxy, content);
    auto *dnscryptRelease = new ReleaseCard(tr("dnscrypt-proxy releases"),
        QUrl(QStringLiteral("https://api.github.com/repos/DNSCrypt/dnscrypt-proxy/releases/latest")),
        QStringLiteral("https://github.com/DNSCrypt/dnscrypt-proxy/releases"), content);
    connect(dnscryptVersion, &VersionCard::versionChanged, dnscryptRelease, &ReleaseCard::setLocalVersion);
    dnscryptLayout->addWidget(dnscryptVersion);
    dnscryptLayout->addWidget(dnscryptRelease);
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
    auto *open = new QPushButton(tr("Open web interface"), webGroup);
    connect(open, &QPushButton::clicked, this, &MainWindow::openAdGuard);
    webLayout->addRow(open);
    connect(m_checkConnection, &QPushButton::clicked, this, &MainWindow::checkAdGuard);
    webLayout->addRow(m_checkConnection);
    m_connectionStatus->setAccessibleName(tr("Connection status"));
    m_connectionStatus->setWordWrap(true);
    webLayout->addRow(m_connectionStatus);
    webLayout->addRow(adviceButton(tr("AdGuard Home interface"),
        tr("The initial setup usually uses port 3000. After setup, use the address and port "
           "configured in AdGuard Home. The interface may be unavailable while the service is stopped."),
        webGroup));
    adguardLayout->addWidget(webGroup);

    for (auto *pageLayout : {overviewLayout, adguardLayout, dnscryptLayout, integrationLayout})
        pageLayout->addStretch();
    setCentralWidget(content);

    int savedAppearance = settings.value(QStringLiteral("appearance"), 0).toInt();
    if (savedAppearance < 0 || savedAppearance > 2)
        savedAppearance = 0;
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
        QSettings().setValue(QStringLiteral("appearance"), index);
        applyAppearance(index);
    });
}

void MainWindow::applyAppearance(int index)
{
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

void MainWindow::openAdGuard()
{
    const QUrl url = adGuardAddress();
    if (url.isEmpty()) {
        QMessageBox::warning(this, tr("Invalid address"),
                             tr("Enter an HTTP or HTTPS address without credentials, a query, or a fragment, "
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

QUrl MainWindow::adGuardAddress() const
{
    const QUrl url = QUrl::fromUserInput(m_address->text().trimmed());
    if (!url.isValid() || (url.scheme() != QLatin1String("http") && url.scheme() != QLatin1String("https"))
        || url.host().isEmpty() || !url.userInfo().isEmpty() || url.hasQuery() || url.hasFragment())
        return {};
    return url;
}

void MainWindow::checkAdGuard()
{
    QUrl url = adGuardAddress();
    if (url.isEmpty()) {
        m_connectionStatus->setText(tr("Invalid address. Enter an HTTP or HTTPS address without "
                                       "credentials, a query, or a fragment."));
        return;
    }

    QSettings().setValue(QStringLiteral("adguard/address"), url.toString());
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
