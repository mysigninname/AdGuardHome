#include "configdraftdialog.h"
#include "configcheckcard.h"
#include "configdraftguide.h"
#include "configdraftio.h"
#include "configsettings.h"
#include "dnscryptlisteners.h"
#include "downloadextraction.h"
#include "portcheck.h"

#include <QCloseEvent>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QKeySequence>
#include <QLabel>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLineEdit>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QTemporaryFile>
#include <QTimer>
#include <QSplitter>
#include <QStringDecoder>
#include <QStyle>
#include <QTabWidget>
#include <QTextCursor>
#include <QTextDocument>
#include <QVBoxLayout>

#include <memory>

ConfigDraftDialog::ConfigDraftDialog(QWidget *parent, const QString &authorizationProgram,
                                     const QString &privilegedHelper)
    : QDialog(parent), m_editor(new QPlainTextEdit(this)),
      m_settings(new ConfigSettings(m_editor, this)), m_editorTabs(new QTabWidget(this)),
      m_reference(new QPlainTextEdit(this)), m_referencePane(new QWidget(this)),
      m_search(new QLineEdit(this)),
      m_source(new QLabel(tr("No file loaded."), this)),
      m_status(new QLabel(tr("No file loaded."), this)),
      m_referenceStatus(new QLabel(tr("No reference sample loaded."), this)),
      m_searchStatus(new QLabel(this)),
      m_listenerStatus(new QLabel(tr("Listen ports have not been checked."), this)),
      m_listenerTimer(new QTimer(this)),
      m_save(new QPushButton(tr("Save new copy…"), this)),
      m_prepare(new QPushButton(tr("Prepare initial system configuration…"), this)),
      m_check(new QPushButton(tr("Check draft…"), this)),
      m_backup(new QPushButton(tr("Back up opened system configuration…"), this)),
      m_apply(new QPushButton(tr("Apply system configuration…"), this)),
      m_restore(new QPushButton(tr("Review and restore backup…"), this)),
      m_openReference(new QPushButton(tr("Open reference sample…"), this)),
      m_archiveReference(new QPushButton(tr("Compare with release example…"), this)),
      m_authorizationProgram(authorizationProgram.isEmpty()
                                 ? QStringLiteral("/usr/bin/pkexec") : authorizationProgram),
      m_privilegedHelper(privilegedHelper)
{
    if (m_privilegedHelper.isEmpty()) {
        const QString appDir = qEnvironmentVariable("APPDIR");
        m_privilegedHelper = appDir.isEmpty()
            ? QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("dns-control-helper"))
            : QDir(appDir).filePath(QStringLiteral("bin/dns-control-helper"));
    }
    setWindowTitle(tr("dnscrypt-proxy configuration draft"));
    resize(820, 720);
    auto *layout = new QVBoxLayout(this);
    setStyleSheet(configDraftStyleSheet());
    auto *menuBar = new QMenuBar(this);
    menuBar->setNativeMenuBar(false);
    layout->setMenuBar(menuBar);
    auto *helpMenu = menuBar->addMenu(tr("&Help"));
    const auto addGuide = [this, helpMenu](const QString &title, const QString &text) {
        auto *action = helpMenu->addAction(title);
        connect(action, &QAction::triggered, this,
                [this, title, text] { showConfigGuide(this, title, text); });
        return action;
    };
    addGuide(tr("Getting started"),
             tr("New installation\n"
                "1. Open the configuration sample from the selected release archive.\n"
                "2. Change only what you need, starting with listen_addresses and server_names.\n"
                "3. Check the draft.\n"
                "4. Choose Prepare initial system configuration.\n\n"
                "Existing installation\n"
                "1. Select and inspect the matching release archive.\n"
                "2. Open the configuration sample from that archive, then Open system configuration.\n"
                "3. Edit, then Back up and Apply.\n"
                "4. Use Review and restore backup to go back.\n\n"
                "Apply and restore do not restart the service."))
        ->setShortcut(QKeySequence::HelpContents);
    addGuide(tr("Editing and tabs"),
             tr("Settings starts with Essentials, then lists the active options by section.\n"
                "Use a switch for on/off values, or double-click any other value to change it.\n"
                "Descriptions other than Essentials come from comments in your file.\n"
                "Raw TOML shows the whole file, including comments and disabled options.\n"
                "Hover over a tab or button for a short description.\n"
                "See Help → Reference samples for comparing your draft.\n"
                "Line endings and Unicode paragraph separators are saved as LF."));
    addGuide(tr("Reference samples"),
             tr("A reference is a read-only file shown beside your draft. Use it to compare "
                "settings and comments when troubleshooting or reviewing changes. It does not "
                "validate, apply or restore your draft.\n\n"
                "Open reference sample lets you choose any TOML file, such as a configuration "
                "you saved when it was working. It is not automatically a backup or the original "
                "example; the panel does not verify its version, origin or whether it worked.\n\n"
                "Compare with release example opens the unedited example from the linked release "
                "archive, or asks you to choose a downloaded release or another archive. "
                "The archive is not changed. Choose "
                "the release you intend to run and check its authenticity; a chosen archive is "
                "not automatically linked to the draft for validation.\n\n"
                "Compare setting names reports active names and TOML types, not values or "
                "compatibility. Reference files may contain sensitive settings."));
    addGuide(tr("Safety and privacy"),
             tr("Edits stay in a local draft. Saving a copy does not apply or validate it.\n"
                "Drafts, references and backups may contain sensitive values.\n"
                "A port check does not reserve a port or identify the service using it.\n"
                "Do not stop AdGuard Home to free port 53 without checking its role."));
    auto *intro = new QLabel(tr("New here? See Help → Getting started. Edits stay in a local draft "
                                "until you apply them, and may show sensitive values."), this);
    intro->setWordWrap(true);
    layout->addWidget(intro);
    auto *open = new QPushButton(tr("Open file…"), this);
    auto *openSystem = new QPushButton(tr("Open system configuration…"), this);
    m_archiveReference->setObjectName(QStringLiteral("compareReleaseExample"));
    open->setToolTip(configTip(tr("Edit a configuration file of your choice.")));
    openSystem->setToolTip(configTip(tr("Read the installed configuration into a draft. "
                                        "Requires authorization; changes nothing.")));
    m_openReference->setToolTip(configTip(tr("Compare a chosen TOML file, such as a saved "
                                            "working configuration, beside your draft. Read-only; "
                                            "it does not apply or validate changes.")));
    m_archiveReference->setToolTip(configTip(tr("Show the unedited example from the linked or "
                                                "chosen release archive beside your draft, read-only.")));
    m_check->setToolTip(configTip(tr("Test the draft with the program from the selected archive.")));
    m_save->setToolTip(configTip(tr("Save the draft as a new file. Nothing is applied.")));
    m_prepare->setToolTip(configTip(tr("First installation: write the draft as the system "
                                       "configuration.")));
    m_backup->setToolTip(configTip(tr("Keep a private copy of the opened system configuration.")));
    m_apply->setToolTip(configTip(tr("Validate the draft and replace the system configuration. "
                                     "The service is not restarted.")));
    m_restore->setToolTip(configTip(tr("Review the backup, then swap it back in.")));
    for (auto *button : {m_check, m_prepare, m_apply})
        button->setProperty("primaryAction", true);
    auto *steps = new QHBoxLayout;
    const auto addStep = [this, steps](const QString &title) {
        auto *box = new QGroupBox(title, this);
        auto *grid = new QGridLayout(box);
        steps->addWidget(box);
        return grid;
    };
    auto *openStep = addStep(tr("1. Open"));
    openStep->addWidget(open, 0, 0);
    openStep->addWidget(openSystem, 1, 0);
    openStep->addWidget(m_openReference, 2, 0);
    openStep->addWidget(m_archiveReference, 3, 0);
    auto *checkStep = addStep(tr("2. Check and save"));
    checkStep->addWidget(m_check, 0, 0);
    checkStep->addWidget(m_save, 1, 0);
    checkStep->setRowStretch(2, 1);
    auto *systemStep = addStep(tr("3. Update the system"));
    systemStep->addWidget(m_prepare, 0, 0);
    systemStep->addWidget(m_backup, 1, 0);
    systemStep->addWidget(m_apply, 2, 0);
    systemStep->addWidget(m_restore, 3, 0);
    layout->addLayout(steps);
    m_source->setAccessibleName(tr("Opened configuration file"));
    m_source->setTextFormat(Qt::PlainText);
    m_source->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_source->setWordWrap(true);
    m_editor->setAccessibleName(tr("dnscrypt-proxy configuration draft"));
    m_editor->setEnabled(false);
    m_reference->setAccessibleName(tr("dnscrypt-proxy reference sample"));
    m_reference->setReadOnly(true);
    m_reference->setEnabled(false);
    m_referenceStatus->setAccessibleName(tr("Reference sample status"));
    m_referenceStatus->setTextFormat(Qt::PlainText);
    m_referenceStatus->setWordWrap(true);
    m_referenceStatus->setTextInteractionFlags(Qt::TextSelectableByMouse);
    auto *splitter = new QSplitter(Qt::Horizontal, this);
    auto *draftPane = new QWidget(splitter);
    auto *draftLayout = new QVBoxLayout(draftPane);
    draftLayout->setContentsMargins(0, 0, 0, 0);
    draftLayout->addWidget(m_source);
    m_editorTabs->setAccessibleName(tr("Configuration editing modes"));
    m_editorTabs->addTab(m_settings, tr("Settings"));
    m_editorTabs->addTab(m_editor, tr("Raw TOML"));
    m_editorTabs->setTabToolTip(0, configTip(tr("Active options grouped by section. "
                                                "Double-click a value to change it.")));
    m_editorTabs->setTabToolTip(1, configTip(tr("The whole file, including comments and "
                                                "disabled options.")));
    draftLayout->addWidget(m_editorTabs);
    auto *referenceLayout = new QVBoxLayout(m_referencePane);
    referenceLayout->setContentsMargins(0, 0, 0, 0);
    referenceLayout->addWidget(m_referenceStatus);
    referenceLayout->addWidget(m_reference);
    splitter->addWidget(draftPane);
    splitter->addWidget(m_referencePane);
    m_referencePane->hide();
    layout->addWidget(splitter);
    auto *searchRow = new QHBoxLayout;
    m_search->setAccessibleName(tr("Find configuration text"));
    m_search->setPlaceholderText(tr("Find text (not saved)"));
    auto *findDraft = new QPushButton(tr("Find in draft"), this);
    auto *findReference = new QPushButton(tr("Find in reference"), this);
    auto *compare = new QPushButton(tr("Compare setting names…"), this);
    searchRow->addWidget(m_search);
    searchRow->addWidget(findDraft);
    searchRow->addWidget(findReference);
    searchRow->addWidget(compare);
    layout->addLayout(searchRow);
    m_searchStatus->setAccessibleName(tr("Search status"));
    m_searchStatus->setTextFormat(Qt::PlainText);
    m_searchStatus->setWordWrap(true);
    layout->addWidget(m_searchStatus);
    m_save->setEnabled(false);
    m_prepare->setEnabled(false);
    m_check->setEnabled(false);
    m_backup->setEnabled(false);
    m_apply->setEnabled(false);
    m_restore->setEnabled(false);
    m_status->setAccessibleName(tr("Draft status"));
    m_status->setTextFormat(Qt::PlainText);
    m_status->setWordWrap(true);
    layout->addWidget(m_status);
    m_listenerStatus->setAccessibleName(tr("Draft listen port status"));
    m_listenerStatus->setTextFormat(Qt::PlainText);
    m_listenerStatus->setWordWrap(true);
    m_listenerStatus->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_listenerStatus->setProperty("tone", QStringLiteral("info"));
    layout->addWidget(m_listenerStatus);
    auto *close = new QPushButton(tr("Close"), this);
    layout->addWidget(close);
    connect(open, &QPushButton::clicked, this, &ConfigDraftDialog::openFile);
    connect(openSystem, &QPushButton::clicked, this, &ConfigDraftDialog::openSystemConfig);
    connect(m_backup, &QPushButton::clicked, this, &ConfigDraftDialog::backupSystemConfig);
    connect(m_apply, &QPushButton::clicked, this, &ConfigDraftDialog::applySystemConfig);
    connect(m_restore, &QPushButton::clicked, this, &ConfigDraftDialog::reviewSystemBackup);
    connect(m_openReference, &QPushButton::clicked, this, &ConfigDraftDialog::openReference);
    connect(m_archiveReference, &QPushButton::clicked, this, &ConfigDraftDialog::openArchiveReference);
    connect(findDraft, &QPushButton::clicked, this, [this] { findIn(m_editor); });
    connect(findReference, &QPushButton::clicked, this, [this] { findIn(m_reference); });
    connect(compare, &QPushButton::clicked, this, [this] {
        if (!m_editor->isEnabled() || !m_reference->isEnabled()) {
            m_searchStatus->setText(tr("Open a draft and reference before comparing settings."));
            return;
        }
        QString draft = m_editor->document()->toRawText();
        QString reference = m_reference->document()->toRawText();
        draft.replace(QChar::ParagraphSeparator, QLatin1Char('\n'));
        reference.replace(QChar::ParagraphSeparator, QLatin1Char('\n'));
        QDialog dialog(this);
        dialog.setWindowTitle(tr("Compare setting names"));
        dialog.resize(700, 500);
        auto *layout = new QVBoxLayout(&dialog);
        auto *result = new QPlainTextEdit(&dialog);
        result->setAccessibleName(tr("Settings comparison result"));
        result->setReadOnly(true);
        result->setPlainText(compareConfigSettings(draft, reference));
        layout->addWidget(result);
        auto *close = new QPushButton(tr("Close"), &dialog);
        connect(close, &QPushButton::clicked, &dialog, &QDialog::accept);
        layout->addWidget(close);
        dialog.exec();
    });
    connect(m_save, &QPushButton::clicked, this, &ConfigDraftDialog::saveCopy);
    connect(m_prepare, &QPushButton::clicked, this, &ConfigDraftDialog::prepareInitialConfig);
    connect(m_check, &QPushButton::clicked, this, &ConfigDraftDialog::checkDraft);
    connect(close, &QPushButton::clicked, this, &QDialog::reject);
    m_listenerTimer->setSingleShot(true);
    connect(m_listenerTimer, &QTimer::timeout, this, &ConfigDraftDialog::checkListeners);
    connect(m_editor, &QPlainTextEdit::textChanged, this, [this] {
        m_listenerStatus->setText(tr("Listen ports have not been checked for these edits."));
        setListenerTone("info");
        m_listenerTimer->start(500);
    });
    connect(m_editorTabs, &QTabWidget::currentChanged, this, [this](int index) {
        if (m_editorTabs->widget(index) == m_settings)
            m_settings->refresh();
    });
    connect(m_editor->document(), &QTextDocument::modificationChanged, this, [this](bool modified) {
        if (modified)
            m_status->setText(tr("Unsaved changes."));
    });
}

void ConfigDraftDialog::loadArchiveSample(const QString &archivePath, const QString &sha256)
{
    if (m_loadingSample || !confirmDiscard())
        return;
    m_loadingSample = true;
    m_editor->setEnabled(false);
    m_settings->refresh();
    m_listenerTimer->stop();
    m_listenerStatus->setText(tr("Listen ports have not been checked."));
    setListenerTone("info");
    m_save->setEnabled(false);
    m_prepare->setEnabled(false);
    m_check->setEnabled(false);
    m_backup->setEnabled(false);
    m_apply->setEnabled(false);
    m_restore->setEnabled(false);
    m_systemDigest.clear();
    m_archivePath.clear();
    m_archiveDigest.clear();
    m_status->setText(tr("Reading the sample from the selected archive locally…"));
    auto *process = new QProcess(this);
    process->setStandardErrorFile(QProcess::nullDevice());
    auto *timeout = new QTimer(process);
    timeout->setSingleShot(true);
    connect(timeout, &QTimer::timeout, process, &QProcess::kill);
    connect(process, &QProcess::readyReadStandardOutput, process, [process] {
        if (process->bytesAvailable() > 8 * 1024 * 1024)
            process->kill();
    });
    connect(process, &QProcess::errorOccurred, this, [this, process](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            m_loadingSample = false;
            m_status->setText(tr("Could not start the archive inspector. No sample was loaded."));
            process->deleteLater();
        }
    });
    connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this, process, archivePath, sha256](int code, QProcess::ExitStatus status) {
        m_loadingSample = false;
        const QJsonObject result = QJsonDocument::fromJson(process->readAllStandardOutput()).object();
        if (status != QProcess::NormalExit || code != 0
            || !result.value(QStringLiteral("ok")).toBool()
            || !result.value(QStringLiteral("sample")).isString()) {
            m_status->setText(tr("Could not load the sample: the archive changed, is unreadable, or "
                                 "has no single valid UTF-8 sample. Inspect or download it again."));
        } else {
            m_editor->setPlainText(result.value(QStringLiteral("sample")).toString());
            m_editor->document()->setModified(false);
            m_editor->setEnabled(true);
            m_settings->refresh();
            m_save->setEnabled(true);
            m_prepare->setEnabled(true);
            m_check->setEnabled(true);
            m_archivePath = archivePath;
            m_archiveDigest = sha256;
            m_source->setText(tr("Sample from: %1").arg(archivePath));
            m_status->setText(tr("Release sample loaded. Review and edit before preparing configuration; "
                                 "nothing has been applied or validated."));
        }
        process->deleteLater();
    });
    process->start(QDir(QCoreApplication::applicationDirPath())
                       .filePath(QStringLiteral("dns-archive-inspector")),
                   {QStringLiteral("dnscrypt-sample"), archivePath, sha256});
    timeout->start(120000);
}

void ConfigDraftDialog::openSystemConfig()
{
    if (m_loadingSample || !confirmDiscard())
        return;
    if (!QFileInfo(m_authorizationProgram).isExecutable()
        || !QFileInfo(m_privilegedHelper).isExecutable()) {
        m_status->setText(tr("The authorization tool or service helper is unavailable. No configuration was read."));
        return;
    }
    if (QMessageBox::question(this, tr("Open system configuration"),
        tr("Authorize reading /opt/dnscrypt-proxy/dnscrypt-proxy.toml into this editor? "
           "Its contents may be sensitive. Applying changes requires separate authorization "
           "and a matching release archive; the service is not restarted automatically."),
        QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
        return;

    const bool wasEnabled = m_editor->isEnabled();
    const bool couldSave = m_save->isEnabled();
    const bool couldPrepare = m_prepare->isEnabled();
    const bool couldCheck = m_check->isEnabled();
    const bool couldBackup = m_backup->isEnabled();
    const bool couldApply = m_apply->isEnabled();
    const bool couldRestore = m_restore->isEnabled();
    m_loadingSample = true;
    m_editor->setEnabled(false);
    m_save->setEnabled(false);
    m_prepare->setEnabled(false);
    m_check->setEnabled(false);
    m_backup->setEnabled(false);
    m_apply->setEnabled(false);
    m_restore->setEnabled(false);
    m_status->setText(tr("Waiting for authorization to read the system configuration…"));
    auto *process = new QProcess(this);
    process->setStandardInputFile(QProcess::nullDevice());
    process->setStandardErrorFile(QProcess::nullDevice());
    const auto output = std::make_shared<QByteArray>();
    const auto tooLarge = std::make_shared<bool>(false);
    connect(process, &QProcess::readyReadStandardOutput, process, [process, output, tooLarge] {
        output->append(process->read(ConfigDraftIO::maxBytes + 1 - output->size()));
        if (output->size() > ConfigDraftIO::maxBytes) {
            *tooLarge = true;
            process->kill();
        }
    });
    auto *timer = new QTimer(process);
    timer->setSingleShot(true);
    connect(timer, &QTimer::timeout, process, &QProcess::kill);
    const auto finish = [this, process, output, tooLarge, wasEnabled, couldSave, couldPrepare, couldCheck, couldBackup, couldApply, couldRestore]
                        (bool success) {
        output->append(process->readAllStandardOutput());
        QStringDecoder decoder(QStringDecoder::Utf8);
        const QString text = decoder.decode(*output);
        m_loadingSample = false;
        if (!success || *tooLarge || output->isEmpty() || output->size() > ConfigDraftIO::maxBytes
            || decoder.hasError() || text.contains(QChar::Null)) {
            m_editor->setEnabled(wasEnabled);
            m_save->setEnabled(couldSave);
            m_prepare->setEnabled(couldPrepare);
            m_check->setEnabled(couldCheck);
            m_backup->setEnabled(couldBackup);
            m_apply->setEnabled(couldApply);
            m_restore->setEnabled(couldRestore);
            m_status->setText(tr("Could not read the system configuration. Authorization may have been "
                                 "cancelled, or the file or system directories may be unavailable or unsafe. "
                                 "The previous draft was not changed."));
        } else {
            m_editor->setPlainText(text);
            m_editor->document()->setModified(false);
            m_editor->setEnabled(true);
            m_save->setEnabled(true);
            m_prepare->setEnabled(false);
            m_check->setEnabled(true);
            m_systemDigest = QString::fromLatin1(
                QCryptographicHash::hash(*output, QCryptographicHash::Sha256).toHex());
            m_backup->setEnabled(true);
            m_apply->setEnabled(!m_archivePath.isEmpty());
            m_restore->setEnabled(!m_archivePath.isEmpty());
            m_source->setText(tr("Draft read from /opt/dnscrypt-proxy/dnscrypt-proxy.toml"));
            m_status->setText(m_archivePath.isEmpty()
                ? tr("System configuration opened. To apply or restore, first load the sample from an inspected matching archive, then reopen this configuration.")
                : tr("System configuration opened. Apply or restore validates against the selected archive and installed executable."));
        }
        m_settings->refresh();
        process->deleteLater();
    };
    connect(process, &QProcess::errorOccurred, this, [finish](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart)
            finish(false);
    });
    connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [finish](int code, QProcess::ExitStatus status) {
        finish(status == QProcess::NormalExit && code == 0);
    });
    process->start(m_authorizationProgram, {m_privilegedHelper, QStringLiteral("read-dnscrypt-config")});
    timer->start(120000);
}

void ConfigDraftDialog::backupSystemConfig()
{
    if (m_loadingSample || m_systemDigest.isEmpty() || !m_backup->isEnabled())
        return;
    if (QMessageBox::question(this, tr("Back up system configuration"),
        tr("Create a root-owned private backup at "
           "/opt/dnscrypt-proxy/dnscrypt-proxy.toml.control-panel.backup? "
           "The backup will contain sensitive configuration. An existing backup is never overwritten. "
           "The system file must still match the version opened in this editor. "
           "This does not apply the draft or restart the service."),
        QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
        return;
    m_loadingSample = true;
    m_backup->setEnabled(false);
    m_apply->setEnabled(false);
    m_restore->setEnabled(false);
    m_status->setText(tr("Waiting for authorization to back up the system configuration…"));
    auto *process = new QProcess(this);
    process->setStandardInputFile(QProcess::nullDevice());
    process->setStandardOutputFile(QProcess::nullDevice());
    process->setStandardErrorFile(QProcess::nullDevice());
    auto *timer = new QTimer(process);
    timer->setSingleShot(true);
    connect(timer, &QTimer::timeout, process, &QProcess::kill);
    connect(process, &QProcess::errorOccurred, this, [this, process](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            m_loadingSample = false;
            m_backup->setEnabled(!m_systemDigest.isEmpty());
            m_apply->setEnabled(!m_systemDigest.isEmpty() && !m_archivePath.isEmpty());
            m_restore->setEnabled(!m_systemDigest.isEmpty() && !m_archivePath.isEmpty());
            m_status->setText(tr("Could not start authorization. No backup was created."));
            process->deleteLater();
        }
    });
    connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this, process](int code, QProcess::ExitStatus status) {
        m_loadingSample = false;
        m_backup->setEnabled(!m_systemDigest.isEmpty());
        m_apply->setEnabled(!m_systemDigest.isEmpty() && !m_archivePath.isEmpty());
        m_restore->setEnabled(!m_systemDigest.isEmpty() && !m_archivePath.isEmpty());
        if (status == QProcess::NormalExit && code == 0)
            m_status->setText(tr("Private system configuration backup created. The draft was not applied."));
        else if (status == QProcess::NormalExit && code == 65) {
            m_systemDigest.clear();
            m_backup->setEnabled(false);
            m_apply->setEnabled(false);
            m_restore->setEnabled(false);
            m_status->setText(tr("The system configuration changed since it was opened. "
                                 "No backup was created; open it again before retrying."));
        } else if (status == QProcess::NormalExit && code == 81)
            m_status->setText(tr("A backup already exists and was not overwritten."));
        else
            m_status->setText(tr("Authorization was cancelled or the backup could not be completed. "
                                 "Check whether the backup file exists before retrying."));
        process->deleteLater();
    });
    process->start(m_authorizationProgram,
                   {m_privilegedHelper, QStringLiteral("backup-dnscrypt-config"), m_systemDigest});
    timer->start(120000);
}

void ConfigDraftDialog::applySystemConfig()
{
    if (m_loadingSample || m_systemDigest.isEmpty() || m_archivePath.isEmpty())
        return;
    QString text = m_editor->document()->toRawText();
    text.replace(QChar::ParagraphSeparator, QLatin1Char('\n'));
    const QByteArray contents = text.toUtf8();
    if (contents.isEmpty() || contents.size() > ConfigDraftIO::maxBytes) {
        m_status->setText(tr("The draft must be nonempty and no larger than 1 MiB."));
        return;
    }
    if (QMessageBox::question(this, tr("Apply system configuration"),
        tr("Apply the reviewed draft using archive %1? Its executable must match the installed binary, "
           "but matching does not authenticate the archive or its sample; select a trusted release. "
           "The current configuration must be unchanged and a private backup will be created or reused "
           "only if it matches. Only root-owned 0600 files without extended attributes are supported. "
           "New listen ports are checked momentarily; ownership of unchanged ports is not verified. "
           "The service will not be restarted. Continue?").arg(m_archivePath),
        QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) == QMessageBox::Yes)
        updateSystemConfig(false, contents);
}

void ConfigDraftDialog::reviewSystemBackup()
{
    if (m_loadingSample || m_systemDigest.isEmpty() || m_archivePath.isEmpty() || !confirmDiscard())
        return;
    m_loadingSample = true;
    m_apply->setEnabled(false);
    m_restore->setEnabled(false);
    m_backup->setEnabled(false);
    m_editorTabs->setEnabled(false);
    m_status->setText(tr("Waiting for authorization to read the private backup…"));
    auto *process = new QProcess(this);
    process->setStandardInputFile(QProcess::nullDevice());
    process->setStandardErrorFile(QProcess::nullDevice());
    const auto output = std::make_shared<QByteArray>();
    connect(process, &QProcess::readyReadStandardOutput, process, [process, output] {
        output->append(process->read(ConfigDraftIO::maxBytes + 1 - output->size()));
        if (output->size() > ConfigDraftIO::maxBytes)
            process->kill();
    });
    auto *timer = new QTimer(process);
    timer->setSingleShot(true);
    connect(timer, &QTimer::timeout, process, &QProcess::kill);
    const auto finish = [this, process, output](bool success) {
        output->append(process->readAllStandardOutput());
        QStringDecoder decoder(QStringDecoder::Utf8);
        const QString text = decoder.decode(*output);
        m_loadingSample = false;
        m_editorTabs->setEnabled(true);
        m_backup->setEnabled(!m_systemDigest.isEmpty());
        m_apply->setEnabled(!m_systemDigest.isEmpty() && !m_archivePath.isEmpty());
        m_restore->setEnabled(!m_systemDigest.isEmpty() && !m_archivePath.isEmpty());
        if (!success || output->isEmpty() || output->size() > ConfigDraftIO::maxBytes
            || decoder.hasError() || text.contains(QChar::Null)) {
            m_status->setText(tr("Could not read the backup. Authorization may have been cancelled or the backup may be missing or unsafe."));
            process->deleteLater();
            return;
        }
        QDialog review(this);
        review.setWindowTitle(tr("Review private configuration backup"));
        review.resize(700, 500);
        auto *layout = new QVBoxLayout(&review);
        auto *notice = new QLabel(tr("Review this potentially sensitive backup. Restoring validates it against "
                                     "the installed binary and the selected archive, then exchanges it with "
                                     "the current configuration. A binary match does not authenticate the "
                                     "archive or its sample; use a trusted release. Only root-owned 0600 files "
                                     "without extended attributes are supported. The service will not be restarted."), &review);
        notice->setWordWrap(true);
        layout->addWidget(notice);
        auto *preview = new QPlainTextEdit(&review);
        preview->setAccessibleName(tr("Private configuration backup"));
        preview->setReadOnly(true);
        preview->setPlainText(text);
        layout->addWidget(preview);
        auto *restore = new QPushButton(tr("Restore reviewed backup"), &review);
        auto *cancel = new QPushButton(tr("Cancel"), &review);
        layout->addWidget(restore);
        layout->addWidget(cancel);
        connect(restore, &QPushButton::clicked, &review, &QDialog::accept);
        connect(cancel, &QPushButton::clicked, &review, &QDialog::reject);
        const bool accepted = review.exec() == QDialog::Accepted;
        process->deleteLater();
        if (accepted)
            updateSystemConfig(true, *output);
        else
            m_status->setText(tr("Restore cancelled. No configuration was changed."));
    };
    connect(process, &QProcess::errorOccurred, this, [finish](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart)
            finish(false);
    });
    connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [finish](int code, QProcess::ExitStatus status) {
        finish(status == QProcess::NormalExit && code == 0);
    });
    process->start(m_authorizationProgram, {m_privilegedHelper, QStringLiteral("read-dnscrypt-backup")});
    timer->start(120000);
}

void ConfigDraftDialog::updateSystemConfig(bool restore, const QByteArray &contents)
{
    auto *process = new QProcess(this);
    auto *snapshot = new QTemporaryFile(process);
    if (!snapshot->open() || snapshot->write(contents) != contents.size() || !snapshot->flush()) {
        m_status->setText(tr("Could not create a private snapshot. No configuration was changed."));
        delete process;
        return;
    }
    const QString digest = QString::fromLatin1(
        QCryptographicHash::hash(contents, QCryptographicHash::Sha256).toHex());
    const QStringList args{m_privilegedHelper,
                           restore ? QStringLiteral("restore-dnscrypt-config")
                                   : QStringLiteral("apply-dnscrypt-config"),
                           m_archivePath, m_archiveDigest, m_systemDigest,
                           snapshot->fileName(), digest};
    m_loadingSample = true;
    m_editorTabs->setEnabled(false);
    m_backup->setEnabled(false);
    m_apply->setEnabled(false);
    m_restore->setEnabled(false);
    m_status->setText(tr("Waiting for authorization and isolated configuration validation…"));
    process->setStandardInputFile(QProcess::nullDevice());
    process->setStandardOutputFile(QProcess::nullDevice());
    process->setStandardErrorFile(QProcess::nullDevice());
    auto *timer = new QTimer(process);
    timer->setSingleShot(true);
    connect(timer, &QTimer::timeout, process, &QProcess::kill);
    const auto finish = [this, process, digest, contents, restore](int code, bool normal) {
        m_loadingSample = false;
        m_editorTabs->setEnabled(true);
        if (normal && code == 0) {
            m_systemDigest = digest;
            if (restore)
                m_editor->setPlainText(QString::fromUtf8(contents));
            m_editor->document()->setModified(false);
            m_settings->refresh();
            m_status->setText(restore
                ? tr("Backup restored; the previous configuration is now the private backup. The service was not restarted.")
                : tr("Configuration applied and private backup retained. The service was not restarted."));
        } else if (normal && code == 81) {
            m_status->setText(tr("The existing backup differs from the current configuration or is unsafe. It was not overwritten."));
        } else if (normal && code == 88) {
            m_status->setText(tr("The archive could not be inspected or its executable does not match the installed binary."));
        } else if (normal && code == 89) {
            m_status->setText(tr("The configuration contains unsupported or unrecognized settings for this release."));
        } else if (normal && code == 90) {
            m_status->setText(tr("Required resolver cache files or signatures are missing or unsafe."));
        } else if (normal && code == 91) {
            m_status->setText(tr("The installed release could not validate the configuration in isolation."));
        } else if (normal && (code == 86 || code == 87)) {
            m_status->setText(tr("A new listener conflicts or its availability cannot be checked. No configuration was changed."));
        } else if (normal && code == 80) {
            m_status->setText(tr("Configuration metadata is unsupported or unsafe. Root-owned 0600 single-link files without extended attributes are required."));
        } else if (normal && (code == 65 || code == 92)) {
            m_systemDigest.clear();
            m_status->setText(tr("A reviewed configuration, executable, or cache changed. Reopen the system configuration before retrying."));
        } else {
            m_systemDigest.clear();
            m_status->setText(tr("The operation failed or was interrupted. Its outcome may be uncertain: inspect the system configuration, private backup, and .dns-control-panel-config.pending with an administrator before retrying."));
        }
        m_backup->setEnabled(!m_systemDigest.isEmpty());
        m_apply->setEnabled(!m_systemDigest.isEmpty() && !m_archivePath.isEmpty());
        m_restore->setEnabled(!m_systemDigest.isEmpty() && !m_archivePath.isEmpty());
        process->deleteLater();
    };
    connect(process, &QProcess::errorOccurred, this, [finish](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart)
            finish(-1, false);
    });
    connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [finish](int code, QProcess::ExitStatus status) { finish(code, status == QProcess::NormalExit); });
    process->start(m_authorizationProgram, args);
    timer->start(180000);
}

void ConfigDraftDialog::checkListeners()
{
    if (!m_editor->isEnabled())
        return;
    QString text = m_editor->document()->toRawText();
    text.replace(QChar::ParagraphSeparator, QLatin1Char('\n'));
    QList<DnscryptListener> listeners;
    QString error;
    if (!dnscryptListeners(text, &listeners, &error)) {
        m_listenerStatus->setText(tr("Listen port status is unknown: %1").arg(error));
        setListenerTone("warning");
        return;
    }
    QStringList problems;
    bool anyBusy = false;
    for (const auto &listener : listeners) {
        const PortCheck result = checkDnsPort(listener.address, listener.port);
        const bool busy = (listener.tcp && result.tcp.state == PortState::InUse)
            || (listener.udp && result.udp.state == PortState::InUse);
        const bool unknown = (listener.tcp && result.tcp.state != PortState::Available
                              && result.tcp.state != PortState::InUse)
            || (listener.udp && result.udp.state != PortState::Available
                && result.udp.state != PortState::InUse);
        anyBusy = anyBusy || busy;
        if (busy || unknown) {
            problems.append(tr("%1: %2 port %3 is %4")
                                .arg(listener.setting, listener.address.toString())
                                .arg(listener.port)
                                .arg(busy ? tr("in use") : tr("unknown")));
        }
    }
    if (problems.isEmpty()) {
        m_listenerStatus->setText(tr("Recognized listen ports were available at the time of this check. "
                                     "Ports are not reserved; other listeners and compatibility may be unknown."));
    } else {
        const qsizetype remaining = qMax<qsizetype>(0, problems.size() - 12);
        m_listenerStatus->setText(tr("Listen port conflicts or unknown results:\n%1%2\n"
                                     "The owning service is not identified. If AdGuard Home uses port 53, "
                                     "keep it there and choose another dnscrypt-proxy port, then update "
                                     "the integration upstream. Do not stop a service without checking its role. "
                                     "Recheck before installation; ports are not reserved.")
                                      .arg(problems.mid(0, 12).join(QLatin1Char('\n')),
                                           remaining ? tr("\n%1 additional result(s).").arg(remaining) : QString()));
    }
    setListenerTone(problems.isEmpty() ? "ok" : anyBusy ? "error" : "warning");
}

void ConfigDraftDialog::setListenerTone(const char *tone)
{
    m_listenerStatus->setProperty("tone", QString::fromLatin1(tone));
    m_listenerStatus->style()->unpolish(m_listenerStatus);
    m_listenerStatus->style()->polish(m_listenerStatus);
}

void ConfigDraftDialog::openReference()
{
    const QString path = QFileDialog::getOpenFileName(this, tr("Open reference sample"), {},
                                                       tr("TOML files (*.toml);;All files (*)"));
    if (path.isEmpty())
        return;
    QString contents;
    if (ConfigDraftIO::read(path, &contents) != ConfigDraftIO::Result::Ok) {
        const QString error = tr("Could not read the selected reference. Choose a readable regular UTF-8 "
                                 "file without NUL bytes, at most 1 MiB. Symbolic links are not followed.");
        m_referenceStatus->setText(m_referencePath.isEmpty()
            ? error
            : tr("%1\nStill showing: %2 (version and origin not verified)").arg(error, m_referencePath));
        return;
    }
    m_reference->setPlainText(contents);
    m_reference->setEnabled(true);
    m_referencePane->show();
    m_referencePath = path;
    m_referenceStatus->setText(tr("Reference: %1 (version and origin not verified)").arg(path));
}

void ConfigDraftDialog::openArchiveReference()
{
    QString path = m_archivePath;
    QString digest = m_archiveDigest;
    if (path.isEmpty()) {
        QStringList paths;
        const QFileInfo root(dnscryptDownloadsDirectory());
        if (root.isDir() && !root.isSymLink()) {
            const auto folders = QDir(root.filePath()).entryInfoList(
                {QStringLiteral("dnscrypt-proxy-linux_*.tar.gz-*")},
                QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks, QDir::Name);
            for (const QFileInfo &folder : folders) {
                const auto archives = QDir(folder.filePath()).entryInfoList(
                    {QStringLiteral("dnscrypt-proxy-linux_*.tar.gz")},
                    QDir::Files | QDir::Readable | QDir::NoSymLinks, QDir::Name);
                for (const QFileInfo &archive : archives)
                    paths.append(archive.absoluteFilePath());
            }
        }
        if (!paths.isEmpty()) {
            QStringList choices = paths;
            choices.append(tr("Browse for another archive…"));
            bool accepted = false;
            const QString selected = QInputDialog::getItem(
                this, tr("Choose release example"),
                tr("Choose the release matching your draft:"), choices, 0, false, &accepted);
            if (!accepted)
                return;
            const int index = choices.indexOf(selected);
            if (index >= 0 && index < paths.size())
                path = paths.at(index);
        }
        if (path.isEmpty())
            path = QFileDialog::getOpenFileName(this, tr("Choose a dnscrypt-proxy release archive"),
                                                dnscryptDownloadsDirectory(),
                                                tr("Tar archives (*.tar.gz *.tgz *.tar);;All files (*)"));
        if (path.isEmpty())
            return;
    }

    struct ReferenceLoad {
        QString path;
        QString digest;
        QString previousStatus;
        QByteArray output;
        bool inspecting;
        bool tooMuchOutput = false;
        bool finished = false;
    };
    auto state = std::make_shared<ReferenceLoad>();
    state->path = path;
    state->digest = digest;
    state->previousStatus = m_referenceStatus->text();
    state->inspecting = digest.isEmpty();
    m_openReference->setEnabled(false);
    m_archiveReference->setEnabled(false);
    m_referencePane->show();
    m_referenceStatus->setText(state->inspecting
        ? tr("Inspecting the selected archive…") : tr("Reading the release example…"));

    auto *process = new QProcess(this);
    process->setStandardInputFile(QProcess::nullDevice());
    process->setStandardErrorFile(QProcess::nullDevice());
    auto *timeout = new QTimer(process);
    timeout->setSingleShot(true);
    connect(timeout, &QTimer::timeout, process, &QProcess::kill);
    const auto finish = [this, process, state](bool success, const QString &sample) {
        if (state->finished)
            return;
        state->finished = true;
        m_openReference->setEnabled(true);
        m_archiveReference->setEnabled(true);
        if (success) {
            m_reference->setPlainText(sample);
            m_reference->setEnabled(true);
            m_referencePath = state->path;
            m_referenceStatus->setText(tr("Read-only example from archive: %1\n"
                "Check the archive's authenticity and whether its version matches your draft.")
                                           .arg(state->path));
        } else {
            const QString error = tr("Could not read the release example. The archive may have "
                                     "changed, be unreadable, or lack a valid sample.");
            m_referenceStatus->setText(m_reference->isEnabled()
                ? tr("%1\nStill showing: %2").arg(error, state->previousStatus) : error);
        }
        process->deleteLater();
    };
    connect(process, &QProcess::readyReadStandardOutput, this, [process, state] {
        state->output.append(process->readAllStandardOutput());
        if (state->output.size() > 8 * 1024 * 1024) {
            state->tooMuchOutput = true;
            process->kill();
        }
    });
    connect(process, &QProcess::errorOccurred, this, [finish](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart)
            finish(false, {});
    });
    connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this, process, timeout, state, finish](int code, QProcess::ExitStatus status) {
        state->output.append(process->readAllStandardOutput());
        if (status != QProcess::NormalExit || code != 0 || state->tooMuchOutput
            || state->output.size() > 8 * 1024 * 1024) {
            finish(false, {});
            return;
        }
        const QJsonObject result = QJsonDocument::fromJson(state->output).object();
        if (!result.value(QStringLiteral("ok")).toBool()) {
            finish(false, {});
            return;
        }
        if (state->inspecting) {
            const QString sha = result.value(QStringLiteral("sha256")).toString();
            static const QRegularExpression validDigest(QStringLiteral("\\A[0-9a-f]{64}\\z"));
            if (!validDigest.match(sha).hasMatch()) {
                finish(false, {});
                return;
            }
            state->digest = sha;
            state->inspecting = false;
            state->output.clear();
            m_referenceStatus->setText(tr("Reading the release example…"));
            process->start(QDir(QCoreApplication::applicationDirPath())
                               .filePath(QStringLiteral("dns-archive-inspector")),
                           {QStringLiteral("dnscrypt-sample"), state->path, state->digest});
            timeout->start(120000);
            return;
        }
        const QJsonValue sample = result.value(QStringLiteral("sample"));
        finish(sample.isString(), sample.toString());
    });
    process->start(QDir(QCoreApplication::applicationDirPath())
                       .filePath(QStringLiteral("dns-archive-inspector")),
                   state->inspecting
                       ? QStringList{QStringLiteral("dnscrypt"), state->path}
                       : QStringList{QStringLiteral("dnscrypt-sample"), state->path, state->digest});
    timeout->start(120000);
}

void ConfigDraftDialog::findIn(QPlainTextEdit *editor)
{
    if (!editor->isEnabled()) {
        m_searchStatus->setText(tr("Open a file in that pane before searching."));
        return;
    }
    const QString text = m_search->text();
    if (text.isEmpty()) {
        m_searchStatus->setText(tr("Enter text to search."));
        return;
    }
    if (editor == m_editor)
        m_editorTabs->setCurrentWidget(m_editor);
    const QTextCursor original = editor->textCursor();
    if (!editor->find(text)) {
        editor->moveCursor(QTextCursor::Start);
        if (!editor->find(text)) {
            editor->setTextCursor(original);
            m_searchStatus->setText(tr("Text not found."));
            return;
        }
    }
    editor->setFocus();
    m_searchStatus->setText(tr("Match selected. Search wraps at the end of the file."));
}

bool ConfigDraftDialog::confirmDiscard()
{
    return !m_editor->document()->isModified()
        || QMessageBox::question(this, tr("Discard unsaved changes"),
                                 tr("Discard the unsaved draft changes?"),
                                 QMessageBox::Discard | QMessageBox::Cancel, QMessageBox::Cancel)
            == QMessageBox::Discard;
}

void ConfigDraftDialog::closeEvent(QCloseEvent *event)
{
    if (m_loadingSample) {
        m_status->setText(tr("Wait for the current authorized operation to finish before closing."));
        event->ignore();
    } else if (confirmDiscard())
        event->accept();
    else
        event->ignore();
}

void ConfigDraftDialog::reject()
{
    if (m_loadingSample)
        m_status->setText(tr("Wait for the current authorized operation to finish before closing."));
    else if (confirmDiscard())
        QDialog::reject();
}

void ConfigDraftDialog::openFile()
{
    if (m_loadingSample) {
        m_status->setText(tr("Wait for the archive sample to finish loading before opening another file."));
        return;
    }
    if (!confirmDiscard())
        return;
    const QString path = QFileDialog::getOpenFileName(this, tr("Open configuration or sample"), {},
                                                       tr("TOML files (*.toml);;All files (*)"));
    if (path.isEmpty())
        return;
    QString contents;
    const auto result = ConfigDraftIO::read(path, &contents);
    if (result != ConfigDraftIO::Result::Ok) {
        m_status->setText(tr("Could not read the file. Choose a readable regular UTF-8 file "
                             "without NUL bytes, at most 1 MiB. Symbolic links are not followed."));
        return;
    }
    m_editor->setPlainText(contents);
    m_editor->document()->setModified(false);
    m_editor->setEnabled(true);
    m_settings->refresh();
    m_save->setEnabled(true);
    m_prepare->setEnabled(true);
    m_check->setEnabled(true);
    m_archivePath.clear();
    m_archiveDigest.clear();
    m_systemDigest.clear();
    m_backup->setEnabled(false);
    m_apply->setEnabled(false);
    m_restore->setEnabled(false);
    m_source->setText(tr("Opened: %1").arg(path));
    m_status->setText(tr("File loaded. No changes applied."));
}

void ConfigDraftDialog::checkDraft()
{
    QString contents = m_editor->document()->toRawText();
    contents.replace(QChar::ParagraphSeparator, QLatin1Char('\n'));
    const QByteArray bytes = contents.toUtf8();
    if (bytes.isEmpty() || bytes.size() > ConfigDraftIO::maxBytes) {
        m_status->setText(tr("The draft must be nonempty and no larger than 1 MiB to check."));
        return;
    }
    QTemporaryFile snapshot;
    if (!snapshot.open() || snapshot.write(bytes) != bytes.size() || !snapshot.flush()) {
        m_status->setText(tr("Could not create a private temporary draft. Nothing was checked."));
        return;
    }
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Check draft"));
    auto *layout = new QVBoxLayout(&dialog);
    auto *card = new ConfigCheckCard(&dialog);
    card->setDraftSnapshot(snapshot.fileName(), m_archivePath, m_archiveDigest);
    layout->addWidget(card);
    auto *close = new QPushButton(tr("Close"), &dialog);
    layout->addWidget(close);
    connect(close, &QPushButton::clicked, &dialog, &QDialog::accept);
    dialog.exec();
}

void ConfigDraftDialog::prepareInitialConfig()
{
    if (!QFileInfo(m_authorizationProgram).isExecutable()
        || !QFileInfo(m_privilegedHelper).isExecutable()) {
        m_status->setText(tr("The authorization tool or service helper is unavailable. No configuration was written."));
        return;
    }
    QString contents = m_editor->document()->toRawText();
    contents.replace(QChar::ParagraphSeparator, QLatin1Char('\n'));
    const QByteArray bytes = contents.toUtf8();
    if (bytes.isEmpty() || bytes.size() > ConfigDraftIO::maxBytes) {
        m_status->setText(tr("The configuration must be nonempty and no larger than 1 MiB."));
        return;
    }
    QMessageBox confirm(QMessageBox::Warning, tr("Review initial configuration"),
        tr("Create /opt/dnscrypt-proxy/dnscrypt-proxy.toml from the configuration in the editor? "
           "Existing configuration will never be overwritten. This does not install or start the service.\n\n"
           "Review the entire configuration first, including listen addresses, resolver sources, "
           "bootstrap resolvers and system DNS fallback. The official sample may enable plaintext "
           "bootstrap DNS and may use port 53, which can conflict with AdGuard Home. "
           "Use the port check on Start here for each listen address and port. "
           "The panel does not validate the configuration or determine whether the settings are private.\n\n"
           "Only continue if you have reviewed and explicitly accept all bootstrap and fallback behaviour."),
        QMessageBox::Cancel | QMessageBox::Yes, this);
    confirm.setDefaultButton(QMessageBox::Cancel);
    if (confirm.exec() != QMessageBox::Yes)
        return;
    auto *snapshot = new QTemporaryFile(this);
    if (!snapshot->open() || snapshot->write(bytes) != bytes.size() || !snapshot->flush()) {
        m_status->setText(tr("Could not create a private temporary configuration. No system configuration was written."));
        delete snapshot;
        return;
    }
    const QString digest = QString::fromLatin1(
        QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
    auto *process = new QProcess(this);
    snapshot->setParent(process);
    m_prepare->setEnabled(false);
    m_status->setText(tr("Waiting for authorization to prepare the configuration…"));
    connect(process, &QProcess::errorOccurred, this, [this, process](QProcess::ProcessError error) {
        if (error != QProcess::FailedToStart)
            return;
        m_prepare->setEnabled(true);
        m_status->setText(tr("Could not start the authorization tool. No system configuration was written."));
        process->deleteLater();
    });
    connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this, process](int code, QProcess::ExitStatus status) {
        m_prepare->setEnabled(true);
        if (status == QProcess::NormalExit && code == 0)
            m_status->setText(tr("Initial configuration created. It has not been validated; install the service separately."));
        else if (status == QProcess::NormalExit && code == 81)
            m_status->setText(tr("A configuration already exists. It was not overwritten."));
        else if (status == QProcess::NormalExit && code == 65)
            m_status->setText(tr("The reviewed temporary configuration could not be read or no longer matched. No configuration was written."));
        else if (status == QProcess::NormalExit && code == 78)
            m_status->setText(tr("System directories are missing or unsafe. Check /opt and its permissions with an administrator."));
        else if (status == QProcess::NormalExit && code == 84)
            m_status->setText(tr("Another control-panel service operation is in progress. Wait for it to finish and retry."));
        else if (status == QProcess::NormalExit && code == 85)
            m_status->setText(tr("The control panel could not safely lock its system operation file. Check /run with an administrator."));
        else
            m_status->setText(tr("Authorization was cancelled or configuration preparation failed. Check whether the file exists before retrying."));
        process->deleteLater();
    });
    process->start(m_authorizationProgram,
                   {m_privilegedHelper, QStringLiteral("prepare-dnscrypt-config"), snapshot->fileName(), digest});
}

void ConfigDraftDialog::saveCopy()
{
    const QString path = QFileDialog::getSaveFileName(this, tr("Save a new draft copy"), {},
                                                      tr("TOML files (*.toml);;All files (*)"),
                                                      nullptr, QFileDialog::DontConfirmOverwrite);
    if (path.isEmpty())
        return;
    QString contents = m_editor->document()->toRawText();
    contents.replace(QChar::ParagraphSeparator, QLatin1Char('\n'));
    const auto result = ConfigDraftIO::writeNew(path, contents);
    switch (result) {
    case ConfigDraftIO::Result::Ok:
        m_editor->document()->setModified(false);
        m_status->setText(tr("New draft saved. It has not been validated or applied."));
        break;
    case ConfigDraftIO::Result::AlreadyExists:
        m_status->setText(tr("That path already exists. Choose a new path; existing files are never overwritten."));
        break;
    case ConfigDraftIO::Result::TooLarge:
        m_status->setText(tr("The draft exceeds 1 MiB and was not saved."));
        break;
    case ConfigDraftIO::Result::IncompleteWrite:
        m_status->setText(tr("Saving failed. An incomplete file may exist at the chosen path; "
                             "inspect or remove it before trying again."));
        break;
    default:
        m_status->setText(tr("Could not create the draft. Check the directory and its permissions."));
        break;
    }
}
