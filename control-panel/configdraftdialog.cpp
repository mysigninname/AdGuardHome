#include "configdraftdialog.h"
#include "configdraftio.h"

#include <QCloseEvent>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QLabel>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTextDocument>
#include <QVBoxLayout>

ConfigDraftDialog::ConfigDraftDialog(QWidget *parent)
    : QDialog(parent), m_editor(new QPlainTextEdit(this)),
      m_source(new QLabel(tr("No file loaded."), this)),
      m_status(new QLabel(tr("No file loaded."), this)),
      m_save(new QPushButton(tr("Save new copy…"), this))
{
    setWindowTitle(tr("dnscrypt-proxy configuration draft"));
    resize(760, 600);
    auto *layout = new QVBoxLayout(this);
    auto *help = new QLabel(tr("Open a configuration or the official sample for the installed version. "
                               "Edit a local draft; saving creates a new file and does not apply or validate it. "
                               "The editor shows file contents, which may contain secrets. "
                               "Line endings and Unicode paragraph separators are saved as LF."), this);
    help->setWordWrap(true);
    layout->addWidget(help);
    auto *open = new QPushButton(tr("Open file…"), this);
    auto *buttons = new QHBoxLayout;
    buttons->addWidget(open);
    buttons->addWidget(m_save);
    buttons->addStretch();
    layout->addLayout(buttons);
    m_source->setAccessibleName(tr("Opened configuration file"));
    m_source->setTextFormat(Qt::PlainText);
    m_source->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_source->setWordWrap(true);
    layout->addWidget(m_source);
    m_editor->setAccessibleName(tr("dnscrypt-proxy configuration draft"));
    m_editor->setEnabled(false);
    layout->addWidget(m_editor);
    m_save->setEnabled(false);
    m_status->setAccessibleName(tr("Draft status"));
    m_status->setTextFormat(Qt::PlainText);
    m_status->setWordWrap(true);
    layout->addWidget(m_status);
    auto *close = new QPushButton(tr("Close"), this);
    layout->addWidget(close);
    connect(open, &QPushButton::clicked, this, &ConfigDraftDialog::openFile);
    connect(m_save, &QPushButton::clicked, this, &ConfigDraftDialog::saveCopy);
    connect(close, &QPushButton::clicked, this, &QDialog::reject);
    connect(m_editor->document(), &QTextDocument::modificationChanged, this, [this](bool modified) {
        if (modified)
            m_status->setText(tr("Unsaved changes."));
    });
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
    if (confirmDiscard())
        event->accept();
    else
        event->ignore();
}

void ConfigDraftDialog::reject()
{
    if (confirmDiscard())
        QDialog::reject();
}

void ConfigDraftDialog::openFile()
{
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
    m_save->setEnabled(true);
    m_source->setText(tr("Opened: %1").arg(path));
    m_status->setText(tr("File loaded. No changes applied."));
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
