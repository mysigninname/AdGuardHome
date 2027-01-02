#include "configsettings.h"
#include "configdraftguide.h"
#include "configdraftio.h"

#include <QApplication>
#include <QInputDialog>
#include <QMouseEvent>
#include <QPainter>
#include <QStyledItemDelegate>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QMap>
#include <QPlainTextEdit>
#include <QRegularExpression>
#include <QTabWidget>
#include <QTextCursor>
#include <QTextDocument>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <toml++/toml.hpp>

namespace {
QString draftText(const QPlainTextEdit *editor)
{
    QString text = editor->document()->toRawText();
    text.replace(QChar::ParagraphSeparator, QLatin1Char('\n'));
    return text;
}

QList<int> lineOffsets(const QString &text)
{
    QList<int> offsets{0};
    for (qsizetype i = 0; i < text.size(); ++i) {
        if (text.at(i) == QLatin1Char('\n'))
            offsets.append(static_cast<int>(i + 1));
    }
    return offsets;
}

int textOffset(const QString &text, const QList<int> &lines,
               const toml::source_position &position)
{
    if (position.line == 0 || position.column == 0 || position.line > static_cast<unsigned>(lines.size()))
        return -1;
    qsizetype offset = lines.at(position.line - 1);
    for (unsigned column = 1; column < position.column; ++column) {
        if (offset >= text.size() || text.at(offset) == QLatin1Char('\n'))
            return -1;
        if (text.at(offset).isHighSurrogate() && offset + 1 < text.size()
            && text.at(offset + 1).isLowSurrogate())
            ++offset;
        ++offset;
    }
    return static_cast<int>(offset);
}

QString displayPath(const QStringList &components)
{
    QStringList quoted;
    for (const QString &component : components) {
        const QByteArray json = QJsonDocument(QJsonArray{component}).toJson(QJsonDocument::Compact);
        quoted.append(QString::fromUtf8(json.mid(1, json.size() - 2)));
    }
    return quoted.join(QLatin1Char('.'));
}

struct Essential { const char *key; const char *description; };

const Essential essentials[] = {
    {"server_names", QT_TR_NOOP("Resolvers to use. When unset, any server matching your filters may be used.")},
    {"listen_addresses", QT_TR_NOOP("Where DNS queries are accepted. Avoid a port AdGuard Home already uses.")},
    {"require_dnssec", QT_TR_NOOP("Only use servers that support DNSSEC.")},
    {"require_nolog", QT_TR_NOOP("Only use servers that declare they do not log queries.")},
    {"require_nofilter", QT_TR_NOOP("Only use servers that declare they do not block domains.")},
    {"ipv6_servers", QT_TR_NOOP("Use servers over IPv6. Leave off without IPv6 connectivity.")},
    {"block_ipv6", QT_TR_NOOP("Return empty answers to IPv6 address queries.")},
    {"cache", QT_TR_NOOP("Keep answers in memory to speed up repeat lookups.")},
    {"bootstrap_resolvers", QT_TR_NOOP("Plain DNS servers used at startup, for example to fetch resolver lists.")},
};

// Returns the comment block above a setting, ignoring banners and disabled settings.
QString commentAbove(const QStringList &lines, int line)
{
    static const QRegularExpression ignored(
        QStringLiteral("^#+\\s*(?:[\\w.'\"-]+\\s*=|\\[|$)|^#{5,}|^#.*#$"));
    QStringList comment;
    int i = line - 1;
    while (i >= 0 && lines.at(i).trimmed().isEmpty())
        --i;
    for (; i >= 0; --i) {
        const QString text = lines.at(i).trimmed();
        if (!text.startsWith(QLatin1Char('#')))
            break;
        if (ignored.match(text).hasMatch())
            continue;
        qsizetype start = 0;
        while (start < text.size() && text.at(start) == QLatin1Char('#'))
            ++start;
        comment.prepend(text.mid(start).trimmed());
    }
    return comment.join(QLatin1Char(' ')).left(600);
}

// Draws checkable values as on/off switches.
class SwitchDelegate : public QStyledItemDelegate
{
public:
    using QStyledItemDelegate::QStyledItemDelegate;

    void paint(QPainter *painter, const QStyleOptionViewItem &option,
               const QModelIndex &index) const override
    {
        const QVariant state = index.data(Qt::CheckStateRole);
        if (!state.isValid()) {
            QStyledItemDelegate::paint(painter, option, index);
            return;
        }
        const QStyle *style = option.widget ? option.widget->style() : QApplication::style();
        style->drawPrimitive(QStyle::PE_PanelItemViewItem, &option, painter, option.widget);
        const bool on = state.toInt() == Qt::Checked;
        const QRect track(option.rect.left() + 4, option.rect.center().y() - 7, 30, 16);
        painter->save();
        painter->setRenderHint(QPainter::Antialiasing);
        painter->setPen(Qt::NoPen);
        painter->setBrush(QColor(on ? "#238636" : "#8b949e"));
        painter->drawRoundedRect(track, 8, 8);
        painter->setBrush(Qt::white);
        painter->drawEllipse(track.left() + (on ? 16 : 2), track.top() + 2, 12, 12);
        painter->setPen(option.palette.color(option.state & QStyle::State_Selected
                                                 ? QPalette::HighlightedText : QPalette::Text));
        painter->drawText(option.rect.adjusted(40, 0, 0, 0), Qt::AlignVCenter,
                          index.data().toString());
        painter->restore();
    }

    bool editorEvent(QEvent *event, QAbstractItemModel *model, const QStyleOptionViewItem &option,
                     const QModelIndex &index) override
    {
        const QVariant state = index.data(Qt::CheckStateRole);
        if (!state.isValid())
            return QStyledItemDelegate::editorEvent(event, model, option, index);
        bool toggle = false;
        if (event->type() == QEvent::MouseButtonRelease) {
            const auto *mouse = static_cast<QMouseEvent *>(event);
            toggle = mouse->button() == Qt::LeftButton
                && mouse->position().x() < option.rect.left() + 70;
        } else if (event->type() == QEvent::KeyPress) {
            const int key = static_cast<QKeyEvent *>(event)->key();
            toggle = key == Qt::Key_Space || key == Qt::Key_Select;
        }
        return toggle && model->setData(index, state.toInt() == Qt::Checked
                                                    ? Qt::Unchecked : Qt::Checked,
                                        Qt::CheckStateRole);
    }
};

bool validReplacement(const QString &value, toml::node_type type)
{
    if (value.contains(QChar::ParagraphSeparator))
        return false;
    try {
        const QByteArray bytes = (QStringLiteral("value = ") + value + QLatin1Char('\n')).toUtf8();
        const auto parsed = toml::parse(std::string_view(bytes.constData(), bytes.size()));
        const auto *node = parsed.get("value");
        if (parsed.size() != 1 || !node || node->type() != type)
            return false;
        const QString wrapped = QString::fromUtf8(bytes);
        const int end = textOffset(wrapped, lineOffsets(wrapped), node->source().end);
        return end >= 0 && wrapped.mid(end).trimmed().isEmpty();
    } catch (const toml::parse_error &) {
        return false;
    }
}
}

QString compareConfigSettings(const QString &draft, const QString &reference)
{
    const QByteArray draftBytes = draft.toUtf8();
    const QByteArray referenceBytes = reference.toUtf8();
    if (draftBytes.size() > ConfigDraftIO::maxBytes || referenceBytes.size() > ConfigDraftIO::maxBytes)
        return QObject::tr("Comparison unavailable: each file must be at most 1 MiB.");

    toml::table draftTable;
    toml::table referenceTable;
    try {
        draftTable = toml::parse(std::string_view(draftBytes.constData(), draftBytes.size()));
    } catch (const toml::parse_error &error) {
        return QObject::tr("Comparison unavailable: draft TOML is invalid at line %1, column %2.")
            .arg(error.source().begin.line).arg(error.source().begin.column);
    }
    try {
        referenceTable = toml::parse(std::string_view(referenceBytes.constData(), referenceBytes.size()));
    } catch (const toml::parse_error &error) {
        return QObject::tr("Comparison unavailable: reference TOML is invalid at line %1, column %2.")
            .arg(error.source().begin.line).arg(error.source().begin.column);
    }

    const auto index = [](const toml::table &root) {
        QMap<QString, toml::node_type> result;
        const auto visit = [&](const auto &self, const toml::table &table, const QStringList &path) -> void {
            for (const auto &[key, node] : table) {
                QStringList child = path;
                const auto name = key.str();
                child.append(QString::fromUtf8(name.data(), static_cast<qsizetype>(name.size())));
                result.insert(displayPath(child), node.type());
                if (const auto *subtable = node.as_table())
                    self(self, *subtable, child);
            }
        };
        visit(visit, root, {});
        return result;
    };
    const auto actual = index(draftTable);
    const auto expected = index(referenceTable);
    QStringList changes;
    for (auto it = actual.cbegin(); it != actual.cend(); ++it) {
        auto other = expected.constFind(it.key());
        if (other == expected.cend())
            changes.append(QObject::tr("Only in draft: %1").arg(it.key()));
        else if (it.value() != other.value())
            changes.append(QObject::tr("Different TOML type: %1").arg(it.key()));
    }
    for (auto it = expected.cbegin(); it != expected.cend(); ++it) {
        if (!actual.contains(it.key()))
            changes.append(QObject::tr("Only in reference: %1").arg(it.key()));
    }
    const QString warning = QObject::tr(
        "Active setting names and TOML types only; values are not compared. Commented examples, "
        "contents of arrays, semantic changes, and release history are not checked. "
        "Names may be sensitive. This is not a compatibility check.\n\n");
    if (changes.isEmpty())
        return warning + QObject::tr("No differences found in the compared names and types.");
    constexpr qsizetype maxDisplayed = 200;
    const qsizetype omitted = qMax<qsizetype>(0, changes.size() - maxDisplayed);
    return warning + changes.mid(0, maxDisplayed).join(QLatin1Char('\n'))
        + (omitted ? QObject::tr("\n%1 additional difference(s) not shown.").arg(omitted) : QString());
}

ConfigSettings::ConfigSettings(QPlainTextEdit *editor, QWidget *parent)
    : QWidget(parent), m_editor(editor), m_status(new QLabel(this)), m_sections(new QTabWidget(this))
{
    auto *layout = new QVBoxLayout(this);
    m_status->setAccessibleName(tr("Structured settings status"));
    m_status->setTextFormat(Qt::PlainText);
    m_status->setWordWrap(true);
    layout->addWidget(m_status);
    layout->addWidget(m_sections);
}

void ConfigSettings::refresh()
{
    const QVariant previousSection = m_sections->currentWidget()
        ? m_sections->currentWidget()->property("sectionIdentity") : QVariant();
    while (m_sections->count())
        delete m_sections->widget(0);
    if (!m_editor->isEnabled()) {
        m_status->setText(tr("Open a configuration to view its settings."));
        return;
    }
    const QString text = draftText(m_editor);
    const QList<int> lines = lineOffsets(text);
    const int revision = m_editor->document()->revision();
    const QByteArray bytes = text.toUtf8();
    if (bytes.size() > ConfigDraftIO::maxBytes) {
        m_status->setText(tr("The draft exceeds 1 MiB. Reduce it in the raw editor before viewing settings."));
        return;
    }
    toml::table document;
    try {
        document = toml::parse(std::string_view(bytes.constData(), bytes.size()));
    } catch (const toml::parse_error &error) {
        m_status->setText(tr("The draft is not valid TOML at line %1, column %2. "
                             "Correct it in the raw editor before editing settings.")
                              .arg(error.source().begin.line).arg(error.source().begin.column));
        return;
    }
    int total = 0;
    int skipped = 0;
    struct Heading { int offset; QString title; };
    QList<Heading> headings;
    const QRegularExpression banner(
        QStringLiteral("^#{5,}[ \\t]*\\n#[ \\t]*([^#\\n]+?)[ \\t]*#[ \\t]*\\n#{5,}[ \\t]*$"),
        QRegularExpression::MultilineOption);
    auto matches = banner.globalMatch(text);
    while (matches.hasNext()) {
        const auto match = matches.next();
        headings.append({static_cast<int>(match.capturedStart()), match.captured(1).trimmed()});
    }
    QMap<int, QTreeWidget *> rootSections;
    const QStringList textLines = text.split(QLatin1Char('\n'));
    const auto makeTree = [this] {
        auto *tree = new QTreeWidget(m_sections);
        tree->setAccessibleName(tr("Configuration settings"));
        tree->setColumnCount(3);
        tree->setHeaderLabels({tr("Setting"), tr("TOML value"), tr("Description")});
        tree->setColumnWidth(0, 210);
        tree->setColumnWidth(1, 180);
        tree->setItemDelegateForColumn(1, new SwitchDelegate(tree));
        connect(tree, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem *item) {
            editItem(item);
        });
        return tree;
    };
    // Returns false when the setting's source text cannot be located.
    const auto addItem = [&](QTreeWidget *tree, const QStringList &childPath,
                             const toml::node &node, const QString &description) {
        const int begin = textOffset(text, lines, node.source().begin);
        const int end = textOffset(text, lines, node.source().end);
        if (begin < 0 || end <= begin || end > text.size())
            return false;
        auto *item = new QTreeWidgetItem(tree);
        item->setText(0, displayPath(childPath));
        const QString value = text.mid(begin, end - begin);
        item->setData(0, Qt::UserRole, begin);
        item->setData(0, Qt::UserRole + 1, end);
        item->setData(0, Qt::UserRole + 2, static_cast<int>(node.type()));
        item->setData(0, Qt::UserRole + 3, value);
        item->setData(0, Qt::UserRole + 4, revision);
        if (const auto *boolean = node.as_boolean()) {
            item->setText(1, boolean->get() ? tr("On") : tr("Off"));
            item->setCheckState(1, boolean->get() ? Qt::Checked : Qt::Unchecked);
        } else {
            item->setText(1, value.left(200));
        }
        const QString help = !description.isEmpty() ? description
            : commentAbove(textLines, static_cast<int>(node.source().begin.line) - 1);
        item->setText(2, help);
        if (!help.isEmpty())
            item->setToolTip(2, configTip(help));
        return true;
    };
    const auto addTable = [&](const auto &self, const toml::table &table,
                              const QStringList &path) -> void {
        if (total >= 2000 || m_sections->count() >= 199)
            return;
        QTreeWidget *tableTree = nullptr;
        for (const auto &[key, node] : table) {
            QStringList childPath = path;
            const auto name = key.str();
            childPath.append(QString::fromUtf8(name.data(), static_cast<qsizetype>(name.size())));
            if (const auto *child = node.as_table(); child && !child->is_inline()) {
                self(self, *child, childPath);
                continue;
            }
            if (node.is_array_of_tables()) {
                ++skipped;
                continue;
            }
            int heading = -1;
            if (path.isEmpty()) {
                const int begin = textOffset(text, lines, node.source().begin);
                for (int i = 0; i < headings.size() && headings.at(i).offset < begin; ++i)
                    heading = i;
            }
            QTreeWidget *tree = path.isEmpty() ? rootSections.value(heading) : tableTree;
            if (!tree) {
                if (m_sections->count() >= 199)
                    return;
                tree = makeTree();
                const QString title = !path.isEmpty() ? displayPath(path)
                    : heading < 0 ? tr("General") : headings.at(heading).title;
                tree->setProperty("sectionIdentity", !path.isEmpty()
                    ? QStringLiteral("table:") + displayPath(path)
                    : QStringLiteral("heading:%1").arg(heading));
                // A single '&' would be treated as a keyboard mnemonic.
                const int tab = m_sections->addTab(tree, QString(title).replace(QLatin1Char('&'),
                                                                                QStringLiteral("&&")));
                m_sections->setTabToolTip(tab, configSectionTip(path.isEmpty() ? title : path.first()));
                if (path.isEmpty())
                    rootSections.insert(heading, tree);
                else
                    tableTree = tree;
            }
            if (!addItem(tree, childPath, node, QString())) {
                ++skipped;
                continue;
            }
            ++total;
            if (total >= 2000)
                return;
        }
    };
    addTable(addTable, document, {});
    bool hasEssential = false;
    for (const Essential &essential : essentials)
        hasEssential = hasEssential || document.contains(essential.key);
    if (hasEssential) {
        QTreeWidget *tree = makeTree();
        tree->setProperty("sectionIdentity", QStringLiteral("essentials"));
        for (const Essential &essential : essentials) {
            const QStringList path{QString::fromLatin1(essential.key)};
            const auto *node = document.get(essential.key);
            if (node && !node->is_table() && !node->is_array_of_tables()
                && addItem(tree, path, *node, tr(essential.description)))
                continue;
            auto *item = new QTreeWidgetItem(tree);
            item->setText(0, displayPath(path));
            item->setText(1, node ? tr("See Raw TOML") : tr("Not set"));
            item->setText(2, tr(essential.description));
            item->setToolTip(2, configTip(tr(essential.description)));
            item->setDisabled(true);
        }
        m_sections->insertTab(0, tree, tr("Essentials"));
        m_sections->setTabToolTip(0, configSectionTip(QStringLiteral("Essentials")));
        m_sections->setCurrentIndex(0);
    }
    // Connected only after filling, so that populating rows cannot edit the draft.
    for (int i = 0; i < m_sections->count(); ++i) {
        auto *tree = qobject_cast<QTreeWidget *>(m_sections->widget(i));
        connect(tree, &QTreeWidget::itemChanged, this, [this](QTreeWidgetItem *item) {
            toggleItem(item);
        });
    }
    for (int i = 0; i < m_sections->count(); ++i) {
        if (previousSection.isValid()
            && m_sections->widget(i)->property("sectionIdentity") == previousSection) {
            m_sections->setCurrentIndex(i);
            break;
        }
    }
    m_status->setText(tr("Use a switch or double-click a value to edit it. Comments and other "
                         "settings are left as they are; edit values containing '#' in Raw TOML. "
                         "This view does not establish release compatibility. "
                         "%1 setting(s) shown; %2 unsupported entry or entries.")
                          .arg(total).arg(skipped));
    if (total >= 2000 || m_sections->count() >= 199)
        m_status->setText(m_status->text() + tr(" The display limit was reached; use the raw editor for the rest."));
}

void ConfigSettings::editItem(QTreeWidgetItem *item)
{
    const auto type = static_cast<toml::node_type>(item->data(0, Qt::UserRole + 2).toInt());
    // Booleans are changed with their switch.
    if (item->isDisabled() || type == toml::node_type::boolean || !isCurrent(item))
        return;
    const QString original = item->data(0, Qt::UserRole + 3).toString();
    if (original.contains(QLatin1Char('#'))) {
        m_status->setText(tr("This value may contain comments. Edit it in Raw TOML "
                             "to avoid removing them."));
        return;
    }
    bool accepted = false;
    const QString replacement = QInputDialog::getMultiLineText(
        this, tr("Edit setting"), tr("Enter a TOML value for %1:").arg(item->text(0)),
        original, &accepted);
    if (!accepted || replacement == original)
        return;
    if (!validReplacement(replacement, type)) {
        m_status->setText(tr("The value is invalid TOML or has a different type. "
                             "The draft was not changed."));
        return;
    }
    replaceValue(item, replacement);
}

void ConfigSettings::toggleItem(QTreeWidgetItem *item)
{
    const QString original = item->data(0, Qt::UserRole + 3).toString();
    const QString replacement = item->checkState(1) == Qt::Checked
        ? QStringLiteral("true") : QStringLiteral("false");
    if (item->isDisabled() || replacement == original
        || static_cast<toml::node_type>(item->data(0, Qt::UserRole + 2).toInt())
            != toml::node_type::boolean)
        return;
    if (isCurrent(item))
        replaceValue(item, replacement);
    else
        QTimer::singleShot(0, this, &ConfigSettings::refresh);
}

bool ConfigSettings::isCurrent(const QTreeWidgetItem *item)
{
    const int start = item->data(0, Qt::UserRole).toInt();
    const int end = item->data(0, Qt::UserRole + 1).toInt();
    if (m_editor->document()->revision() == item->data(0, Qt::UserRole + 4).toInt()
        && draftText(m_editor).mid(start, end - start) == item->data(0, Qt::UserRole + 3).toString())
        return true;
    m_status->setText(tr("The draft changed. Reopen the settings view before editing."));
    return false;
}

void ConfigSettings::replaceValue(const QTreeWidgetItem *item, const QString &replacement)
{
    const int start = item->data(0, Qt::UserRole).toInt();
    const int end = item->data(0, Qt::UserRole + 1).toInt();
    QString updated = draftText(m_editor);
    updated.replace(start, end - start, replacement);
    try {
        const QByteArray bytes = updated.toUtf8();
        const auto checked = toml::parse(std::string_view(bytes.constData(), bytes.size()));
        Q_UNUSED(checked);
    } catch (const toml::parse_error &) {
        m_status->setText(tr("The change would make the draft invalid. Nothing was changed."));
        return;
    }
    QTextCursor cursor(m_editor->document());
    cursor.setPosition(start);
    cursor.setPosition(end, QTextCursor::KeepAnchor);
    cursor.insertText(replacement);
    QTimer::singleShot(0, this, &ConfigSettings::refresh);
}
