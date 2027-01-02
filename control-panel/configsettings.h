#pragma once

#include <QWidget>

class QLabel;
class QPlainTextEdit;
class QTabWidget;
class QTreeWidgetItem;

QString compareConfigSettings(const QString &draft, const QString &reference);

class ConfigSettings : public QWidget
{
    Q_OBJECT

public:
    explicit ConfigSettings(QPlainTextEdit *editor, QWidget *parent = nullptr);
    void refresh();

private:
    void editItem(QTreeWidgetItem *item);
    void toggleItem(QTreeWidgetItem *item);
    bool isCurrent(const QTreeWidgetItem *item);
    void replaceValue(const QTreeWidgetItem *item, const QString &replacement);

    QPlainTextEdit *m_editor;
    QLabel *m_status;
    QTabWidget *m_sections;
};
