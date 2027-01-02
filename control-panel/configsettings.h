#pragma once

#include <QWidget>

class QLabel;
class QPlainTextEdit;
class QTabWidget;

class ConfigSettings : public QWidget
{
    Q_OBJECT

public:
    explicit ConfigSettings(QPlainTextEdit *editor, QWidget *parent = nullptr);
    void refresh();

private:
    QPlainTextEdit *m_editor;
    QLabel *m_status;
    QTabWidget *m_sections;
};
