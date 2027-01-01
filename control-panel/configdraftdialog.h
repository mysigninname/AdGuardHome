#pragma once

#include <QDialog>

class QLabel;
class QPlainTextEdit;
class QPushButton;
class QCloseEvent;

class ConfigDraftDialog : public QDialog
{
    Q_OBJECT

public:
    explicit ConfigDraftDialog(QWidget *parent = nullptr);

protected:
    void closeEvent(QCloseEvent *event) override;
    void reject() override;

private:
    bool confirmDiscard();
    void openFile();
    void saveCopy();

    QPlainTextEdit *m_editor;
    QLabel *m_source;
    QLabel *m_status;
    QPushButton *m_save;
};
