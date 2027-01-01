#pragma once

#include <QMessageBox>
#include <QPushButton>

inline QPushButton *adviceButton(const QString &title, const QString &text, QWidget *parent)
{
    auto *button = new QPushButton(QObject::tr("Tips and guidance…"), parent);
    QObject::connect(button, &QPushButton::clicked, parent, [parent, title, text] {
        QMessageBox dialog(QMessageBox::Information, title, text, QMessageBox::Close, parent);
        dialog.setTextFormat(Qt::PlainText);
        dialog.setStyleSheet(QStringLiteral(
            "QMessageBox { background-color: #fff8df; } "
            "QMessageBox QLabel { color: #3d3100; } "
            "QMessageBox QPushButton { color: #24292f; background-color: #ffffff; }"));
        dialog.exec();
    });
    return button;
}
