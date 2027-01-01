#include "mainwindow.h"

#include <QApplication>
#include <QDir>
#include <QMessageBox>
#include <unistd.h>

int main(int argc, char **argv)
{
    const QString appDir = qEnvironmentVariable("APPDIR");
    if (!appDir.isEmpty())
        QCoreApplication::setLibraryPaths({QDir(appDir).filePath(QStringLiteral("usr/plugins"))});

    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("DNS Control Panel"));
    QApplication::setOrganizationName(QStringLiteral("DNS Control Panel"));

    if (geteuid() == 0) {
        QMessageBox::critical(nullptr, QObject::tr("Run as a regular user"),
                              QObject::tr("Do not run the control panel as root. "
                                          "Service actions request authorization separately."));
        return 1;
    }

    MainWindow window;
    window.show();
    return app.exec();
}
