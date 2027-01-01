#pragma once

#include "servicestatus.h"

#include <QStringList>

enum class InitSystem { Unknown, Systemd, SysVinit, OpenRC };
enum class ServiceId { AdGuardHome, DnscryptProxy };
enum class ServiceAction { Start, Stop, Restart };

struct ServiceCommand {
    QString program;
    QStringList arguments;
};

struct ServiceBackend {
    InitSystem init = InitSystem::Unknown;
    QString program;
    QString initScriptDirectory = QStringLiteral("/etc/init.d");
    QString authorizationProgram = QStringLiteral("/usr/bin/pkexec");
    QString privilegedHelper = QStringLiteral("/usr/libexec/dns-control-helper");
    bool inferred = false;
};

InitSystem identifyInit(bool systemdRuntime, bool openrcRuntime, const QString &pid1Executable,
                        bool sysvSignature);
bool hasSysvInitSignature(const QString &path);
ServiceBackend detectServiceBackend();
ServiceBackend backendForInitSystem(InitSystem init);
QString serviceName(ServiceId service);
ServiceCommand statusCommand(const ServiceBackend &backend, ServiceId service);
ServiceCommand actionCommand(const ServiceBackend &backend, ServiceId service, ServiceAction action);
ServiceStatus parseInitStatus(InitSystem init, const QByteArray &output, bool normalExit, int exitCode);
