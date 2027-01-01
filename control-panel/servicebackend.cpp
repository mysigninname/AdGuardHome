#include "servicebackend.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QCoreApplication>

InitSystem identifyInit(bool systemdRuntime, bool openrcRuntime, const QString &pid1Executable,
                        bool sysvSignature)
{
    const QString name = QFileInfo(pid1Executable).fileName();
    if (systemdRuntime && !openrcRuntime && name == QLatin1String("systemd"))
        return InitSystem::Systemd;
    if (openrcRuntime && !systemdRuntime
        && (name == QLatin1String("init") || name == QLatin1String("openrc-init")
            || name == QLatin1String("busybox") || name == QLatin1String("sysvinit")
            || name == QLatin1String("sysvinit-init")))
        return InitSystem::OpenRC;
    if (!systemdRuntime && !openrcRuntime && sysvSignature
        && (name == QLatin1String("init") || name == QLatin1String("sysvinit")
            || name == QLatin1String("sysvinit-init")))
        return InitSystem::SysVinit;
    return InitSystem::Unknown;
}

bool hasSysvInitSignature(const QString &path)
{
    QFile binary(path);
    return binary.open(QIODevice::ReadOnly)
        && binary.read(16 * 1024 * 1024).contains("INIT_VERSION=sysvinit-");
}

ServiceBackend detectServiceBackend()
{
    const bool systemdRuntime = QDir(QStringLiteral("/run/systemd/system")).exists();
    const bool openrcRuntime = QFileInfo::exists(QStringLiteral("/run/openrc/softlevel"));
    QFile comm(QStringLiteral("/proc/1/comm"));
    QString pid1Name;
    if (comm.open(QIODevice::ReadOnly))
        pid1Name = QString::fromLocal8Bit(comm.read(256)).trimmed();
    bool sysvSignature = false;
    bool inferred = false;
    if (!systemdRuntime && !openrcRuntime
        && (pid1Name == QLatin1String("init") || pid1Name == QLatin1String("sysvinit")
            || pid1Name == QLatin1String("sysvinit-init"))) {
        sysvSignature = hasSysvInitSignature(QStringLiteral("/proc/1/exe"));
        if (!sysvSignature) {
            const QFileInfo init(QStringLiteral("/sbin/init"));
            if (init.isExecutable() && QFileInfo::exists(QStringLiteral("/etc/inittab"))
                && hasSysvInitSignature(init.canonicalFilePath())) {
                sysvSignature = true;
                inferred = true;
            }
        }
    }
    ServiceBackend backend = backendForInitSystem(
        identifyInit(systemdRuntime, openrcRuntime, pid1Name, sysvSignature));
    backend.inferred = inferred && backend.init == InitSystem::SysVinit;
    return backend;
}

ServiceBackend backendForInitSystem(InitSystem init)
{
    QStringList programs;
    switch (init) {
    case InitSystem::Systemd:
        programs = {QStringLiteral("/usr/bin/systemctl"), QStringLiteral("/bin/systemctl")};
        break;
    case InitSystem::SysVinit:
        programs = {QStringLiteral("/usr/sbin/service"), QStringLiteral("/sbin/service")};
        break;
    case InitSystem::OpenRC:
        programs = {QStringLiteral("/sbin/rc-service"), QStringLiteral("/usr/sbin/rc-service"),
                    QStringLiteral("/bin/rc-service"), QStringLiteral("/usr/bin/rc-service")};
        break;
    case InitSystem::Unknown:
        break;
    }
    for (const QString &program : programs) {
        if (QFileInfo(program).isExecutable()) {
            ServiceBackend backend{init, program};
            const QString appDir = qEnvironmentVariable("APPDIR");
            const QString bundledHelper = appDir.isEmpty()
                ? QString()
                : QDir(appDir).filePath(QStringLiteral("bin/dns-control-helper"));
            if (!bundledHelper.isEmpty() && QFileInfo(bundledHelper).isExecutable())
                backend.privilegedHelper = bundledHelper;
            else {
                const QString installedHelper = appDir.isEmpty()
                    ? QCoreApplication::applicationDirPath() + QStringLiteral("/dns-control-helper")
                    : QDir(appDir).filePath(QStringLiteral("usr/libexec/dns-control-helper"));
                if (QFileInfo(installedHelper).isExecutable())
                    backend.privilegedHelper = installedHelper;
            }
            return backend;
        }
    }
    return {};
}

QString serviceName(ServiceId service)
{
    switch (service) {
    case ServiceId::AdGuardHome:
        return QStringLiteral("AdGuardHome");
    case ServiceId::DnscryptProxy:
        return QStringLiteral("dnscrypt-proxy");
    }
    return {};
}

ServiceCommand statusCommand(const ServiceBackend &backend, ServiceId service)
{
    const QString name = serviceName(service);
    if (backend.program.isEmpty() || name.isEmpty())
        return {};
    switch (backend.init) {
    case InitSystem::Systemd:
        return {backend.program, {QStringLiteral("--system"), QStringLiteral("show"),
                                  QStringLiteral("--property=LoadState"),
                                  QStringLiteral("--property=ActiveState"),
                                  name + QStringLiteral(".service")}};
    case InitSystem::SysVinit:
    case InitSystem::OpenRC:
        return {backend.program, {name, QStringLiteral("status")}};
    case InitSystem::Unknown:
        return {};
    }
    return {};
}

ServiceCommand actionCommand(const ServiceBackend &backend, ServiceId service, ServiceAction action)
{
    const QString name = serviceName(service);
    QString verb;
    switch (action) {
    case ServiceAction::Start: verb = QStringLiteral("start"); break;
    case ServiceAction::Stop: verb = QStringLiteral("stop"); break;
    case ServiceAction::Restart: verb = QStringLiteral("restart"); break;
    }
    if (backend.program.isEmpty() || name.isEmpty() || verb.isEmpty())
        return {};
    switch (backend.init) {
    case InitSystem::Systemd:
        return {backend.program, {QStringLiteral("--system"), verb, name + QStringLiteral(".service")}};
    case InitSystem::SysVinit:
    case InitSystem::OpenRC:
        return {backend.program, {name, verb}};
    case InitSystem::Unknown:
        return {};
    }
    return {};
}

ServiceStatus parseInitStatus(InitSystem init, const QByteArray &output, bool normalExit, int exitCode)
{
    if (init == InitSystem::Systemd)
        return parseServiceStatus(output, normalExit, exitCode);
    if (!normalExit)
        return {};
    if (init == InitSystem::SysVinit) {
        if (exitCode == 0)
            return {ServiceStatus::Loaded, QStringLiteral("running")};
        if (exitCode == 3)
            return {ServiceStatus::Loaded, QStringLiteral("stopped")};
        return {ServiceStatus::Loaded, QStringLiteral("unknown")};
    }
    if (init == InitSystem::OpenRC) {
        if (exitCode == 0)
            return {ServiceStatus::Loaded, QStringLiteral("running")};
        return {ServiceStatus::Loaded, QStringLiteral("unknown")};
    }
    return {};
}
