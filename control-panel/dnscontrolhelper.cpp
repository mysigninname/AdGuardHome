#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <cstdlib>
#include <string>
#include <vector>
#include <archive.h>
#include <archive_entry.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <ftw.h>

#include <QByteArray>
#include <QCryptographicHash>
#include <QFile>
#include <QStringDecoder>
#include <QSysInfo>

#include "archiveinspect.h"
#include "configcompatibility.h"
#include "configinputs.h"
#include "configtransaction.h"
#include "configvalidator.h"
#include "dnscryptlisteners.h"
#include "portcheck.h"
#include "signatureverify.h"

namespace {
const char *adguardName = "AdGuardHome";
const char *dnscryptName = "dnscrypt-proxy";

bool isRegularExecutable(const char *path)
{
    struct stat info {};
    return ::lstat(path, &info) == 0 && S_ISREG(info.st_mode)
        && (info.st_mode & 0111) != 0;
}

bool fixedExecutable(const char *first, const char *fallback)
{
    return isRegularExecutable(first) ? true : isRegularExecutable(fallback);
}

const char *systemctl()
{
    return isRegularExecutable("/usr/bin/systemctl") ? "/usr/bin/systemctl" : "/bin/systemctl";
}

const char *rcService()
{
    if (isRegularExecutable("/sbin/rc-service"))
        return "/sbin/rc-service";
    if (isRegularExecutable("/usr/sbin/rc-service"))
        return "/usr/sbin/rc-service";
    return "/usr/bin/rc-service";
}

int run(const char *program, char *const arguments[])
{
    pid_t pid = ::fork();
    if (pid < 0)
        return 126;
    if (pid == 0) {
        ::execv(program, arguments);
        _exit(126);
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            return 126;
    }
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    if (WIFSIGNALED(status))
        return 128 + WTERMSIG(status);
    return 126;
}

int runSystemd(const char *action, const char *service)
{
    const char *unit = 0;
    if (::strcmp(service, "AdGuardHome") == 0)
        unit = "AdGuardHome.service";
    else if (::strcmp(service, "dnscrypt-proxy") == 0)
        unit = "dnscrypt-proxy.service";
    else
        return 64;
    if (!fixedExecutable("/usr/bin/systemctl", "/bin/systemctl"))
        return 69;
    char *arguments[] = {
        const_cast<char *>(systemctl()), const_cast<char *>("--system"),
        const_cast<char *>(action), const_cast<char *>(unit), nullptr
    };
    return run(systemctl(), arguments);
}

int runSysVinit(const char *action, const char *service)
{
    const char *script = 0;
    if (::strcmp(service, "AdGuardHome") == 0)
        script = "/etc/init.d/AdGuardHome";
    else if (::strcmp(service, "dnscrypt-proxy") == 0)
        script = "/etc/init.d/dnscrypt-proxy";
    else
        return 64;
    if (!isRegularExecutable(script))
        return 69;
    char *arguments[] = {
        const_cast<char *>(script), const_cast<char *>(action), nullptr
    };
    const int result = run(script, arguments);
    if (result == 0 || ::strcmp(action, "restart") == 0)
        return result;
    // start-stop-daemon exits 1 when there is nothing to do; accept that if the
    // service is already in the requested state.
    char *query[] = {const_cast<char *>(script), const_cast<char *>("status"), nullptr};
    const int status = run(script, query);
    const bool satisfied = ::strcmp(action, "start") == 0 ? status == 0
                                                          : status == 1 || status == 3;
    return satisfied ? 0 : result;
}

int printServiceLog(const char *service)
{
    const char *path = 0;
    if (::strcmp(service, "AdGuardHome") == 0)
        path = "/var/log/AdGuardHome.log";
    else if (::strcmp(service, "dnscrypt-proxy") == 0)
        path = "/var/log/dnscrypt-proxy.log";
    else
        return 64;
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return 66;
    struct stat info {};
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != 0
        || info.st_nlink != 1) {
        ::close(fd);
        return 66;
    }
    const off_t limit = 65536;
    if (info.st_size > limit && ::lseek(fd, info.st_size - limit, SEEK_SET) < 0) {
        ::close(fd);
        return 74;
    }
    char buffer[4096];
    off_t remaining = limit;
    int result = 0;
    while (remaining > 0) {
        const ssize_t count = ::read(fd, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR)
            continue;
        if (count < 0)
            result = 74;
        if (count <= 0)
            break;
        if (::write(STDOUT_FILENO, buffer, static_cast<size_t>(count)) != count) {
            result = 74;
            break;
        }
        remaining -= count;
    }
    ::close(fd);
    return result;
}

int runOpenRC(const char *action, const char *service)
{
    if (::strcmp(service, "AdGuardHome") != 0
        && ::strcmp(service, "dnscrypt-proxy") != 0)
        return 64;
    const char *program = rcService();
    if (!isRegularExecutable(program))
        return 69;
    char *arguments[] = {
        const_cast<char *>(program), const_cast<char *>(service),
        const_cast<char *>(action), nullptr
    };
    return run(program, arguments);
}

bool safeArchivePath(const char *path)
{
    if (!path || path[0] == '\0' || path[0] == '/' || ::strstr(path, "../"))
        return false;
    return ::strcmp(path, ".") != 0;
}

bool validDigest(const char *digest)
{
    if (!digest || ::strlen(digest) != 64)
        return false;
    for (const char *p = digest; *p; ++p) {
        if (!(*p >= '0' && *p <= '9') && !(*p >= 'a' && *p <= 'f'))
            return false;
    }
    return true;
}

bool snapshotArchive(const char *path, const char *expectedDigest, QFile &snapshot)
{
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return false;
    QFile source;
    if (!source.open(fd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        ::close(fd);
        return false;
    }
    struct stat info {};
    constexpr qint64 limit = 1024LL * 1024 * 1024;
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)
        || info.st_size <= 0 || info.st_size > limit)
        return false;
    char name[] = "/tmp/dns-control-archive.XXXXXX";
    const int snapshotFd = ::mkstemp(name);
    if (snapshotFd < 0)
        return false;
    if (::unlink(name) != 0) {
        ::close(snapshotFd);
        return false;
    }
    if (!snapshot.open(snapshotFd, QIODevice::ReadWrite, QFileDevice::AutoCloseHandle)) {
        ::close(snapshotFd);
        return false;
    }
    QCryptographicHash hash(QCryptographicHash::Sha256);
    qint64 copied = 0;
    while (true) {
        const QByteArray chunk = source.read(32768);
        if (chunk.isEmpty()) {
            if (source.error() != QFileDevice::NoError)
                return false;
            break;
        }
        copied += chunk.size();
        if (copied > limit || snapshot.write(chunk) != chunk.size())
            return false;
        hash.addData(chunk);
    }
    return copied == info.st_size && hash.result().toHex() == QByteArray(expectedDigest)
        && snapshot.flush() && snapshot.seek(0);
}

bool mkdirFixed(const char *path, mode_t mode)
{
    if (::mkdir(path, mode) == 0)
        return true;
    if (errno == EEXIST) {
        struct stat info {};
        return ::lstat(path, &info) == 0 && S_ISDIR(info.st_mode);
    }
    return false;
}

bool secureDirectory(const char *path)
{
    struct stat info {};
    return ::lstat(path, &info) == 0 && S_ISDIR(info.st_mode)
        && info.st_uid == 0 && (info.st_mode & 0022) == 0;
}

class OperationLock
{
public:
    OperationLock()
    {
        const int directory = ::open("/run", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (directory < 0)
            return;
        struct stat info {};
        if (::fstat(directory, &info) == 0 && S_ISDIR(info.st_mode)
            && info.st_uid == 0 && (info.st_mode & 0022) == 0) {
            m_fd = ::openat(directory, "dns-control-panel.lock",
                            O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
        }
        ::close(directory);
        if (m_fd < 0 || ::fstat(m_fd, &info) != 0 || !S_ISREG(info.st_mode)
            || info.st_uid != 0 || (info.st_mode & 0077) != 0 || info.st_nlink != 1)
            return;
        int result;
        do {
            result = ::flock(m_fd, LOCK_EX | LOCK_NB);
        } while (result != 0 && errno == EINTR);
        if (result == 0)
            m_result = 0;
        else if (errno == EWOULDBLOCK || errno == EAGAIN)
            m_result = 84;
    }

    ~OperationLock() { if (m_fd >= 0) ::close(m_fd); }
    int result() const { return m_result; }
    OperationLock(const OperationLock &) = delete;
    OperationLock &operator=(const OperationLock &) = delete;

private:
    int m_fd = -1;
    int m_result = 85;
};

bool validService(const char *service)
{
    return ::strcmp(service, adguardName) == 0 || ::strcmp(service, dnscryptName) == 0;
}

bool validInit(const char *init)
{
    return ::strcmp(init, "systemd") == 0 || ::strcmp(init, "sysvinit") == 0
        || ::strcmp(init, "openrc") == 0;
}

bool secureRegularFile(const char *path)
{
    struct stat info {};
    return ::lstat(path, &info) == 0 && S_ISREG(info.st_mode)
        && info.st_uid == 0 && (info.st_mode & 0022) == 0;
}

bool pathAbsent(const char *path)
{
    struct stat info {};
    return ::lstat(path, &info) != 0 && errno == ENOENT;
}

bool installPathsAvailable(const char *service)
{
    const bool adguard = ::strcmp(service, adguardName) == 0;
    const char *owner = adguard ? "/opt/AdGuardHome/.dns-control-panel-owner"
                                : "/opt/dnscrypt-proxy/.dns-control-panel-owner";
    const char *executable = adguard ? "/opt/AdGuardHome/AdGuardHome"
                                     : "/opt/dnscrypt-proxy/dnscrypt-proxy";
    const char *backup = adguard ? "/opt/AdGuardHome/AdGuardHome.control-panel.backup"
                                 : "/opt/dnscrypt-proxy/dnscrypt-proxy.control-panel.backup";
    const char *initScript = adguard ? "/etc/init.d/AdGuardHome" : "/etc/init.d/dnscrypt-proxy";
    const char *etcUnit = adguard ? "/etc/systemd/system/AdGuardHome.service"
                                  : "/etc/systemd/system/dnscrypt-proxy.service";
    const char *runUnit = adguard ? "/run/systemd/system/AdGuardHome.service"
                                  : "/run/systemd/system/dnscrypt-proxy.service";
    const char *usrUnit = adguard ? "/usr/lib/systemd/system/AdGuardHome.service"
                                  : "/usr/lib/systemd/system/dnscrypt-proxy.service";
    const char *libUnit = adguard ? "/lib/systemd/system/AdGuardHome.service"
                                  : "/lib/systemd/system/dnscrypt-proxy.service";
    return pathAbsent(owner) && pathAbsent(executable) && pathAbsent(backup) && pathAbsent(initScript)
        && pathAbsent(etcUnit) && pathAbsent(runUnit) && pathAbsent(usrUnit)
        && pathAbsent(libUnit);
}

int installPrerequisites(const char *init, const char *service)
{
    if ((!secureDirectory("/opt") && !pathAbsent("/opt")) || !secureDirectory("/etc"))
        return 78;
    if (::strcmp(init, "systemd") == 0) {
        if (!isRegularExecutable(systemctl()))
            return 69;
        if (!secureDirectory("/etc/systemd") || !secureDirectory("/etc/systemd/system"))
            return 78;
    } else if (::strcmp(init, "sysvinit") == 0) {
        if (!isRegularExecutable("/usr/sbin/update-rc.d")
            || !isRegularExecutable("/sbin/start-stop-daemon"))
            return 69;
        if (!secureDirectory("/etc/init.d") || !secureDirectory("/run"))
            return 78;
    } else if (::strcmp(init, "openrc") == 0) {
        if (!isRegularExecutable(rcService())
            || !fixedExecutable("/sbin/rc-update", "/usr/sbin/rc-update")
            || !isRegularExecutable("/sbin/openrc-run"))
            return 69;
        if (!secureDirectory("/etc/init.d") || !secureDirectory("/run"))
            return 78;
    } else {
        return 64;
    }

    const char *directory = ::strcmp(service, adguardName) == 0
                                ? "/opt/AdGuardHome" : "/opt/dnscrypt-proxy";
    struct stat info {};
    if (::lstat(directory, &info) == 0) {
        if (!secureDirectory(directory))
            return 78;
    } else if (errno != ENOENT) {
        return 78;
    }
    if (::strcmp(service, dnscryptName) == 0
        && !secureRegularFile("/opt/dnscrypt-proxy/dnscrypt-proxy.toml"))
        return 80;
    if (!installPathsAvailable(service))
        return 81;
    return 0;
}

bool writeFileFixed(const char *path, const void *data, size_t size, mode_t mode)
{
    std::string temp = std::string(path) + ".tmp.XXXXXX";
    const int fd = ::mkstemp(temp.data());
    if (fd < 0)
        return false;
    if (::fchmod(fd, mode) != 0) {
        ::close(fd);
        ::unlink(temp.c_str());
        return false;
    }
    size_t written = 0;
    while (written < size) {
        const ssize_t count = ::write(fd,
                                      static_cast<const char *>(data) + written,
                                      size - written);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            break;
        written += static_cast<size_t>(count);
    }
    if (written != size || ::fsync(fd) != 0) {
        ::close(fd);
        ::unlink(temp.c_str());
        return false;
    }
    if (::close(fd) != 0) {
        ::unlink(temp.c_str());
        return false;
    }
    if (::link(temp.c_str(), path) != 0) {
        ::unlink(temp.c_str());
        return false;
    }
    return ::unlink(temp.c_str()) == 0;
}

bool writeService(const char *path, const char *text, QByteArray &digest)
{
    const QByteArray contents(text);
    if (!writeFileFixed(path, contents.constData(), contents.size(), 0644))
        return false;
    digest = QCryptographicHash::hash(contents, QCryptographicHash::Sha256).toHex();
    return true;
}

bool writeExecutable(const char *path, const void *data, size_t size)
{
    return writeFileFixed(path, data, size, 0755);
}

int prepareDnscryptConfig(const char *path, const char *digest)
{
    if (!validDigest(digest))
        return 64;
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return 65;
    QFile file;
    if (!file.open(fd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        ::close(fd);
        return 65;
    }
    struct stat info {};
    constexpr qint64 limit = 1024 * 1024;
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)
        || info.st_size <= 0 || info.st_size > limit)
        return 65;
    const QByteArray contents = file.read(limit + 1);
    if (file.error() != QFileDevice::NoError || contents.size() != info.st_size
        || QCryptographicHash::hash(contents, QCryptographicHash::Sha256).toHex() != QByteArray(digest))
        return 65;
    if (!secureDirectory("/") || !secureDirectory("/etc")
        || (!secureDirectory("/opt") && !pathAbsent("/opt")))
        return 78;
    if (!pathAbsent("/opt/dnscrypt-proxy")
        && !secureDirectory("/opt/dnscrypt-proxy"))
        return 78;
    if (!pathAbsent("/opt/dnscrypt-proxy/dnscrypt-proxy.toml"))
        return 81;
    if (!mkdirFixed("/opt", 0755) || !secureDirectory("/opt")
        || !mkdirFixed("/opt/dnscrypt-proxy", 0755)
        || !secureDirectory("/opt/dnscrypt-proxy"))
        return 78;
    return writeFileFixed("/opt/dnscrypt-proxy/dnscrypt-proxy.toml",
                          contents.constData(), contents.size(), 0600) ? 0 : 73;
}

int checkDnscryptListeners()
{
    const int fd = ::open("/opt/dnscrypt-proxy/dnscrypt-proxy.toml",
                          O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return 86;
    QFile file;
    if (!file.open(fd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        ::close(fd);
        return 86;
    }
    struct stat info {};
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != 0
        || (info.st_mode & 0022) != 0 || info.st_size <= 0 || info.st_size > 1024 * 1024)
        return 86;
    const QByteArray bytes = file.read(1024 * 1024 + 1);
    if (file.error() != QFileDevice::NoError || bytes.size() != info.st_size)
        return 86;
    QStringDecoder decoder(QStringDecoder::Utf8);
    const QString contents = decoder.decode(bytes);
    if (decoder.hasError() || contents.contains(QChar::Null))
        return 86;
    QList<DnscryptListener> listeners;
    QString error;
    if (!dnscryptListeners(contents, &listeners, &error))
        return 86;
    bool unknown = false;
    for (const auto &listener : listeners) {
        const PortCheck result = checkDnsPort(listener.address, listener.port);
        if ((listener.tcp && result.tcp.state == PortState::InUse)
            || (listener.udp && result.udp.state == PortState::InUse))
            return 87;
        if ((listener.tcp && result.tcp.state != PortState::Available)
            || (listener.udp && result.udp.state != PortState::Available))
            unknown = true;
    }
    return unknown ? 86 : 0;
}

bool extractExecutable(const char *archivePath, const char *expectedDigest, const char *name,
                       std::vector<unsigned char> &output, QString *sample = nullptr)
{
    QFile snapshot;
    if (!snapshotArchive(archivePath, expectedDigest, snapshot))
        return false;
    const ServiceId service = ::strcmp(name, adguardName) == 0
                                  ? ServiceId::AdGuardHome : ServiceId::DnscryptProxy;
    const ArchiveInspection inspection =
        inspectArchiveFile(snapshot, service, QSysInfo::currentCpuArchitecture());
    if (!inspection.ok || !inspection.cpuTypeMatches
        || inspection.sha256.toLatin1() != QByteArray(expectedDigest)
        || (sample && !readDnscryptSampleFile(snapshot, *sample))
        || !snapshot.seek(0))
        return false;
    const int fd = snapshot.handle();

    archive *reader = archive_read_new();
    if (!reader
        || archive_read_support_filter_gzip(reader) != ARCHIVE_OK
        || archive_read_support_format_tar(reader) != ARCHIVE_OK
        || archive_read_open_fd(reader, fd, 32768) != ARCHIVE_OK) {
        if (reader)
            archive_read_free(reader);
        return false;
    }

    archive_entry *entry = nullptr;
    int matches = 0;
    int result = ARCHIVE_OK;
    while ((result = archive_read_next_header(reader, &entry)) == ARCHIVE_OK) {
        const char *entryPath = archive_entry_pathname(entry);
        if (!safeArchivePath(entryPath)) {
            archive_read_free(reader);
            return false;
        }
        const char *slash = ::strrchr(entryPath, '/');
        const char *base = slash ? slash + 1 : entryPath;
        if (::strcmp(base, name) != 0)
            continue;
        if (++matches != 1
            || archive_entry_filetype(entry) != AE_IFREG
            || archive_entry_symlink(entry)
            || archive_entry_hardlink(entry)
            || archive_entry_size(entry) <= 0
            || archive_entry_size(entry) > 256LL * 1024 * 1024) {
            archive_read_free(reader);
            return false;
        }
        char buffer[32768];
        la_ssize_t count;
        while ((count = archive_read_data(reader, buffer, sizeof(buffer))) > 0) {
            if (output.size() + static_cast<size_t>(count) > 256LL * 1024 * 1024) {
                archive_read_free(reader);
                return false;
            }
            output.insert(output.end(), buffer, buffer + count);
        }
        if (count < 0) {
            archive_read_free(reader);
            return false;
        }
    }
    archive_read_free(reader);
    return result == ARCHIVE_EOF && matches == 1 && output.size() >= 64;
}

int removeTreeCallback(const char *path, const struct stat *, int type, struct FTW *)
{
    if (type == FTW_DP)
        return ::rmdir(path) == 0 ? 0 : -1;
    return ::unlink(path) == 0 ? 0 : -1;
}

bool removeFixedTree(const char *path)
{
    struct stat info {};
    if (::lstat(path, &info) != 0)
        return errno == ENOENT;
    if (!S_ISDIR(info.st_mode) && !S_ISLNK(info.st_mode))
        return ::unlink(path) == 0;
    return ::nftw(path, removeTreeCallback, 20, FTW_DEPTH | FTW_PHYS | FTW_MOUNT) == 0;
}

bool unlinkIfPresent(const char *path)
{
    return ::unlink(path) == 0 || errno == ENOENT;
}

const char *ownerPath(const char *service)
{
    return ::strcmp(service, adguardName) == 0
        ? "/opt/AdGuardHome/.dns-control-panel-owner"
        : "/opt/dnscrypt-proxy/.dns-control-panel-owner";
}

const char *serviceDirectoryPath(const char *service)
{
    return ::strcmp(service, adguardName) == 0 ? "/opt/AdGuardHome" : "/opt/dnscrypt-proxy";
}

bool syncDirectory(const char *path)
{
    const int fd = ::open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return false;
    struct stat info {};
    const bool ok = ::fstat(fd, &info) == 0 && S_ISDIR(info.st_mode) && info.st_uid == 0
        && (info.st_mode & 0022) == 0 && ::fsync(fd) == 0;
    return ::close(fd) == 0 && ok;
}

const char *executablePath(const char *service)
{
    return ::strcmp(service, adguardName) == 0
        ? "/opt/AdGuardHome/AdGuardHome" : "/opt/dnscrypt-proxy/dnscrypt-proxy";
}

const char *definitionPath(const char *init, const char *service)
{
    const bool adguard = ::strcmp(service, adguardName) == 0;
    if (::strcmp(init, "systemd") == 0)
        return adguard ? "/etc/systemd/system/AdGuardHome.service"
                       : "/etc/systemd/system/dnscrypt-proxy.service";
    return adguard ? "/etc/init.d/AdGuardHome" : "/etc/init.d/dnscrypt-proxy";
}

bool readSecureFile(const char *path, qint64 limit, QByteArray &contents)
{
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return false;
    QFile file;
    if (!file.open(fd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        ::close(fd);
        return false;
    }
    struct stat info {};
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != 0
        || (info.st_mode & 0022) != 0 || info.st_size < 0 || info.st_size > limit)
        return false;
    contents = file.read(limit + 1);
    return file.error() == QFileDevice::NoError && contents.size() <= limit
        && contents.size() == info.st_size;
}

int readDnscryptConfig(bool backup = false)
{
    if (!secureDirectory("/") || !secureDirectory("/opt")
        || !secureDirectory("/opt/dnscrypt-proxy"))
        return 78;
    QByteArray contents;
    if (!readSecureFile(backup ? "/opt/dnscrypt-proxy/dnscrypt-proxy.toml.control-panel.backup"
                               : "/opt/dnscrypt-proxy/dnscrypt-proxy.toml", 1024 * 1024, contents)
        || contents.isEmpty())
        return 80;
    QStringDecoder decoder(QStringDecoder::Utf8);
    const QString text = decoder.decode(contents);
    if (decoder.hasError() || text.contains(QChar::Null))
        return 80;
    return std::fwrite(contents.constData(), 1, contents.size(), stdout)
                   == static_cast<size_t>(contents.size()) && std::fflush(stdout) == 0 ? 0 : 74;
}

int backupDnscryptConfig(const char *expectedDigest)
{
    if (!validDigest(expectedDigest))
        return 64;
    if (!secureDirectory("/") || !secureDirectory("/opt")
        || !secureDirectory("/opt/dnscrypt-proxy"))
        return 78;
    constexpr const char *path = "/opt/dnscrypt-proxy/dnscrypt-proxy.toml";
    constexpr const char *backup = "/opt/dnscrypt-proxy/dnscrypt-proxy.toml.control-panel.backup";
    if (!pathAbsent(backup))
        return 81;
    QByteArray contents;
    if (!readSecureFile(path, 1024 * 1024, contents) || contents.isEmpty())
        return 80;
    if (QCryptographicHash::hash(contents, QCryptographicHash::Sha256).toHex() != expectedDigest)
        return 65;
    if (!writeFileFixed(backup, contents.constData(), contents.size(), 0600)
        || !syncDirectory("/opt/dnscrypt-proxy"))
        return 73;
    return 0;
}

bool fileDigest(const char *path, qint64 limit, QByteArray &digest)
{
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return false;
    QFile file;
    if (!file.open(fd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        ::close(fd);
        return false;
    }
    struct stat info {};
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != 0
        || (info.st_mode & 0022) != 0 || info.st_size < 0 || info.st_size > limit)
        return false;
    QCryptographicHash hash(QCryptographicHash::Sha256);
    qint64 size = 0;
    while (true) {
        const QByteArray chunk = file.read(32768);
        if (chunk.isEmpty()) {
            if (file.error() != QFileDevice::NoError)
                return false;
            break;
        }
        size += chunk.size();
        if (size > limit)
            return false;
        hash.addData(chunk);
    }
    if (size != info.st_size)
        return false;
    digest = hash.result().toHex();
    return true;
}

bool readDraftSnapshot(const char *path, const char *expectedDigest, QByteArray &contents)
{
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return false;
    QFile file;
    if (!file.open(fd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        ::close(fd);
        return false;
    }
    struct stat info {};
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)
        || info.st_size <= 0 || info.st_size > 1024 * 1024)
        return false;
    contents = file.read(1024 * 1024 + 1);
    return file.error() == QFileDevice::NoError && contents.size() == info.st_size
        && QCryptographicHash::hash(contents, QCryptographicHash::Sha256).toHex() == expectedDigest;
}

int checkChangedListeners(const QByteArray &original, const QByteArray &replacement)
{
    QStringDecoder oldDecoder(QStringDecoder::Utf8), newDecoder(QStringDecoder::Utf8);
    const QString oldText = oldDecoder.decode(original), newText = newDecoder.decode(replacement);
    QList<DnscryptListener> oldListeners, newListeners;
    QString error;
    if (oldDecoder.hasError() || newDecoder.hasError() || oldText.contains(QChar::Null)
        || newText.contains(QChar::Null) || !dnscryptListeners(oldText, &oldListeners, &error)
        || !dnscryptListeners(newText, &newListeners, &error))
        return 86;
    for (const auto &listener : newListeners) {
        bool unchangedTcp = false, unchangedUdp = false;
        for (const auto &old : oldListeners) {
            if (old.address == listener.address && old.port == listener.port) {
                unchangedTcp |= old.tcp;
                unchangedUdp |= old.udp;
            }
        }
        const bool checkTcp = listener.tcp && !unchangedTcp;
        const bool checkUdp = listener.udp && !unchangedUdp;
        if (!checkTcp && !checkUdp)
            continue;
        const PortCheck ports = checkDnsPort(listener.address, listener.port);
        if ((checkTcp && ports.tcp.state == PortState::InUse)
            || (checkUdp && ports.udp.state == PortState::InUse))
            return 87;
        if ((checkTcp && ports.tcp.state != PortState::Available)
            || (checkUdp && ports.udp.state != PortState::Available))
            return 86;
    }
    return 0;
}

int updateDnscryptConfig(const char *archivePath, const char *archiveDigest,
                         const char *currentDigest, const char *candidatePath,
                         const char *candidateDigest, bool restore)
{
    if (!validDigest(archiveDigest) || !validDigest(currentDigest) || !validDigest(candidateDigest))
        return 64;
    if (!secureDirectory("/") || !secureDirectory("/opt") || !secureDirectory("/opt/dnscrypt-proxy"))
        return 78;
    constexpr const char *config = "/opt/dnscrypt-proxy/dnscrypt-proxy.toml";
    constexpr const char *backup = "/opt/dnscrypt-proxy/dnscrypt-proxy.toml.control-panel.backup";
    QByteArray original, candidate;
    if (!readSecureFile(config, 1024 * 1024, original) || original.isEmpty()
        || QCryptographicHash::hash(original, QCryptographicHash::Sha256).toHex() != currentDigest)
        return 65;
    if (restore) {
        if (!readSecureFile(backup, 1024 * 1024, candidate) || candidate.isEmpty()
            || QCryptographicHash::hash(candidate, QCryptographicHash::Sha256).toHex() != candidateDigest)
            return 65;
    } else if (!readDraftSnapshot(candidatePath, candidateDigest, candidate)) {
        return 65;
    }
    std::vector<unsigned char> executable;
    QString sample;
    if (!extractExecutable(archivePath, archiveDigest, dnscryptName, executable, &sample))
        return 88;
    const QByteArray binary = QByteArray::fromRawData(
        reinterpret_cast<const char *>(executable.data()), static_cast<qsizetype>(executable.size()));
    const QByteArray binaryDigest = QCryptographicHash::hash(binary, QCryptographicHash::Sha256).toHex();
    QByteArray installedDigest;
    if (!fileDigest(executablePath(dnscryptName), 256LL * 1024 * 1024, installedDigest)
        || installedDigest != binaryDigest)
        return 88;
    if (!ConfigCompatibility::matchesSample(candidate, sample.toUtf8())
        || !ConfigCompatibility::hasSupportedInputs(candidate))
        return 89;
    QList<ConfigValidator::InputFile> files;
    if (!ConfigInputs::snapshot(candidate, QStringLiteral("/opt/dnscrypt-proxy"), &files))
        return 90;
    if (!ConfigValidator::check(binary, candidate, files))
        return 91;
    const int ports = checkChangedListeners(original, candidate);
    if (ports != 0)
        return ports;
    QByteArray now, nowDigest;
    QList<ConfigValidator::InputFile> nowFiles;
    if (!secureDirectory("/") || !secureDirectory("/opt") || !secureDirectory("/opt/dnscrypt-proxy")
        || !fileDigest(executablePath(dnscryptName), 256LL * 1024 * 1024, nowDigest)
        || nowDigest != binaryDigest || !readSecureFile(config, 1024 * 1024, now) || now != original
        || !ConfigInputs::snapshot(candidate, QStringLiteral("/opt/dnscrypt-proxy"), &nowFiles)
        || nowFiles != files)
        return 92;
    const auto result = restore
        ? ConfigTransaction::restore(QStringLiteral("/opt/dnscrypt-proxy"), currentDigest, candidateDigest)
        : ConfigTransaction::apply(QStringLiteral("/opt/dnscrypt-proxy"), currentDigest, candidate);
    switch (result) {
    case ConfigTransaction::Result::Ok: return 0;
    case ConfigTransaction::Result::Stale: return 65;
    case ConfigTransaction::Result::Unsafe: return 80;
    case ConfigTransaction::Result::BackupConflict: return 81;
    case ConfigTransaction::Result::IoError: return 73;
    case ConfigTransaction::Result::RecoveryRequired: return 93;
    }
    return 73;
}

bool recordOwner(const char *init, const char *service, const QByteArray &expectedExecutable,
                 const QByteArray &expectedDefinition)
{
    QByteArray executable;
    QByteArray definition;
    if (!fileDigest(executablePath(service), 256LL * 1024 * 1024, executable)
        || !fileDigest(definitionPath(init, service), 65536, definition)
        || executable != expectedExecutable || definition != expectedDefinition)
        return false;
    const char *definitionDirectory = ::strcmp(init, "systemd") == 0
        ? "/etc/systemd/system" : "/etc/init.d";
    if (!syncDirectory(definitionDirectory))
        return false;
    const QByteArray record = QByteArray("dns-control-panel-v1\n") + init + '\n' + service
                              + '\n' + executable + '\n' + definition + '\n';
    return writeFileFixed(ownerPath(service), record.constData(), record.size(), 0600)
        && syncDirectory(serviceDirectoryPath(service));
}

bool ownedService(const char *init, const char *service)
{
    QByteArray record;
    QByteArray executable;
    QByteArray definition;
    if (!readSecureFile(ownerPath(service), 1024, record)
        || !fileDigest(executablePath(service), 256LL * 1024 * 1024, executable)
        || !fileDigest(definitionPath(init, service), 65536, definition))
        return false;
    const QByteArray expected = QByteArray("dns-control-panel-v1\n") + init + '\n' + service
                                + '\n' + executable + '\n' + definition + '\n';
    return record == expected;
}

int removeService(const char *init, const char *service, bool deleteConfig)
{
    if (::strcmp(service, adguardName) != 0 && ::strcmp(service, dnscryptName) != 0)
        return 64;
    if (::strcmp(init, "systemd") != 0 && ::strcmp(init, "sysvinit") != 0
        && ::strcmp(init, "openrc") != 0)
        return 64;
    const char *serviceDirectory = serviceDirectoryPath(service);
    if (!secureDirectory("/opt") || !secureDirectory(serviceDirectory))
        return 78;
    if (!secureDirectory("/etc")
        || (::strcmp(init, "systemd") == 0
                ? (!secureDirectory("/etc/systemd") || !secureDirectory("/etc/systemd/system"))
                : !secureDirectory("/etc/init.d")))
        return 79;
    if (!ownedService(init, service))
        return 82;
    if (::strcmp(init, "systemd") == 0) {
        char unitPath[128];
        std::snprintf(unitPath, sizeof(unitPath),
                      "/etc/systemd/system/%s.service", service);
        if (!secureDirectory("/etc") || !secureDirectory("/etc/systemd")
            || !secureDirectory("/etc/systemd/system") || !secureRegularFile(unitPath))
            return 79;
        char *unit = ::strcmp(service, adguardName) == 0
                         ? const_cast<char *>("AdGuardHome.service")
                         : const_cast<char *>("dnscrypt-proxy.service");
        char *stop[] = {const_cast<char *>(systemctl()), const_cast<char *>("stop"), unit, nullptr};
        if (run(systemctl(), stop) != 0)
            return 75;
        char *disable[] = {const_cast<char *>(systemctl()), const_cast<char *>("disable"),
                           const_cast<char *>("--now"), unit, nullptr};
        if (run(systemctl(), disable) != 0)
            return 75;
        if (!unlinkIfPresent(unitPath))
            return 74;
        char *reload[] = {const_cast<char *>(systemctl()), const_cast<char *>("daemon-reload"), nullptr};
        if (run(systemctl(), reload) != 0)
            return 75;
    } else if (::strcmp(init, "sysvinit") == 0) {
        char script[128];
        std::snprintf(script, sizeof(script), "/etc/init.d/%s", service);
        if (!secureDirectory("/etc") || !secureDirectory("/etc/init.d")
            || !secureRegularFile(script))
            return 79;
        char *stop[] = {script, const_cast<char *>("stop"), nullptr};
        if (!isRegularExecutable(script))
            return 69;
        if (runSysVinit("stop", service) != 0)
            return 75;
        if (!isRegularExecutable("/usr/sbin/update-rc.d"))
            return 69;
        char *remove[] = {const_cast<char *>("/usr/sbin/update-rc.d"),
                          const_cast<char *>("-f"), const_cast<char *>(service),
                          const_cast<char *>("remove"), nullptr};
        if (run("/usr/sbin/update-rc.d", remove) != 0)
            return 75;
        if (!unlinkIfPresent(script))
            return 74;
    } else if (::strcmp(init, "openrc") == 0) {
        char script[128];
        std::snprintf(script, sizeof(script), "/etc/init.d/%s", service);
        if (!secureDirectory("/etc") || !secureDirectory("/etc/init.d")
            || !secureRegularFile(script))
            return 79;
        char *stop[] = {const_cast<char *>(rcService()), const_cast<char *>(service),
                        const_cast<char *>("stop"), nullptr};
        if (run(rcService(), stop) != 0)
            return 75;
        const char *update = isRegularExecutable("/sbin/rc-update") ? "/sbin/rc-update"
                             : "/usr/sbin/rc-update";
        if (!isRegularExecutable(update))
            return 69;
        char *remove[] = {const_cast<char *>(update), const_cast<char *>("delete"),
                          const_cast<char *>(service), const_cast<char *>("default"), nullptr};
        if (run(update, remove) != 0)
            return 75;
        if (!unlinkIfPresent(script))
            return 74;
    }

    if (::strcmp(service, adguardName) == 0) {
        if (!unlinkIfPresent("/opt/AdGuardHome/AdGuardHome"))
            return 74;
        if (deleteConfig) {
            if (!removeFixedTree("/opt/AdGuardHome/conf")
                || !removeFixedTree("/opt/AdGuardHome/data")
                || !unlinkIfPresent("/opt/AdGuardHome/AdGuardHome.yaml"))
                return 74;
        }
    } else {
        if (!unlinkIfPresent("/opt/dnscrypt-proxy/dnscrypt-proxy"))
            return 74;
        if (deleteConfig) {
            if (!unlinkIfPresent("/opt/dnscrypt-proxy/dnscrypt-proxy.toml")
                || !removeFixedTree("/opt/dnscrypt-proxy/cache"))
                return 74;
        }
    }
    return unlinkIfPresent(ownerPath(service)) && syncDirectory(serviceDirectory) ? 0 : 74;
}

int installAdGuard(const char *init, const char *archivePath, const char *digest,
                   QByteArray &executableDigest, QByteArray &definitionDigest)
{
    std::vector<unsigned char> executable;
    if (!extractExecutable(archivePath, digest, adguardName, executable))
        return 65;
    const int prerequisites = installPrerequisites(init, adguardName);
    if (prerequisites != 0)
        return prerequisites;
    if (!secureDirectory("/") || !mkdirFixed("/opt", 0755) || !secureDirectory("/opt"))
        return 78;
    if (!mkdirFixed("/opt/AdGuardHome", 0755))
        return 73;
    if (!secureDirectory("/opt/AdGuardHome"))
        return 78;
    if (!mkdirFixed("/opt/AdGuardHome/conf", 0755))
        return 73;
    const char *target = "/opt/AdGuardHome/AdGuardHome";
    if (!writeExecutable(target, executable.data(), executable.size()))
        return 73;
    executableDigest = QCryptographicHash::hash(
        QByteArray::fromRawData(reinterpret_cast<const char *>(executable.data()), executable.size()),
        QCryptographicHash::Sha256).toHex();

    if (::strcmp(init, "systemd") == 0) {
        const char unit[] =
            "[Unit]\n"
            "Description=AdGuard Home\n"
            "After=network.target\n\n"
            "[Service]\n"
            "ExecStart=/opt/AdGuardHome/AdGuardHome -s run -w /opt/AdGuardHome\n"
            "Restart=on-failure\n"
            "User=root\n\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n";
        if (!mkdirFixed("/etc/systemd/system", 0755)
            || !writeService("/etc/systemd/system/AdGuardHome.service", unit, definitionDigest))
            return 73;
        char *reload[] = {const_cast<char *>(systemctl()), const_cast<char *>("daemon-reload"), nullptr};
        if (run(systemctl(), reload) != 0)
            return 75;
        char *enable[] = {const_cast<char *>(systemctl()), const_cast<char *>("enable"),
                          const_cast<char *>("--now"),
                          const_cast<char *>("AdGuardHome.service"), nullptr};
        return run(systemctl(), enable) == 0 ? 0 : 75;
    }
    if (::strcmp(init, "sysvinit") == 0) {
        const char script[] =
            "#!/bin/sh\n"
            "### BEGIN INIT INFO\n"
            "# Provides:          AdGuardHome\n"
            "# Required-Start:    $network $remote_fs\n"
            "# Required-Stop:     $network $remote_fs\n"
            "# Default-Start:     2 3 4 5\n"
            "# Default-Stop:      0 1 6\n"
            "# Short-Description: AdGuard Home DNS server\n"
            "### END INIT INFO\n"
            "case \"$1\" in\n"
            " start) /sbin/start-stop-daemon --start --background --make-pidfile --pidfile /run/AdGuardHome.pid --exec /opt/AdGuardHome/AdGuardHome -- -s run -w /opt/AdGuardHome --logfile /var/log/AdGuardHome.log ;;\n"
            " stop) /sbin/start-stop-daemon --stop --retry TERM/5/KILL/5 --pidfile /run/AdGuardHome.pid --remove-pidfile ;;\n"
            " restart) $0 stop; $0 start ;;\n"
            " status) /sbin/start-stop-daemon --status --pidfile /run/AdGuardHome.pid >/dev/null 2>&1 ;;\n"
            " *) echo \"Usage: $0 {start|stop|restart|status}\" >&2; exit 2 ;;\n"
            "esac\n";
        if (!writeService("/etc/init.d/AdGuardHome", script, definitionDigest)
            || ::chmod("/etc/init.d/AdGuardHome", 0755) != 0)
            return 73;
        if (isRegularExecutable("/usr/sbin/update-rc.d")) {
            char *enable[] = {const_cast<char *>("/usr/sbin/update-rc.d"),
                              const_cast<char *>("AdGuardHome"), const_cast<char *>("defaults"), nullptr};
            if (run("/usr/sbin/update-rc.d", enable) != 0)
                return 75;
        }
        char *start[] = {const_cast<char *>("/etc/init.d/AdGuardHome"),
                         const_cast<char *>("start"), nullptr};
        return run("/etc/init.d/AdGuardHome", start) == 0 ? 0 : 75;
    }
    if (::strcmp(init, "openrc") == 0) {
        const char script[] =
            "#!/sbin/openrc-run\n"
            "name=\"AdGuard Home\"\n"
            "command=\"/opt/AdGuardHome/AdGuardHome\"\n"
            "command_args=\"-s run -w /opt/AdGuardHome\"\n"
            "pidfile=\"/run/AdGuardHome.pid\"\n"
            "depend() { need net; }\n";
        if (!writeService("/etc/init.d/AdGuardHome", script, definitionDigest)
            || ::chmod("/etc/init.d/AdGuardHome", 0755) != 0)
            return 73;
        if (isRegularExecutable("/sbin/rc-update")) {
            char *enable[] = {const_cast<char *>("/sbin/rc-update"),
                              const_cast<char *>("add"), const_cast<char *>("AdGuardHome"),
                              const_cast<char *>("default"), nullptr};
            if (run("/sbin/rc-update", enable) != 0)
                return 75;
        } else if (isRegularExecutable("/usr/sbin/rc-update")) {
            char *enable[] = {const_cast<char *>("/usr/sbin/rc-update"),
                              const_cast<char *>("add"), const_cast<char *>("AdGuardHome"),
                              const_cast<char *>("default"), nullptr};
            if (run("/usr/sbin/rc-update", enable) != 0)
                return 75;
        }
        char *start[] = {const_cast<char *>(rcService()),
                         const_cast<char *>("AdGuardHome"),
                         const_cast<char *>("start"), nullptr};
        return run(rcService(), start) == 0 ? 0 : 75;
    }
    return 64;
}

int installDnscrypt(const char *init, const char *archivePath, const char *digest,
                    QByteArray &executableDigest, QByteArray &definitionDigest)
{
    const bool systemd = ::strcmp(init, "systemd") == 0;
    const bool sysvinit = ::strcmp(init, "sysvinit") == 0;
    const char *definitionDirectory = systemd ? "/etc/systemd/system" : "/etc/init.d";
    const auto secureDefinitionDirectory = [&]() {
        return secureDirectory("/etc")
            && (systemd ? (secureDirectory("/etc/systemd") && secureDirectory(definitionDirectory))
                        : (secureDirectory(definitionDirectory) && secureDirectory("/run")));
    };
    std::vector<unsigned char> executable;
    QString sample;
    if (!extractExecutable(archivePath, digest, dnscryptName, executable, &sample))
        return 65;
    const int prerequisites = installPrerequisites(init, dnscryptName);
    if (prerequisites != 0)
        return prerequisites;
    const int listenerStatus = checkDnscryptListeners();
    if (listenerStatus != 0)
        return listenerStatus;
    QByteArray configuration;
    if (!readSecureFile("/opt/dnscrypt-proxy/dnscrypt-proxy.toml", 1024 * 1024, configuration)
        || !ConfigCompatibility::matchesSample(configuration, sample.toUtf8())
        || !ConfigCompatibility::hasSupportedInputs(configuration))
        return 89;
    QList<ConfigValidator::InputFile> files;
    if (!ConfigInputs::snapshot(configuration, QStringLiteral("/opt/dnscrypt-proxy"), &files))
        return 90;
    const QByteArray binary = QByteArray::fromRawData(
        reinterpret_cast<const char *>(executable.data()), static_cast<qsizetype>(executable.size()));
    if (!ConfigValidator::check(binary, configuration, files))
        return 91;
    QByteArray current;
    QList<ConfigValidator::InputFile> currentFiles;
    if (!readSecureFile("/opt/dnscrypt-proxy/dnscrypt-proxy.toml", 1024 * 1024, current)
        || current != configuration
        || !ConfigInputs::snapshot(current, QStringLiteral("/opt/dnscrypt-proxy"), &currentFiles)
        || currentFiles != files)
        return 92;
    const auto inputsUnchanged = [&]() {
        QByteArray now;
        QList<ConfigValidator::InputFile> nowFiles;
        if (!secureDirectory("/") || !secureDirectory("/opt")
            || !secureDirectory("/opt/dnscrypt-proxy")
            || !secureDefinitionDirectory()
            || !readSecureFile("/opt/dnscrypt-proxy/dnscrypt-proxy.toml", 1024 * 1024, now)
            || now != configuration
            || !ConfigInputs::snapshot(now, QStringLiteral("/opt/dnscrypt-proxy"), &nowFiles)
            || nowFiles != files)
            return 92;
        const int ports = checkDnscryptListeners();
        if (ports != 0)
            return ports;
        if (!readSecureFile("/opt/dnscrypt-proxy/dnscrypt-proxy.toml", 1024 * 1024, now)
            || now != configuration)
            return 92;
        return 0;
    };
    const int finalPreflight = inputsUnchanged();
    if (finalPreflight != 0)
        return finalPreflight;
    if (!secureDirectory("/") || !mkdirFixed("/opt", 0755) || !secureDirectory("/opt"))
        return 78;
    if (!mkdirFixed("/opt/dnscrypt-proxy", 0755))
        return 73;
    if (!secureDirectory("/opt/dnscrypt-proxy"))
        return 78;
    const char *target = "/opt/dnscrypt-proxy/dnscrypt-proxy";
    if (!writeExecutable(target, executable.data(), executable.size()))
        return 73;
    executableDigest = QCryptographicHash::hash(
        QByteArray::fromRawData(reinterpret_cast<const char *>(executable.data()), executable.size()),
        QCryptographicHash::Sha256).toHex();

    const char unit[] =
            "[Unit]\n"
            "Description=dnscrypt-proxy\n"
            "After=network.target\n\n"
            "[Service]\n"
            "ExecStart=/opt/dnscrypt-proxy/dnscrypt-proxy -config /opt/dnscrypt-proxy/dnscrypt-proxy.toml\n"
            "Restart=on-failure\n"
            "User=root\n\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n";
    const char sysvScript[] =
            "#!/bin/sh\n"
            "### BEGIN INIT INFO\n"
            "# Provides:          dnscrypt-proxy\n"
            "# Required-Start:    $network $remote_fs\n"
            "# Required-Stop:     $network $remote_fs\n"
            "# Default-Start:     2 3 4 5\n"
            "# Default-Stop:      0 1 6\n"
            "# Short-Description: dnscrypt-proxy\n"
            "### END INIT INFO\n"
            "case \"$1\" in\n"
            " start) /sbin/start-stop-daemon --start --background --make-pidfile --pidfile /run/dnscrypt-proxy.pid --exec /opt/dnscrypt-proxy/dnscrypt-proxy -- -config /opt/dnscrypt-proxy/dnscrypt-proxy.toml -logfile /var/log/dnscrypt-proxy.log ;;\n"
            " stop) /sbin/start-stop-daemon --stop --retry TERM/5/KILL/5 --pidfile /run/dnscrypt-proxy.pid --remove-pidfile ;;\n"
            " restart) $0 stop; $0 start ;;\n"
            " status) /sbin/start-stop-daemon --status --pidfile /run/dnscrypt-proxy.pid >/dev/null 2>&1 ;;\n"
            " *) echo \"Usage: $0 {start|stop|restart|status}\" >&2; exit 2 ;;\n"
            "esac\n";
    const char openrcScript[] =
            "#!/sbin/openrc-run\n"
            "name=\"dnscrypt-proxy\"\n"
            "command=\"/opt/dnscrypt-proxy/dnscrypt-proxy\"\n"
            "command_args=\"-config /opt/dnscrypt-proxy/dnscrypt-proxy.toml\"\n"
            "command_background=\"yes\"\n"
            "pidfile=\"/run/dnscrypt-proxy.pid\"\n"
            "depend() { need net; }\n";
    const char *definition = definitionPath(init, dnscryptName);
    if (!writeService(definition, systemd ? unit : sysvinit ? sysvScript : openrcScript, definitionDigest))
        return 73;
    if (!systemd) {
        const int fd = ::open(definition, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (fd < 0)
            return 73;
        struct stat info {};
        const bool ok = ::fstat(fd, &info) == 0 && S_ISREG(info.st_mode) && info.st_uid == 0
            && info.st_nlink == 1 && ::fchmod(fd, 0755) == 0;
        const bool closed = ::close(fd) == 0;
        if (!ok || !closed)
            return 73;
    }
    if (!recordOwner(init, dnscryptName, executableDigest, definitionDigest))
        return 83;
    const char *paths[] = {definition, "/opt/dnscrypt-proxy/dnscrypt-proxy",
                           "/opt/dnscrypt-proxy/.dns-control-panel-owner"};
    struct stat created[3] {};
    for (int i = 0; i < 3; ++i) {
        if (::lstat(paths[i], &created[i]) != 0 || !S_ISREG(created[i].st_mode)
            || created[i].st_uid != 0 || created[i].st_nlink != 1)
            return 83;
    }
    const auto artifactsUnchanged = [&]() {
        QByteArray currentExecutable;
        QByteArray currentDefinition;
        if (!secureDefinitionDirectory() || !secureDirectory("/opt")
            || !secureDirectory("/opt/dnscrypt-proxy")
            || !fileDigest(paths[1], 256LL * 1024 * 1024, currentExecutable)
            || currentExecutable != executableDigest
            || !fileDigest(paths[0], 65536, currentDefinition)
            || currentDefinition != definitionDigest || !ownedService(init, dnscryptName))
            return false;
        for (int i = 0; i < 3; ++i) {
            struct stat now {};
            if (::lstat(paths[i], &now) != 0 || !S_ISREG(now.st_mode)
                || now.st_dev != created[i].st_dev || now.st_ino != created[i].st_ino)
                return false;
        }
        return true;
    };
    const auto cleanup = [&](bool reload) {
        if (!artifactsUnchanged())
            return false;
        for (const char *path : paths) {
            if (::unlink(path) != 0)
                return false;
        }
        if (!syncDirectory("/opt/dnscrypt-proxy") || !syncDirectory(definitionDirectory))
            return false;
        if (reload) {
            char *args[] = {const_cast<char *>(systemctl()),
                            const_cast<char *>("daemon-reload"), nullptr};
            if (run(systemctl(), args) != 0)
                return false;
        }
        return true;
    };
    int status = inputsUnchanged();
    if (status != 0 || !artifactsUnchanged()) {
        if (status == 0)
            status = 92;
        return cleanup(false) ? status : 93;
    }
    if (systemd) {
        char *reload[] = {const_cast<char *>(systemctl()), const_cast<char *>("daemon-reload"), nullptr};
        if (run(systemctl(), reload) != 0)
            return cleanup(true) ? 75 : 93;
    } else if (sysvinit) {
        char *enable[] = {const_cast<char *>("/usr/sbin/update-rc.d"),
                          const_cast<char *>(dnscryptName), const_cast<char *>("defaults"), nullptr};
        if (run("/usr/sbin/update-rc.d", enable) != 0)
            return 75;
    } else {
        const char *update = isRegularExecutable("/sbin/rc-update") ? "/sbin/rc-update"
                             : "/usr/sbin/rc-update";
        char *enable[] = {const_cast<char *>(update), const_cast<char *>("add"),
                          const_cast<char *>(dnscryptName), const_cast<char *>("default"), nullptr};
        if (run(update, enable) != 0)
            return 75;
    }
    status = inputsUnchanged();
    if (status != 0 || !artifactsUnchanged()) {
        if (status == 0)
            status = 92;
        if (systemd)
            return cleanup(true) ? status : 93;
        if (!artifactsUnchanged())
            return 93;
        if (sysvinit) {
            char *disable[] = {const_cast<char *>("/usr/sbin/update-rc.d"), const_cast<char *>("-f"),
                               const_cast<char *>(dnscryptName), const_cast<char *>("remove"), nullptr};
            if (run("/usr/sbin/update-rc.d", disable) != 0)
                return 93;
        } else {
            const char *update = isRegularExecutable("/sbin/rc-update") ? "/sbin/rc-update"
                                 : "/usr/sbin/rc-update";
            char *disable[] = {const_cast<char *>(update), const_cast<char *>("delete"),
                               const_cast<char *>(dnscryptName), const_cast<char *>("default"), nullptr};
            if (run(update, disable) != 0)
                return 93;
        }
        return cleanup(false) ? status : 93;
    }
    if (systemd) {
        char *enable[] = {const_cast<char *>(systemctl()), const_cast<char *>("enable"),
                          const_cast<char *>("--now"),
                          const_cast<char *>("dnscrypt-proxy.service"), nullptr};
        if (run(systemctl(), enable) != 0)
            return 75;
    } else if (sysvinit) {
        char *start[] = {const_cast<char *>(definition), const_cast<char *>("start"), nullptr};
        if (run(definition, start) != 0)
            return 75;
    } else if (runOpenRC("start", dnscryptName) != 0)
        return 75;
    return artifactsUnchanged() ? 0 : 83;
}

}

int main(int argc, char **argv)
{
    if (geteuid() != 0) {
        std::fprintf(stderr, "This helper must be authorized by the system.\n");
        return 77;
    }
    if (argc == 4 && ::strcmp(argv[1], "check-port") == 0) {
        QHostAddress address;
        bool ok = false;
        const uint port = QString::fromLatin1(argv[3]).toUInt(&ok);
        if (!address.setAddress(QString::fromLatin1(argv[2])) || !ok || port == 0 || port > 65535)
            return 64;
        const PortCheck result = checkDnsPort(address, static_cast<quint16>(port));
        std::printf("%d %d %d %d\n", static_cast<int>(result.tcp.state), result.tcp.errorCode,
                    static_cast<int>(result.udp.state), result.udp.errorCode);
        return 0;
    }
    if (argc == 4 && ::strcmp(argv[1], "prepare-dnscrypt-config") == 0) {
        OperationLock lock;
        if (lock.result() != 0)
            return lock.result();
        return prepareDnscryptConfig(argv[2], argv[3]);
    }
    if (argc == 2 && ::strcmp(argv[1], "read-dnscrypt-config") == 0) {
        OperationLock lock;
        if (lock.result() != 0)
            return lock.result();
        return readDnscryptConfig();
    }
    if (argc == 2 && ::strcmp(argv[1], "read-dnscrypt-backup") == 0) {
        OperationLock lock;
        if (lock.result() != 0)
            return lock.result();
        return readDnscryptConfig(true);
    }
    if (argc == 3 && ::strcmp(argv[1], "backup-dnscrypt-config") == 0) {
        OperationLock lock;
        if (lock.result() != 0)
            return lock.result();
        return backupDnscryptConfig(argv[2]);
    }
    if (argc == 7 && (::strcmp(argv[1], "apply-dnscrypt-config") == 0
                       || ::strcmp(argv[1], "restore-dnscrypt-config") == 0)) {
        OperationLock lock;
        if (lock.result() != 0)
            return lock.result();
        return updateDnscryptConfig(argv[2], argv[3], argv[4], argv[5], argv[6],
                                    ::strcmp(argv[1], "restore-dnscrypt-config") == 0);
    }
    if (argc == 6 && ::strcmp(argv[1], "install") == 0) {
        if (!validInit(argv[2]) || !validService(argv[3]) || !validDigest(argv[5]))
            return 64;
        OperationLock lock;
        if (lock.result() != 0)
            return lock.result();
        QByteArray executableDigest;
        QByteArray definitionDigest;
        int result = 64;
        if (::strcmp(argv[3], "AdGuardHome") == 0)
            result = installAdGuard(argv[2], argv[4], argv[5], executableDigest, definitionDigest);
        else if (::strcmp(argv[3], "dnscrypt-proxy") == 0)
            result = installDnscrypt(argv[2], argv[4], argv[5], executableDigest, definitionDigest);
        if (result != 0)
            return result;
        if (::strcmp(argv[3], "dnscrypt-proxy") == 0)
            return 0;
        return recordOwner(argv[2], argv[3], executableDigest, definitionDigest) ? 0 : 83;
    }
    if (argc == 5 && ::strcmp(argv[1], "uninstall") == 0) {
        if (!validInit(argv[2]) || !validService(argv[3])
            || (::strcmp(argv[4], "keep-config") != 0
                && ::strcmp(argv[4], "delete-config") != 0))
            return 64;
        OperationLock lock;
        if (lock.result() != 0)
            return lock.result();
        return removeService(argv[2], argv[3],
                             ::strcmp(argv[4], "delete-config") == 0);
    }
    if (argc == 3 && ::strcmp(argv[1], "read-log") == 0)
        return printServiceLog(argv[2]);
    if (argc != 4) {
        std::fprintf(stderr, "Usage: dns-control-helper <manager> <action> <service>\n"
                             "       dns-control-helper read-log <service>\n"
                             "       dns-control-helper check-port <numeric-address> <port>\n"
                             "       dns-control-helper install <manager> <service> <archive> <sha256>\n"
                             "       dns-control-helper uninstall <manager> <service> <keep-config|delete-config>\n");
        return 64;
    }
    const char *action = argv[2];
    if ((!validInit(argv[1]) || !validService(argv[3]))
        || (::strcmp(action, "start") != 0 && ::strcmp(action, "stop") != 0
            && ::strcmp(action, "restart") != 0))
        return 64;
    OperationLock lock;
    if (lock.result() != 0)
        return lock.result();
    if (::strcmp(argv[1], "systemd") == 0)
        return runSystemd(action, argv[3]) == 0 ? 0 : 75;
    if (::strcmp(argv[1], "sysvinit") == 0)
        return runSysVinit(action, argv[3]) == 0 ? 0 : 75;
    if (::strcmp(argv[1], "openrc") == 0)
        return runOpenRC(action, argv[3]) == 0 ? 0 : 75;
    return 64;
}
