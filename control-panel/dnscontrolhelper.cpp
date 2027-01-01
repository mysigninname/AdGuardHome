#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <cstdlib>
#include <vector>
#include <archive.h>
#include <archive_entry.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <ftw.h>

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
    return run(script, arguments);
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

bool isRegularArchive(const char *path)
{
    struct stat info {};
    return ::lstat(path, &info) == 0 && S_ISREG(info.st_mode)
        && (info.st_mode & 0777) != 0
        && info.st_size >= 0
        && info.st_size <= static_cast<off_t>(1024LL * 1024 * 1024);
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

bool writeFileFixed(const char *path, const void *data, size_t size, mode_t mode)
{
    char temp[] = "/tmp/dns-control-file.XXXXXX";
    const int fd = ::mkstemp(temp);
    if (fd < 0)
        return false;
    if (::fchmod(fd, mode) != 0) {
        ::close(fd);
        ::unlink(temp);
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
        ::unlink(temp);
        return false;
    }
    if (::close(fd) != 0) {
        ::unlink(temp);
        return false;
    }
    if (::rename(temp, path) != 0) {
        ::unlink(temp);
        return false;
    }
    return true;
}

bool writeText(const char *path, const char *text)
{
    return writeFileFixed(path, text, ::strlen(text), 0644);
}

bool writeExecutable(const char *path, const void *data, size_t size)
{
    return writeFileFixed(path, data, size, 0755);
}

bool extractExecutable(const char *archivePath, const char *name,
                       std::vector<unsigned char> &output)
{
    if (!isRegularArchive(archivePath))
        return false;
    const int fd = ::open(archivePath, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return false;

    archive *reader = archive_read_new();
    if (!reader
        || archive_read_support_filter_gzip(reader) != ARCHIVE_OK
        || archive_read_support_format_tar(reader) != ARCHIVE_OK
        || archive_read_open_fd(reader, fd, 32768) != ARCHIVE_OK) {
        if (reader)
            archive_read_free(reader);
        ::close(fd);
        return false;
    }

    archive_entry *entry = nullptr;
    int matches = 0;
    int result = ARCHIVE_OK;
    while ((result = archive_read_next_header(reader, &entry)) == ARCHIVE_OK) {
        const char *entryPath = archive_entry_pathname(entry);
        if (!safeArchivePath(entryPath)) {
            archive_read_free(reader);
            ::close(fd);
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
            ::close(fd);
            return false;
        }
        char buffer[32768];
        la_ssize_t count;
        while ((count = archive_read_data(reader, buffer, sizeof(buffer))) > 0) {
            if (output.size() + static_cast<size_t>(count) > 256LL * 1024 * 1024) {
                archive_read_free(reader);
                ::close(fd);
                return false;
            }
            output.insert(output.end(), buffer, buffer + count);
        }
        if (count < 0) {
            archive_read_free(reader);
            ::close(fd);
            return false;
        }
    }
    archive_read_free(reader);
    ::close(fd);
    return result == ARCHIVE_EOF && matches == 1 && output.size() >= 64;
}

bool backupExisting(const char *path)
{
    struct stat info {};
    if (::lstat(path, &info) != 0)
        return errno == ENOENT;
    if (!S_ISREG(info.st_mode))
        return false;
    char backup[128];
    std::snprintf(backup, sizeof(backup), "%s.control-panel.backup", path);
    ::unlink(backup);
    return ::rename(path, backup) == 0;
}

bool restoreBackup(const char *path)
{
    char backup[128];
    std::snprintf(backup, sizeof(backup), "%s.control-panel.backup", path);
    struct stat info {};
    if (::lstat(backup, &info) != 0)
        return true;
    if (!S_ISREG(info.st_mode))
        return false;
    ::unlink(path);
    return ::rename(backup, path) == 0;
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

int removeService(const char *init, const char *service, bool deleteConfig)
{
    if (::strcmp(service, adguardName) != 0 && ::strcmp(service, dnscryptName) != 0)
        return 64;
    int result = 0;
    if (::strcmp(init, "systemd") == 0) {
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
        char unitPath[128];
        std::snprintf(unitPath, sizeof(unitPath),
                      "/etc/systemd/system/%s", unit);
        ::unlink(unitPath);
        char *reload[] = {const_cast<char *>(systemctl()), const_cast<char *>("daemon-reload"), nullptr};
        if (run(systemctl(), reload) != 0)
            result = 75;
    } else if (::strcmp(init, "sysvinit") == 0) {
        char script[128];
        std::snprintf(script, sizeof(script), "/etc/init.d/%s", service);
        char *stop[] = {script, const_cast<char *>("stop"), nullptr};
        if (!isRegularExecutable(script))
            return 69;
        if (run(script, stop) != 0)
            return 75;
        ::unlink(script);
        if (isRegularExecutable("/usr/sbin/update-rc.d")) {
            char *remove[] = {const_cast<char *>("/usr/sbin/update-rc.d"),
                              const_cast<char *>("remove"), const_cast<char *>(service), nullptr};
            if (run("/usr/sbin/update-rc.d", remove) != 0)
                result = 75;
        }
    } else if (::strcmp(init, "openrc") == 0) {
        char script[128];
        std::snprintf(script, sizeof(script), "/etc/init.d/%s", service);
        char *stop[] = {const_cast<char *>(rcService()), const_cast<char *>(service),
                        const_cast<char *>("stop"), nullptr};
        if (run(rcService(), stop) != 0)
            return 75;
        if (isRegularExecutable("/sbin/rc-update")) {
            char *remove[] = {const_cast<char *>("/sbin/rc-update"),
                              const_cast<char *>("delete"), const_cast<char *>(service),
                              const_cast<char *>("default"), nullptr};
            if (run("/sbin/rc-update", remove) != 0)
                return 75;
        }
        ::unlink(script);
    } else {
        return 64;
    }

    if (::strcmp(service, adguardName) == 0) {
        ::unlink("/opt/AdGuardHome/AdGuardHome");
        ::unlink("/opt/AdGuardHome/AdGuardHome.control-panel.backup");
        if (deleteConfig) {
            removeFixedTree("/opt/AdGuardHome/conf");
            removeFixedTree("/opt/AdGuardHome/data");
            ::unlink("/opt/AdGuardHome/AdGuardHome.yaml");
        }
    } else {
        ::unlink("/opt/dnscrypt-proxy/dnscrypt-proxy");
        ::unlink("/opt/dnscrypt-proxy/dnscrypt-proxy.control-panel.backup");
        if (deleteConfig) {
            ::unlink("/opt/dnscrypt-proxy/dnscrypt-proxy.toml");
            removeFixedTree("/opt/dnscrypt-proxy/cache");
        }
    }
    return result;
}

int installAdGuard(const char *init, const char *archivePath)
{
    std::vector<unsigned char> executable;
    if (!extractExecutable(archivePath, adguardName, executable))
        return 65;
    if (!mkdirFixed("/opt/AdGuardHome", 0755)
        || !mkdirFixed("/opt/AdGuardHome/conf", 0755))
        return 73;
    const char *target = "/opt/AdGuardHome/AdGuardHome";
    if (!backupExisting(target))
        return 74;
    if (!writeExecutable(target, executable.data(), executable.size())) {
        restoreBackup(target);
        return 73;
    }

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
            || !writeText("/etc/systemd/system/AdGuardHome.service", unit))
            return 73;
        char *reload[] = {const_cast<char *>(systemctl()), const_cast<char *>("daemon-reload"), nullptr};
        if (run(systemctl(), reload) != 0)
            return 75;
        char *enable[] = {const_cast<char *>(systemctl()), const_cast<char *>("enable"),
                          const_cast<char *>("--now"),
                          const_cast<char *>("AdGuardHome.service"), nullptr};
        return run(systemctl(), enable);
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
            " start) start-stop-daemon --start --background --make-pidfile --pidfile /run/AdGuardHome.pid --exec /opt/AdGuardHome/AdGuardHome -- -s run -w /opt/AdGuardHome ;;\n"
            " stop) start-stop-daemon --stop --retry TERM/5/KILL/5 --pidfile /run/AdGuardHome.pid --remove-pidfile ;;\n"
            " restart) $0 stop; $0 start ;;\n"
            " status) start-stop-daemon --status --pidfile /run/AdGuardHome.pid >/dev/null 2>&1 ;;\n"
            " *) echo \"Usage: $0 {start|stop|restart|status}\" >&2; exit 2 ;;\n"
            "esac\n";
        if (!writeText("/etc/init.d/AdGuardHome", script)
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
        return run("/etc/init.d/AdGuardHome", start);
    }
    if (::strcmp(init, "openrc") == 0) {
        const char script[] =
            "#!/sbin/openrc-run\n"
            "name=\"AdGuard Home\"\n"
            "command=\"/opt/AdGuardHome/AdGuardHome\"\n"
            "command_args=\"-s run -w /opt/AdGuardHome\"\n"
            "pidfile=\"/run/AdGuardHome.pid\"\n"
            "depend() { need net; }\n";
        if (!writeText("/etc/init.d/AdGuardHome", script)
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
        return run(rcService(), start);
    }
    return 64;
}

int installDnscrypt(const char *init, const char *archivePath)
{
    std::vector<unsigned char> executable;
    if (!extractExecutable(archivePath, dnscryptName, executable))
        return 65;
    if (!mkdirFixed("/opt/dnscrypt-proxy", 0755))
        return 73;
    const char *target = "/opt/dnscrypt-proxy/dnscrypt-proxy";
    if (!backupExisting(target))
        return 74;
    if (!writeExecutable(target, executable.data(), executable.size())) {
        restoreBackup(target);
        return 73;
    }

    if (::strcmp(init, "systemd") == 0) {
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
        if (!mkdirFixed("/etc/systemd/system", 0755)
            || !writeText("/etc/systemd/system/dnscrypt-proxy.service", unit))
            return 73;
        char *reload[] = {const_cast<char *>(systemctl()), const_cast<char *>("daemon-reload"), nullptr};
        if (run(systemctl(), reload) != 0)
            return 75;
        char *enable[] = {const_cast<char *>(systemctl()), const_cast<char *>("enable"),
                          const_cast<char *>("--now"),
                          const_cast<char *>("dnscrypt-proxy.service"), nullptr};
        return run(systemctl(), enable);
    }
    if (::strcmp(init, "sysvinit") == 0) {
        const char script[] =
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
            " start) start-stop-daemon --start --background --make-pidfile --pidfile /run/dnscrypt-proxy.pid --exec /opt/dnscrypt-proxy/dnscrypt-proxy -- -config /opt/dnscrypt-proxy/dnscrypt-proxy.toml ;;\n"
            " stop) start-stop-daemon --stop --retry TERM/5/KILL/5 --pidfile /run/dnscrypt-proxy.pid --remove-pidfile ;;\n"
            " restart) $0 stop; $0 start ;;\n"
            " status) start-stop-daemon --status --pidfile /run/dnscrypt-proxy.pid >/dev/null 2>&1 ;;\n"
            " *) echo \"Usage: $0 {start|stop|restart|status}\" >&2; exit 2 ;;\n"
            "esac\n";
        if (!writeText("/etc/init.d/dnscrypt-proxy", script)
            || ::chmod("/etc/init.d/dnscrypt-proxy", 0755) != 0)
            return 73;
        if (isRegularExecutable("/usr/sbin/update-rc.d")) {
            char *enable[] = {const_cast<char *>("/usr/sbin/update-rc.d"),
                              const_cast<char *>("dnscrypt-proxy"), const_cast<char *>("defaults"), nullptr};
            if (run("/usr/sbin/update-rc.d", enable) != 0)
                return 75;
        }
        char *start[] = {const_cast<char *>("/etc/init.d/dnscrypt-proxy"),
                         const_cast<char *>("start"), nullptr};
        return run("/etc/init.d/dnscrypt-proxy", start);
    }
    if (::strcmp(init, "openrc") == 0) {
        const char script[] =
            "#!/sbin/openrc-run\n"
            "name=\"dnscrypt-proxy\"\n"
            "command=\"/opt/dnscrypt-proxy/dnscrypt-proxy\"\n"
            "command_args=\"-config /opt/dnscrypt-proxy/dnscrypt-proxy.toml\"\n"
            "pidfile=\"/run/dnscrypt-proxy.pid\"\n"
            "depend() { need net; }\n";
        if (!writeText("/etc/init.d/dnscrypt-proxy", script)
            || ::chmod("/etc/init.d/dnscrypt-proxy", 0755) != 0)
            return 73;
        if (isRegularExecutable("/sbin/rc-update")) {
            char *enable[] = {const_cast<char *>("/sbin/rc-update"),
                              const_cast<char *>("add"), const_cast<char *>("dnscrypt-proxy"),
                              const_cast<char *>("default"), nullptr};
            if (run("/sbin/rc-update", enable) != 0)
                return 75;
        } else if (isRegularExecutable("/usr/sbin/rc-update")) {
            char *enable[] = {const_cast<char *>("/usr/sbin/rc-update"),
                              const_cast<char *>("add"), const_cast<char *>("dnscrypt-proxy"),
                              const_cast<char *>("default"), nullptr};
            if (run("/usr/sbin/rc-update", enable) != 0)
                return 75;
        }
        char *start[] = {const_cast<char *>(rcService()),
                         const_cast<char *>("dnscrypt-proxy"),
                         const_cast<char *>("start"), nullptr};
        return run(rcService(), start);
    }
    return 64;
}

}

int main(int argc, char **argv)
{
    if (geteuid() != 0) {
        std::fprintf(stderr, "This helper must be authorized by the system.\n");
        return 77;
    }
    if (argc == 5 && ::strcmp(argv[1], "install") == 0) {
        if (::strcmp(argv[2], "systemd") != 0 && ::strcmp(argv[2], "sysvinit") != 0
            && ::strcmp(argv[2], "openrc") != 0)
            return 64;
        if (::strcmp(argv[3], "AdGuardHome") == 0)
            return installAdGuard(argv[2], argv[4]);
        if (::strcmp(argv[3], "dnscrypt-proxy") == 0)
            return installDnscrypt(argv[2], argv[4]);
        return 64;
    }
    if (argc == 5 && ::strcmp(argv[1], "uninstall") == 0) {
        if (::strcmp(argv[4], "keep-config") != 0
            && ::strcmp(argv[4], "delete-config") != 0)
            return 64;
        return removeService(argv[2], argv[3],
                             ::strcmp(argv[4], "delete-config") == 0);
    }
    if (argc != 4) {
        std::fprintf(stderr, "Usage: dns-control-helper <manager> <action> <service> [archive]\n");
        return 64;
    }
    const char *action = argv[2];
    if (::strcmp(action, "start") != 0 && ::strcmp(action, "stop") != 0
        && ::strcmp(action, "restart") != 0)
        return 64;
    if (::strcmp(argv[1], "systemd") == 0)
        return runSystemd(action, argv[3]);
    if (::strcmp(argv[1], "sysvinit") == 0)
        return runSysVinit(action, argv[3]);
    if (::strcmp(argv[1], "openrc") == 0)
        return runOpenRC(action, argv[3]);
    return 64;
}
