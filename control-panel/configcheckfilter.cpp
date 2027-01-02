#include "configcheckfilter.h"

#include <cerrno>
#include <cstddef>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace {
#if defined(__x86_64__) && !defined(__ILP32__)
constexpr unsigned int auditArch = AUDIT_ARCH_X86_64;
#elif defined(__i386__)
constexpr unsigned int auditArch = AUDIT_ARCH_I386;
#elif defined(__aarch64__)
constexpr unsigned int auditArch = AUDIT_ARCH_AARCH64;
#elif defined(__arm__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
constexpr unsigned int auditArch = AUDIT_ARCH_ARM;
#elif defined(__riscv) && __riscv_xlen == 64
constexpr unsigned int auditArch = AUDIT_ARCH_RISCV64;
#elif defined(__powerpc64__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
constexpr unsigned int auditArch = AUDIT_ARCH_PPC64LE;
#elif defined(__s390x__)
constexpr unsigned int auditArch = AUDIT_ARCH_S390X;
#else
constexpr unsigned int auditArch = 0;
#endif

constexpr unsigned int denied = SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA);
sock_filter filters[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, auditArch, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
#if defined(__x86_64__) && !defined(__ILP32__)
    BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x40000000U, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif
#ifdef __NR_socket
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, denied),
#endif
#ifdef __NR_socketpair
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socketpair, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, denied),
#endif
#ifdef __NR_socketcall
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socketcall, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, denied),
#endif
#ifdef __NR_connect
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_connect, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, denied),
#endif
#ifdef __NR_sendto
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sendto, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, denied),
#endif
#ifdef __NR_sendmsg
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sendmsg, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, denied),
#endif
#ifdef __NR_sendmmsg
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sendmmsg, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, denied),
#endif
#ifdef __NR_io_uring_setup
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_setup, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, denied),
#endif
#ifdef __NR_io_uring_enter
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_enter, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, denied),
#endif
#ifdef __NR_io_uring_register
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_register, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, denied),
#endif
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
};
}

bool ConfigCheckFilter::apply()
{
    if (auditArch == 0)
        return false;
    const sock_fprog program{static_cast<unsigned short>(sizeof(filters) / sizeof(filters[0])), filters};
    return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
        && prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) == 0;
}

bool ConfigCheckFilter::writeTo(int fd)
{
    if (auditArch == 0)
        return false;
    const auto *data = reinterpret_cast<const char *>(filters);
    size_t written = 0;
    while (written < sizeof(filters)) {
        const ssize_t count = ::write(fd, data + written, sizeof(filters) - written);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return false;
        written += static_cast<size_t>(count);
    }
    return true;
}
