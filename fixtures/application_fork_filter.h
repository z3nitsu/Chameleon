// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef CHAMELEON_APPLICATION_FORK_FILTER_H
#define CHAMELEON_APPLICATION_FORK_FILTER_H

#include <asm/unistd.h>
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <sys/prctl.h>

#if !defined(__x86_64__) || defined(__ILP32__)
#error "The guest fork filter requires native x86-64"
#endif

/* Install in the guest child after PR_SET_NO_NEW_PRIVS. Descendants inherit
 * the filter. Only native fork and the two fork-style clone forms may spawn. */
static int restrict_guest_forks(void)
{
#define REJECT_CALL(nr, error) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (error))

    static struct sock_filter policy[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        /* x32 shares the native audit architecture. */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, __X32_SYSCALL_BIT, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

        /* Let libc fall back to clone when clone3 is unavailable. */
        REJECT_CALL(__NR_clone3, ENOSYS),
        REJECT_CALL(__NR_vfork, EPERM),
        REJECT_CALL(__NR_unshare, EPERM),
        REJECT_CALL(__NR_setns, EPERM),
        REJECT_CALL(__NR_ptrace, EPERM),
        REJECT_CALL(__NR_process_vm_readv, EPERM),
        REJECT_CALL(__NR_process_vm_writev, EPERM),
        REJECT_CALL(__NR_pidfd_getfd, EPERM),
        REJECT_CALL(__NR_seccomp, EPERM),
        REJECT_CALL(__NR_io_uring_setup, EPERM),
        REJECT_CALL(__NR_bpf, EPERM),
        REJECT_CALL(__NR_userfaultfd, EPERM),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

        /* x86-64 clone flags are the first argument, little-endian. */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SIGCHLD, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                 CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID | SIGCHLD, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
    };
#undef REJECT_CALL
    struct sock_fprog program = {
        .len = sizeof policy / sizeof policy[0],
        .filter = policy,
    };
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program, 0UL, 0UL) == 0;
}

#endif
