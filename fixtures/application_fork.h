// SPDX-License-Identifier: GPL-3.0-or-later
// PID 1 observes only lifecycle stops of its own unprivileged workload.
#ifndef CHAMELEON_APPLICATION_FORK_H
#define CHAMELEON_APPLICATION_FORK_H

#include <sys/ptrace.h>
#include "application_fork_filter.h"

static int fork_mode;
static struct {
    int configured, executed, root_done;
    pid_t pid;
    int running, status;
    int64_t started, ended;
} observed;

static int64_t nanoseconds(void);

static int trace_workload(void)
{
    // Stop before exec. The inherited filter forbids further tracing by the
    // workload and limits process creation to ordinary fork semantics.
    return ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0 && restrict_guest_forks() &&
           raise(SIGSTOP) == 0;
}

static int resume_task(pid_t pid, int sig)
{
    return ptrace(PTRACE_CONT, pid, NULL, (void *)(intptr_t)sig) == 0;
}

static int deliver_signal(pid_t pid, int status)
{
    int sig = WSTOPSIG(status);
    if ((unsigned)status >> 16 || sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU)
        return 0;
    return resume_task(pid, sig);
}

static int observe_descendant(void)
{
    // Inspect a pending terminal status without releasing it to the parent.
    // A parent blocked in wait cannot finish yet. Refuse ambiguous ordering.
    siginfo_t info = {0};
    if (waitid(P_PID, observed.pid, &info, WEXITED | WSTOPPED | WNOWAIT | WNOHANG | __WALL))
        return 0;
    if (!info.si_pid)
        return 1;
    int terminal = info.si_code == CLD_EXITED || info.si_code == CLD_KILLED || info.si_code == CLD_DUMPED;
    if (terminal) {
        siginfo_t parent = {0};
        if (waitid(P_PID, child, &parent, WEXITED | WNOWAIT | WNOHANG | __WALL) ||
            (parent.si_pid && (parent.si_code == CLD_EXITED || parent.si_code == CLD_KILLED ||
                               parent.si_code == CLD_DUMPED)))
            return 0;
    }
    int status;
    pid_t result = waitpid(observed.pid, &status, __WALL | WNOHANG);
    if (!result)
        return 1;
    if (result != observed.pid)
        return 0;
    if (!observed.running) {
        // The forking task is held at its event until the new task stops.
        if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGSTOP || (unsigned)status >> 16)
            return 0;
        observed.running = 1;
        return resume_task(observed.pid, 0) && resume_task(child, 0);
    }
    if (WIFSTOPPED(status))
        return deliver_signal(observed.pid, status);
    // A fatal signal may replace a peeked stop before waitpid consumes it.
    // Only publish an exit if the parent check covered that terminal state.
    if (!terminal || (!WIFEXITED(status) && !WIFSIGNALED(status)))
        return 0;
    observed.status = status;
    observed.ended = nanoseconds();
    return observed.ended >= observed.started;
}

static int observe_workload(int *status)
{
    if (observed.root_done)
        return 1;
    if (observed.pid && !observed.ended) {
        if (!observe_descendant())
            return 0;
        if (!observed.running)
            return 1;
    }
    pid_t result = wait4(child, status, __WALL | WNOHANG, &usage);
    if (!result)
        return 1;
    if (result != child)
        return 0;
    if (!WIFSTOPPED(*status)) {
        if (!observed.executed || (observed.pid && !observed.ended) ||
            (!WIFEXITED(*status) && !WIFSIGNALED(*status)))
            return 0;
        // This mode has no service task. PID 1 must not have inherited a
        // live orphan, a zombie, or an unobserved tracee.
        int extra;
        if (waitpid(-1, &extra, __WALL | WNOHANG) != -1 || errno != ECHILD)
            return 0;
        observed.root_done = 1;
        return 1;
    }
    unsigned event = (unsigned)*status >> 16;
    if (!observed.configured) {
        unsigned long options = PTRACE_O_EXITKILL | PTRACE_O_TRACEEXEC | PTRACE_O_TRACEFORK |
                                PTRACE_O_TRACECLONE | PTRACE_O_TRACEVFORK;
        if (event || WSTOPSIG(*status) != SIGSTOP || ptrace(PTRACE_SETOPTIONS, child, NULL, options))
            return 0;
        observed.configured = 1;
        return resume_task(child, 0);
    }
    if (!observed.executed) {
        if (event != PTRACE_EVENT_EXEC || WSTOPSIG(*status) != SIGTRAP)
            return 0;
        observed.executed = 1;
        return resume_task(child, 0);
    }
    if (!event)
        return deliver_signal(child, *status);
    unsigned long pid = 0;
    if (event != PTRACE_EVENT_FORK || WSTOPSIG(*status) != SIGTRAP || observed.pid ||
        ptrace(PTRACE_GETEVENTMSG, child, NULL, &pid) || pid <= 1 || pid > 4194304 || pid == (unsigned long)child)
        return 0;
    observed.pid = (pid_t)pid;
    observed.started = nanoseconds();
    return observed.started >= start;
}

#endif
