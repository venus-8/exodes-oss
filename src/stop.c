/* The signals that stop the server, and the end of listening. A container has no init, so the
 * server is PID 1 there, and a signal that PID 1 neither handles nor blocks is dropped. */
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>

static int stop_signals(sigset_t *set) {
    return sigemptyset(set) == 0 && sigaddset(set, SIGTERM) == 0 && sigaddset(set, SIGINT) == 0;
}

/* Returns 0 on success. Threads made later inherit the mask. */
int exodes_block_stop_signals(void) {
    sigset_t set;
    if (!stop_signals(&set)) return -1;
    return pthread_sigmask(SIG_BLOCK, &set, NULL) == 0 ? 0 : -1;
}

/* Returns the number of the signal that arrived, or -1. */
int exodes_wait_stop_signal(void) {
    sigset_t set;
    int number;
    if (!stop_signals(&set)) return -1;
    return sigwait(&set, &number) == 0 ? number : -1;
}

/* On Linux this ends a blocked accept, and new clients are refused rather than queued. */
int exodes_stop_listening(int fd) {
    return shutdown(fd, SHUT_RD);
}
