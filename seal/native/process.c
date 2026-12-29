/* Hardening of the process before it holds any key. Returns 0, or the number of the step that failed. */
#include <openssl/crypto.h>
#include <sys/prctl.h>
#include <sys/resource.h>

int exodes_protect_process(void) {
    const struct rlimit none = {0, 0};
    /* 1 is success. 2 is a heap that exists but could not be locked or guarded: not good enough. */
    if (CRYPTO_secure_malloc_init(65536, 32) != 1) return 1;
    if (setrlimit(RLIMIT_CORE, &none) != 0) return 2;
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) return 3;
    return 0;
}
