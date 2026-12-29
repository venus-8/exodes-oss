/* For the tests of the envelope only. */
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hpke.h>
#include <stddef.h>
#include <stdint.h>

#include "suite.h"

#define TEST_REASON 425

/*
 * A published HPKE message has a length of its own, which the functions for 32-byte data keys cannot
 * take. out_len holds the room in out and receives the length. Returns 1 on success, 0 on any failure.
 */
int exodes_test_hpke_open(const uint8_t private_key[32], const uint8_t encapsulated[32],
                          const uint8_t *info, size_t info_len, const uint8_t *aad, size_t aad_len,
                          const uint8_t *in, size_t in_len, uint8_t *out, size_t *out_len) {
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key_ex(NULL, "X25519", NULL, private_key, 32);
    OSSL_HPKE_CTX *ctx = OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, SUITE, OSSL_HPKE_ROLE_RECEIVER, NULL, NULL);
    int ok = key != NULL && ctx != NULL
        && OSSL_HPKE_decap(ctx, encapsulated, 32, key, info, info_len) == 1
        && OSSL_HPKE_open(ctx, out, out_len, aad, aad_len, in, in_len) == 1;
    OSSL_HPKE_CTX_free(ctx);
    EVP_PKEY_free(key);
    if (!ok) ERR_clear_error();
    return ok;
}

/* Leaves one entry of the caller's own in the thread's error queue. */
void exodes_test_error_put(void) {
    ERR_clear_error();
    ERR_raise(ERR_LIB_USER, TEST_REASON);
}

/* 1 if that entry is the only one in the queue. Empties the queue. */
int exodes_test_error_alone(void) {
    unsigned long first = ERR_get_error();
    int alone = ERR_GET_LIB(first) == ERR_LIB_USER && ERR_GET_REASON(first) == TEST_REASON
        && ERR_get_error() == 0;
    ERR_clear_error();
    return alone;
}
