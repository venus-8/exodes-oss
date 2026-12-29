/*
 * The OpenSSL calls of the envelope. Every function returns 1 on success and 0 on any failure, and
 * leaves no secret behind in memory it allocated. Lengths are checked by the caller.
 *
 * Wrap: HPKE (RFC 9180) base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM.
 * Body: AES-256-GCM.
 */
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hpke.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <stddef.h>
#include <stdint.h>

#include "suite.h"

#define KEY 32
#define TAG 16

/*
 * The thread's error queue is shared with the caller, and SSL_get_error reads it. Every function
 * that calls OpenSSL marks it on entry and leaves through done(), which drops what it added.
 */
static int done(int ok) {
    ERR_pop_to_mark();
    return ok;
}

int exodes_random(uint8_t *out, size_t len) {
    ERR_set_mark();
    return done(RAND_priv_bytes_ex(NULL, out, len, 256) == 1);
}

void exodes_wipe(uint8_t *data, size_t len) {
    OPENSSL_cleanse(data, len);
}

/* In the secure heap or NULL: with no such heap OPENSSL_secure_zalloc would hand out ordinary memory. */
uint8_t *exodes_secure_zalloc(size_t len) {
    if (!CRYPTO_secure_malloc_initialized()) return NULL;
    return OPENSSL_secure_zalloc(len);
}

void exodes_secure_clear_free(uint8_t *data, size_t len) {
    OPENSSL_secure_clear_free(data, len);
}

int exodes_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    ERR_set_mark();
    return done(EVP_Digest(data, len, out, NULL, EVP_sha256(), NULL) == 1);
}

int exodes_public_key(const uint8_t private_key[KEY], uint8_t public_key[KEY]) {
    ERR_set_mark();
    size_t len = KEY;
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key_ex(NULL, "X25519", NULL, private_key, KEY);
    int ok = key != NULL && EVP_PKEY_get_raw_public_key(key, public_key, &len) == 1 && len == KEY;
    EVP_PKEY_free(key);
    return done(ok);
}

int exodes_keygen(uint8_t private_key[KEY], uint8_t public_key[KEY]) {
    ERR_set_mark();
    size_t public_len = KEY, private_len = KEY;
    EVP_PKEY *key = NULL;
    int ok = OSSL_HPKE_keygen(SUITE, public_key, &public_len, &key, NULL, 0, NULL, NULL) == 1
        && public_len == KEY
        && EVP_PKEY_get_raw_private_key(key, private_key, &private_len) == 1
        && private_len == KEY;
    EVP_PKEY_free(key);
    return done(ok);
}

int exodes_wrap(const uint8_t public_key[KEY], const uint8_t *info, size_t info_len,
                const uint8_t *aad, size_t aad_len, const uint8_t data_key[KEY],
                uint8_t encapsulated[KEY], uint8_t encrypted[KEY + TAG]) {
    ERR_set_mark();
    size_t encapsulated_len = KEY, encrypted_len = KEY + TAG;
    OSSL_HPKE_CTX *ctx = OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, SUITE, OSSL_HPKE_ROLE_SENDER, NULL, NULL);
    int ok = ctx != NULL
        && OSSL_HPKE_encap(ctx, encapsulated, &encapsulated_len, public_key, KEY, info, info_len) == 1
        && encapsulated_len == KEY
        && OSSL_HPKE_seal(ctx, encrypted, &encrypted_len, aad, aad_len, data_key, KEY) == 1
        && encrypted_len == KEY + TAG;
    OSSL_HPKE_CTX_free(ctx);
    return done(ok);
}

int exodes_unwrap(const uint8_t private_key[KEY], const uint8_t encapsulated[KEY],
                  const uint8_t *info, size_t info_len, const uint8_t *aad, size_t aad_len,
                  const uint8_t encrypted[KEY + TAG], uint8_t data_key[KEY]) {
    ERR_set_mark();
    size_t len = KEY;
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key_ex(NULL, "X25519", NULL, private_key, KEY);
    OSSL_HPKE_CTX *ctx = OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, SUITE, OSSL_HPKE_ROLE_RECEIVER, NULL, NULL);
    int ok = key != NULL && ctx != NULL
        && OSSL_HPKE_decap(ctx, encapsulated, KEY, key, info, info_len) == 1
        && OSSL_HPKE_open(ctx, data_key, &len, aad, aad_len, encrypted, KEY + TAG) == 1
        && len == KEY;
    OSSL_HPKE_CTX_free(ctx);
    EVP_PKEY_free(key);
    if (!ok) OPENSSL_cleanse(data_key, KEY);
    return done(ok);
}

/* out holds len + TAG bytes: the ciphertext, then the tag. */
int exodes_seal_body(const uint8_t key[KEY], const uint8_t nonce[12], const uint8_t *aad, int aad_len,
                     const uint8_t *plain, int len, uint8_t *out) {
    ERR_set_mark();
    int n = 0, tail = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int ok = ctx != NULL
        && EVP_EncryptInit_ex2(ctx, EVP_aes_256_gcm(), key, nonce, NULL) == 1
        && EVP_EncryptUpdate(ctx, NULL, &n, aad, aad_len) == 1
        && (len == 0 || (EVP_EncryptUpdate(ctx, out, &n, plain, len) == 1 && n == len))
        && EVP_EncryptFinal_ex(ctx, out + len, &tail) == 1 && tail == 0
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, TAG, out + len) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return done(ok);
}

/* in holds len + TAG bytes, out holds len. Nothing of a value that fails the tag stays in out. */
int exodes_open_body(const uint8_t key[KEY], const uint8_t nonce[12], const uint8_t *aad, int aad_len,
                     const uint8_t *in, int len, uint8_t *out) {
    ERR_set_mark();
    int n = 0, tail = 0;
    uint8_t end[TAG];
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int ok = ctx != NULL
        && EVP_DecryptInit_ex2(ctx, EVP_aes_256_gcm(), key, nonce, NULL) == 1
        && EVP_DecryptUpdate(ctx, NULL, &n, aad, aad_len) == 1
        && (len == 0 || (EVP_DecryptUpdate(ctx, out, &n, in, len) == 1 && n == len))
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, TAG, (void *)(in + len)) == 1
        && EVP_DecryptFinal_ex(ctx, end, &tail) == 1 && tail == 0;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok && len > 0) OPENSSL_cleanse(out, (size_t)len);
    return done(ok);
}
