/*
 * RS256 with a private key given as PEM. Every function leaves the thread's error queue as it
 * found it.
 */
#include <stddef.h>
#include <stdint.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

/* The values the functions return; the Rust side reads the same numbers. */
#define DONE 0
#define UNREADABLE 1
#define NOT_RSA 2
#define KEY_SIZE 3
#define FAILED 4

#define LEAST_BITS 2048
/* The Rust side gives room for the signature of a key of this size. */
#define MOST_BITS 16384

/* A key with a password is refused: the default would ask for it on the terminal. */
static int no_password(char *buffer, int size, int writing, void *userdata) {
    (void)buffer;
    (void)size;
    (void)writing;
    (void)userdata;
    return -1;
}

/* `*key` is set only with DONE, and the caller frees it. */
static int load(const uint8_t *pem, size_t len, EVP_PKEY **key) {
    *key = NULL;
    if (len == 0 || len > INT32_MAX) return UNREADABLE;
    BIO *bio = BIO_new_mem_buf(pem, (int)len);
    if (!bio) return FAILED;
    EVP_PKEY *read = PEM_read_bio_PrivateKey(bio, NULL, no_password, NULL);
    BIO_free(bio);
    if (!read) return UNREADABLE;
    int result = DONE;
    if (!EVP_PKEY_is_a(read, "RSA")) result = NOT_RSA;
    else if (EVP_PKEY_get_bits(read) < LEAST_BITS || EVP_PKEY_get_bits(read) > MOST_BITS)
        result = KEY_SIZE;
    if (result == DONE) *key = read;
    else EVP_PKEY_free(read);
    return result;
}

int exodes_jwt_check_key(const uint8_t *pem, size_t len) {
    ERR_set_mark();
    EVP_PKEY *key;
    int result = load(pem, len, &key);
    EVP_PKEY_free(key);
    ERR_pop_to_mark();
    return result;
}

/* `*signature_len` holds the room in `signature` and receives the length. */
int exodes_jwt_sign(const uint8_t *pem, size_t len, const uint8_t *data, size_t data_len,
                    uint8_t *signature, size_t *signature_len) {
    ERR_set_mark();
    EVP_PKEY *key;
    int result = load(pem, len, &key);
    if (result == DONE) {
        EVP_MD_CTX *context = EVP_MD_CTX_new();
        EVP_PKEY_CTX *options = NULL; /* owned by `context` */
        if (!context ||
            EVP_DigestSignInit_ex(context, &options, "SHA256", NULL, NULL, key, NULL) != 1 ||
            EVP_PKEY_CTX_set_rsa_padding(options, RSA_PKCS1_PADDING) != 1 ||
            EVP_DigestSign(context, signature, signature_len, data, data_len) != 1)
            result = FAILED;
        EVP_MD_CTX_free(context);
    }
    EVP_PKEY_free(key);
    ERR_pop_to_mark();
    return result;
}
