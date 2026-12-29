/*
 * For the tests of this package only: keys made at test time, the check of a signature, a TLS
 * server that asks for a client certificate, and a stand-in for the system's certificate directory.
 */
#define _GNU_SOURCE /* RTLD_NEXT */
#include <dlfcn.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

/* No test can put a certificate into the system's directory, so an authority of the test stands for
   what that directory holds. */
static const char *system_authority;

void exodes_test_system_directory_holds(const char *authority) {
    system_authority = authority;
}

/* libcurl loads a directory of authorities through this call of libcrypto, and the definition in the
   test program is the one that is met. */
int X509_STORE_load_path(X509_STORE *store, const char *path) {
    if (system_authority) return X509_STORE_load_file(store, system_authority);
    int (*real)(X509_STORE *, const char *) = dlsym(RTLD_NEXT, "X509_STORE_load_path");
    return real ? real(store, path) : 0;
}

/* The bytes of `bio` into `out`; -1 when they do not fit. */
static int drain(BIO *bio, char *out, size_t room) {
    char *data = NULL;
    long len = BIO_get_mem_data(bio, &data);
    if (len <= 0 || (size_t)len > room) return -1;
    memcpy(out, data, (size_t)len);
    return (int)len;
}

/*
 * A new private key as PEM: RSA of `bits` bits, or EC P-256 when `bits` is 0. PKCS#1 when
 * `traditional`, else PKCS#8; protected when `password` is not NULL. `*public_len` receives the
 * length of the public key, PEM. Returns the length of the private key, -1 on failure.
 */
int exodes_test_key(int bits, int traditional, const char *password, char *private_out,
                    size_t private_room, char *public_out, size_t public_room, int *public_len) {
    EVP_PKEY *key = bits ? EVP_RSA_gen((unsigned int)bits) : EVP_EC_gen("P-256");
    BIO *private_bio = BIO_new(BIO_s_mem());
    BIO *public_bio = BIO_new(BIO_s_mem());
    int result = -1;
    if (key && private_bio && public_bio) {
        const EVP_CIPHER *cipher = password ? EVP_aes_256_cbc() : NULL;
        const unsigned char *secret = (const unsigned char *)password;
        int secret_len = password ? (int)strlen(password) : 0;
        int written =
            traditional
                ? PEM_write_bio_PrivateKey_traditional(private_bio, key, cipher, secret,
                                                       secret_len, NULL, NULL)
                : PEM_write_bio_PKCS8PrivateKey(private_bio, key, cipher, password, secret_len,
                                                NULL, NULL);
        if (written == 1 && PEM_write_bio_PUBKEY(public_bio, key) == 1) {
            *public_len = drain(public_bio, public_out, public_room);
            if (*public_len > 0) result = drain(private_bio, private_out, private_room);
        }
    }
    BIO_free(public_bio);
    BIO_free(private_bio);
    EVP_PKEY_free(key);
    return result;
}

/* 1 if `signature` is the RS256 signature of `data` under the public key. */
int exodes_test_verify(const char *public_pem, size_t public_len, const uint8_t *data,
                       size_t data_len, const uint8_t *signature, size_t signature_len) {
    BIO *bio = BIO_new_mem_buf(public_pem, (int)public_len);
    EVP_PKEY *key = bio ? PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL) : NULL;
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    int ok = key && context &&
             EVP_DigestVerifyInit_ex(context, NULL, "SHA256", NULL, NULL, key, NULL) == 1 &&
             EVP_DigestVerify(context, signature, signature_len, data, data_len) == 1;
    EVP_MD_CTX_free(context);
    EVP_PKEY_free(key);
    BIO_free(bio);
    ERR_clear_error();
    return ok;
}

/*
 * Takes one connection of `listener` and requires a client certificate issued by `authority`.
 * Answers the request with the common name of that certificate as the body. Returns 1 when the
 * certificate was accepted and the answer sent.
 */
int exodes_test_client_certificate_server(int listener, const char *certificate, const char *key,
                                          const char *authority) {
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &blocked, NULL);

    int socket = accept(listener, NULL, NULL);
    if (socket < 0) return 0;
    struct timeval patience = {.tv_sec = 20};
    setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &patience, sizeof patience);
    setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, &patience, sizeof patience);

    int done = 0;
    SSL *tls = NULL;
    SSL_CTX *context = SSL_CTX_new(TLS_server_method());
    if (context && SSL_CTX_use_certificate_chain_file(context, certificate) == 1 &&
        SSL_CTX_use_PrivateKey_file(context, key, SSL_FILETYPE_PEM) == 1 &&
        SSL_CTX_load_verify_file(context, authority) == 1) {
        SSL_CTX_set_verify(context, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        tls = SSL_new(context);
    }
    if (tls && SSL_set_fd(tls, socket) == 1 && SSL_accept(tls) == 1) {
        char request[4096];
        X509 *peer = SSL_get1_peer_certificate(tls);
        char name[128] = {0};
        if (peer && SSL_read(tls, request, sizeof request) > 0 &&
            X509_NAME_get_text_by_NID(X509_get_subject_name(peer), NID_commonName, name,
                                      sizeof name) > 0) {
            char answer[256];
            int len = snprintf(answer, sizeof answer,
                               "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n"
                               "Connection: close\r\n\r\n%s",
                               strlen(name), name);
            done = SSL_write(tls, answer, len) == len;
        }
        X509_free(peer);
        SSL_shutdown(tls);
    }
    SSL_free(tls);
    SSL_CTX_free(context);
    ERR_clear_error();
    close(socket);
    return done;
}

#define TEST_REASON 425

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
