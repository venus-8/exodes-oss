/* Server TLS 1.3 through OpenSSL on a non-blocking socket, with a limit in milliseconds per call. */
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <time.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

/* The values of `failure`; the Rust side reads the same numbers. */
#define FAILED_SETUP 1
#define FAILED_CERTIFICATE 2
#define FAILED_KEY 3
#define FAILED_MISMATCH 4

/* A key with a password is refused: the default would ask for it on the terminal. */
static int no_password(char *buffer, int size, int writing, void *userdata) {
    (void)buffer;
    (void)size;
    (void)writing;
    (void)userdata;
    return 0;
}

static int configure(SSL_CTX *context) {
    SSL_CTX_set_default_passwd_cb(context, no_password);
    SSL_CTX_set_options(context, SSL_OP_CIPHER_SERVER_PREFERENCE | SSL_OP_NO_TICKET |
                                     SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION |
                                     /* A request holds tokens and secrets: OpenSSL wipes its copy
                                      * of what it decrypted once that is read. */
                                     SSL_OP_CLEANSE_PLAINTEXT);
    SSL_CTX_set_session_cache_mode(context, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_verify(context, SSL_VERIFY_NONE, NULL);
    /* Each `/` ends a tier, and with SSL_OP_CIPHER_SERVER_PREFERENCE the first tier that the
       client supports wins: secp384r1, then the hybrid, then X25519 and secp256r1. That holds also
       at the price of a second round trip when the key share was for a group of a later tier. */
    return SSL_CTX_set_min_proto_version(context, TLS1_3_VERSION) == 1 &&
           SSL_CTX_set_max_proto_version(context, TLS1_3_VERSION) == 1 &&
           SSL_CTX_set1_groups_list(context,
                                    "secp384r1/X25519MLKEM768/X25519:secp256r1") == 1 &&
           SSL_CTX_set_num_tickets(context, 0) == 1 &&
           SSL_CTX_set_max_early_data(context, 0) == 1;
}

/* A configured context without a certificate, or NULL. */
static SSL_CTX *new_context(void) {
    /* The process may leave while a connection thread still runs, and the handler that OpenSSL
       would run at exit frees what that thread uses. */
    if (OPENSSL_init_ssl(OPENSSL_INIT_NO_ATEXIT, NULL) != 1) return NULL;
    SSL_CTX *context = SSL_CTX_new(TLS_server_method());
    if (context && !configure(context)) {
        SSL_CTX_free(context);
        ERR_clear_error();
        return NULL;
    }
    return context;
}

SSL_CTX *exodes_tls_context(const char *certificate, const char *key, int *failure) {
    *failure = FAILED_SETUP;
    SSL_CTX *context = new_context();
    if (!context) return NULL;

    *failure = FAILED_CERTIFICATE;
    if (SSL_CTX_use_certificate_chain_file(context, certificate) != 1) goto failed;

    *failure = FAILED_KEY;
    ERR_clear_error();
    if (SSL_CTX_use_PrivateKey_file(context, key, SSL_FILETYPE_PEM) != 1) {
        unsigned long error = ERR_peek_last_error();
        if (ERR_GET_LIB(error) == ERR_LIB_X509 &&
            (ERR_GET_REASON(error) == X509_R_KEY_VALUES_MISMATCH ||
             ERR_GET_REASON(error) == X509_R_KEY_TYPE_MISMATCH))
            *failure = FAILED_MISMATCH;
        goto failed;
    }
    /* A key of another algorithm than the certificate loads, and fails only here. */
    *failure = FAILED_MISMATCH;
    if (SSL_CTX_check_private_key(context) != 1) goto failed;
    *failure = 0;
    return context;

failed:
    SSL_CTX_free(context);
    ERR_clear_error();
    return NULL;
}

/* Makes `certificate` the self-signed one of `key`: CN=exodes for the loopback names, valid from an
   hour ago, for a client with a slow clock, until ten years from now. */
static int self_sign(X509 *certificate, EVP_PKEY *key) {
    X509_NAME *name = X509_get_subject_name(certificate);
    X509V3_CTX extensions;
    X509V3_set_ctx(&extensions, certificate, certificate, NULL, NULL, 0);
    X509_EXTENSION *names = X509V3_EXT_conf_nid(NULL, &extensions, NID_subject_alt_name,
                                                "DNS:localhost,IP:127.0.0.1,IP:::1");
    BIGNUM *serial = BN_new();
    /* The top bit of the 159 is set: the serial is positive, not zero and at most 20 octets. */
    int done = names != NULL && serial != NULL &&
               BN_rand(serial, 159, BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ANY) == 1 &&
               BN_to_ASN1_INTEGER(serial, X509_get_serialNumber(certificate)) != NULL &&
               X509_set_version(certificate, X509_VERSION_3) == 1 &&
               X509_gmtime_adj(X509_getm_notBefore(certificate), -3600) != NULL &&
               X509_time_adj_ex(X509_getm_notAfter(certificate), 3653, 0, NULL) != NULL &&
               X509_set_pubkey(certificate, key) == 1 &&
               X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                          (const unsigned char *)"exodes", -1, -1, 0) == 1 &&
               X509_set_issuer_name(certificate, name) == 1 &&
               X509_add_ext(certificate, names, -1) == 1 &&
               X509_sign(certificate, key, EVP_sha384()) > 0;
    BN_free(serial);
    X509_EXTENSION_free(names);
    return done;
}

/* A context with a new P-384 key and its self-signed certificate, both in memory only. NULL when
   OpenSSL cannot make them. */
SSL_CTX *exodes_tls_generated_context(void) {
    SSL_CTX *context = new_context();
    if (!context) return NULL;
    EVP_PKEY *key = EVP_EC_gen("P-384");
    X509 *certificate = X509_new();
    int done = key != NULL && certificate != NULL && self_sign(certificate, key) &&
               SSL_CTX_use_certificate(context, certificate) == 1 &&
               SSL_CTX_use_PrivateKey(context, key) == 1 &&
               SSL_CTX_check_private_key(context) == 1;
    /* The context holds references of its own. */
    X509_free(certificate);
    EVP_PKEY_free(key);
    if (!done) {
        SSL_CTX_free(context);
        ERR_clear_error();
        return NULL;
    }
    return context;
}

static int64_t monotonic_millis(void) {
    struct timespec time;
    if (clock_gettime(CLOCK_MONOTONIC, &time) != 0) return -1;
    return (int64_t)time.tv_sec * 1000 + time.tv_nsec / 1000000;
}

/* The clock is cut to whole milliseconds, so one is added: a wait must not end early. */
static int64_t deadline_after(int64_t now, int timeout_ms) {
    return now + timeout_ms + (timeout_ms > 0);
}

/* Returns 1 to retry, -2 at the deadline, -1 for an error of the transport. */
static int wait_for_socket(SSL *tls, int error, int64_t deadline) {
    short events;
    if (error == SSL_ERROR_WANT_READ) events = POLLIN;
    else if (error == SSL_ERROR_WANT_WRITE) events = POLLOUT;
    else return -1;
    struct pollfd socket = {.fd = SSL_get_fd(tls), .events = events};
    for (;;) {
        int64_t now = monotonic_millis();
        if (now < 0) return -1;
        if (now >= deadline) return -2;
        int ready = poll(&socket, 1, (int)(deadline - now));
        if (ready > 0) return 1;
        if (ready == 0) return -2;
        if (errno != EINTR) return -1;
    }
}

/* NULL when the handshake failed; `timed_out` tells whether the deadline ended it. */
SSL *exodes_tls_accept(SSL_CTX *context, int fd, int timeout_ms, int *timed_out) {
    *timed_out = 0;
    /* A write to a socket that the client closed must be an error, not the end of the process. */
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGPIPE);
    if (pthread_sigmask(SIG_BLOCK, &blocked, NULL) != 0) return NULL;

    int64_t now = monotonic_millis();
    if (now < 0) return NULL;
    int64_t deadline = deadline_after(now, timeout_ms);
    SSL *tls = SSL_new(context);
    if (!tls) return NULL;
    if (SSL_set_fd(tls, fd) == 1) {
        for (;;) {
            ERR_clear_error();
            int result = SSL_accept(tls);
            if (result == 1) return tls;
            int ready = wait_for_socket(tls, SSL_get_error(tls, result), deadline);
            if (ready < 0) {
                *timed_out = ready == -2;
                break;
            }
        }
    }
    SSL_free(tls);
    ERR_clear_error();
    return NULL;
}

/* The call is tried before any wait, so that an answer which fits into the socket still goes out
   when no time is left. Returns the bytes moved, 0 at the end of the stream, -2 or -1. */
static int transfer(SSL *tls, void *read_buffer, const void *write_buffer, int length, int timeout_ms) {
    int64_t now = monotonic_millis();
    if (now < 0) return -1;
    int64_t deadline = deadline_after(now, timeout_ms);
    for (;;) {
        ERR_clear_error();
        int result = read_buffer ? SSL_read(tls, read_buffer, length)
                                 : SSL_write(tls, write_buffer, length);
        if (result > 0) return result;
        int error = SSL_get_error(tls, result);
        if (read_buffer && error == SSL_ERROR_ZERO_RETURN) return 0;
        int ready = wait_for_socket(tls, error, deadline);
        if (ready < 0) {
            ERR_clear_error();
            return ready;
        }
    }
}

int exodes_tls_read(SSL *tls, void *buffer, int length, int timeout_ms) {
    return transfer(tls, buffer, NULL, length, timeout_ms);
}

int exodes_tls_write(SSL *tls, const void *buffer, int length, int timeout_ms) {
    return transfer(tls, NULL, buffer, length, timeout_ms);
}

/* Sends close_notify if the socket takes it at once; the answer of the client is not awaited. */
void exodes_tls_shutdown(SSL *tls) {
    ERR_clear_error();
    SSL_shutdown(tls);
    ERR_clear_error();
}
