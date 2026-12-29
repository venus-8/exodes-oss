/* For tests only: a self-signed certificate made at test time, and a TLS client. */
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static int write_files(X509 *certificate, EVP_PKEY *key, const char *certificate_path, const char *key_path) {
    FILE *file = fopen(certificate_path, "w");
    if (!file) return 0;
    int written = PEM_write_X509(file, certificate) == 1;
    if (fclose(file) != 0 || !written) return 0;
    file = fopen(key_path, "w");
    if (!file) return 0;
    written = PEM_write_PrivateKey(file, key, NULL, NULL, 0, NULL, NULL) == 1;
    return fclose(file) == 0 && written;
}

/* Returns 1 when both files are written. */
int exodes_test_certificate(const char *certificate_path, const char *key_path) {
    int done = 0;
    EVP_PKEY *key = EVP_EC_gen("P-256");
    X509 *certificate = X509_new();
    if (key && certificate) {
        X509_NAME *name = X509_get_subject_name(certificate);
        done = X509_set_version(certificate, X509_VERSION_3) == 1 &&
               ASN1_INTEGER_set(X509_get_serialNumber(certificate), 1) == 1 &&
               X509_gmtime_adj(X509_getm_notBefore(certificate), -60) != NULL &&
               X509_gmtime_adj(X509_getm_notAfter(certificate), 3600) != NULL &&
               X509_set_pubkey(certificate, key) == 1 &&
               X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                          (const unsigned char *)"localhost", -1, -1, 0) == 1 &&
               X509_set_issuer_name(certificate, name) == 1 &&
               X509_sign(certificate, key, EVP_sha256()) > 0 &&
               write_files(certificate, key, certificate_path, key_path);
    }
    X509_free(certificate);
    EVP_PKEY_free(key);
    return done;
}

static int extend(X509 *certificate, X509 *issuer, int nid, const char *value) {
    X509V3_CTX context;
    X509V3_set_ctx(&context, issuer, certificate, NULL, NULL, 0);
    X509_EXTENSION *extension = X509V3_EXT_conf_nid(NULL, &context, nid, value);
    int done = extension != NULL && X509_add_ext(certificate, extension, -1) == 1;
    X509_EXTENSION_free(extension);
    return done;
}

static int set_name(X509 *certificate, const char *name) {
    return X509_NAME_add_entry_by_txt(X509_get_subject_name(certificate), "CN", MBSTRING_ASC,
                                      (const unsigned char *)name, -1, -1, 0) == 1;
}

static X509 *unsigned_certificate(EVP_PKEY *key, const char *name, long serial) {
    X509 *certificate = X509_new();
    if (certificate && X509_set_version(certificate, X509_VERSION_3) == 1 &&
        ASN1_INTEGER_set(X509_get_serialNumber(certificate), serial) == 1 &&
        X509_gmtime_adj(X509_getm_notBefore(certificate), -60) != NULL &&
        X509_gmtime_adj(X509_getm_notAfter(certificate), 3600) != NULL &&
        X509_set_pubkey(certificate, key) == 1 && set_name(certificate, name))
        return certificate;
    X509_free(certificate);
    return NULL;
}

/* A certificate authority of its own. Returns 1 when both files are written. */
int exodes_test_authority(const char *name, const char *certificate_path, const char *key_path) {
    EVP_PKEY *key = EVP_EC_gen("P-256");
    X509 *certificate = key ? unsigned_certificate(key, name, 1) : NULL;
    int done = certificate != NULL &&
               X509_set_issuer_name(certificate, X509_get_subject_name(certificate)) == 1 &&
               extend(certificate, certificate, NID_basic_constraints, "critical,CA:TRUE") &&
               extend(certificate, certificate, NID_key_usage, "critical,keyCertSign") &&
               extend(certificate, certificate, NID_subject_key_identifier, "hash") &&
               X509_sign(certificate, key, EVP_sha256()) > 0 &&
               write_files(certificate, key, certificate_path, key_path);
    X509_free(certificate);
    EVP_PKEY_free(key);
    return done;
}

/*
 * A certificate of the authority in the two files, for a server or a client, with the names of
 * `alternative` in the form of OpenSSL, such as "DNS:localhost,IP:::1". Returns 1 when both files
 * are written.
 */
int exodes_test_issue(const char *authority_path, const char *authority_key_path, const char *name,
                      const char *alternative, const char *certificate_path, const char *key_path) {
    FILE *file = fopen(authority_path, "r");
    X509 *authority = file ? PEM_read_X509(file, NULL, NULL, NULL) : NULL;
    if (file) fclose(file);
    file = fopen(authority_key_path, "r");
    EVP_PKEY *authority_key = file ? PEM_read_PrivateKey(file, NULL, NULL, NULL) : NULL;
    if (file) fclose(file);

    EVP_PKEY *key = EVP_EC_gen("P-256");
    X509 *certificate = key ? unsigned_certificate(key, name, 2) : NULL;
    int done = authority != NULL && authority_key != NULL && certificate != NULL &&
               X509_set_issuer_name(certificate, X509_get_subject_name(authority)) == 1 &&
               extend(certificate, authority, NID_basic_constraints, "critical,CA:FALSE") &&
               extend(certificate, authority, NID_ext_key_usage, "serverAuth,clientAuth") &&
               extend(certificate, authority, NID_subject_alt_name, alternative) &&
               extend(certificate, authority, NID_authority_key_identifier, "keyid") &&
               X509_sign(certificate, authority_key, EVP_sha256()) > 0 &&
               write_files(certificate, key, certificate_path, key_path);
    X509_free(certificate);
    EVP_PKEY_free(key);
    EVP_PKEY_free(authority_key);
    X509_free(authority);
    ERR_clear_error();
    return done;
}

/* A blocking handshake on `fd` with one protocol version and these groups. NULL when it fails.
   The certificate is not verified. */
SSL *exodes_test_connect(int fd, int version, const char *groups) {
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &blocked, NULL);

    SSL_CTX *context = SSL_CTX_new(TLS_client_method());
    if (!context) return NULL;
    SSL *tls = NULL;
    if (SSL_CTX_set_min_proto_version(context, version) == 1 &&
        SSL_CTX_set_max_proto_version(context, version) == 1 &&
        SSL_CTX_set1_groups_list(context, groups) == 1)
        tls = SSL_new(context);
    SSL_CTX_free(context);
    if (tls && (SSL_set_fd(tls, fd) != 1 || SSL_connect(tls) != 1)) {
        SSL_free(tls);
        tls = NULL;
    }
    ERR_clear_error();
    return tls;
}

/* The bytes read, 0 after close_notify, -1 otherwise. */
int exodes_test_read(SSL *tls, void *buffer, int length) {
    ERR_clear_error();
    int result = SSL_read(tls, buffer, length);
    if (result > 0) return result;
    return SSL_get_error(tls, result) == SSL_ERROR_ZERO_RETURN ? 0 : -1;
}

int exodes_test_write(SSL *tls, const void *buffer, int length) {
    ERR_clear_error();
    int result = SSL_write(tls, buffer, length);
    return result > 0 ? result : -1;
}

const char *exodes_test_group(SSL *tls) {
    return SSL_get0_group_name(tls);
}

int exodes_test_has_ticket(SSL *tls) {
    SSL_SESSION *session = SSL_get_session(tls);
    return session != NULL && SSL_SESSION_has_ticket(session);
}

void exodes_test_free(SSL *tls) {
    SSL_free(tls);
}

/*
 * The server's end of a blocking handshake on `fd`, with the certificate and the key of these
 * files. With `authority`, the client has to show a certificate of it. NULL when it fails.
 */
SSL *exodes_test_accept(int fd, const char *certificate, const char *key, const char *authority) {
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &blocked, NULL);

    SSL_CTX *context = SSL_CTX_new(TLS_server_method());
    SSL *tls = NULL;
    if (context && SSL_CTX_use_certificate_chain_file(context, certificate) == 1 &&
        SSL_CTX_use_PrivateKey_file(context, key, SSL_FILETYPE_PEM) == 1 &&
        (!authority || SSL_CTX_load_verify_file(context, authority) == 1)) {
        if (authority)
            SSL_CTX_set_verify(context, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        tls = SSL_new(context);
    }
    SSL_CTX_free(context);
    if (tls && (SSL_set_fd(tls, fd) != 1 || SSL_accept(tls) != 1)) {
        SSL_free(tls);
        tls = NULL;
    }
    ERR_clear_error();
    return tls;
}

/* The common name of the certificate that the peer showed: its length, 0 when it showed none. */
int exodes_test_peer_name(SSL *tls, char *name, int size) {
    X509 *peer = SSL_get1_peer_certificate(tls);
    int length = peer ? X509_NAME_get_text_by_NID(X509_get_subject_name(peer), NID_commonName,
                                                  name, size)
                      : 0;
    X509_free(peer);
    return length > 0 ? length : 0;
}

/* The curve of the key of that certificate, such as "secp384r1": its length, 0 when there is no
   certificate, its key is not on a named curve or the name does not fit. */
int exodes_test_peer_curve(SSL *tls, char *name, int size) {
    X509 *peer = SSL_get1_peer_certificate(tls);
    EVP_PKEY *key = peer ? X509_get0_pubkey(peer) : NULL;
    size_t length = 0;
    if (!key || EVP_PKEY_get_utf8_string_param(key, OSSL_PKEY_PARAM_GROUP_NAME, name, (size_t)size,
                                               &length) != 1)
        length = 0;
    X509_free(peer);
    ERR_clear_error();
    return (int)length;
}

/* The public key of that certificate in DER: its length, 0 when there is none or it does not fit. */
int exodes_test_peer_key(SSL *tls, unsigned char *der, int size) {
    X509 *peer = SSL_get1_peer_certificate(tls);
    EVP_PKEY *key = peer ? X509_get0_pubkey(peer) : NULL;
    int length = key ? i2d_PUBKEY(key, NULL) : 0;
    if (length > 0 && length <= size) {
        unsigned char *end = der;
        length = i2d_PUBKEY(key, &end);
    } else {
        length = 0;
    }
    X509_free(peer);
    return length > 0 ? length : 0;
}
