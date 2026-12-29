/* One HTTP call through libcurl, over TLS except for a loopback address. */
#include <arpa/inet.h>
#include <malloc.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <curl/curl.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

/* The values the call returns; the Rust side reads the same numbers. */
#define ANSWERED 0
#define UNREACHABLE 1
#define REFUSED_TLS 2
#define TIMED_OUT 3
#define TOO_LARGE 4
#define BAD_INPUT 5
#define BROKEN 6

/* The values of `method`. */
#define METHOD_GET 0
#define METHOD_POST 1
#define METHOD_DELETE 2

/* The Rust side declares the same layout. */
struct exodes_call {
    const char *url;
    const char *const *headers;
    size_t header_count;
    const uint8_t *body; /* NULL: the request has none */
    size_t body_len;
    const uint8_t *ca; /* NULL: the roots of the system */
    size_t ca_len;
    const uint8_t *certificate; /* NULL: no client certificate */
    size_t certificate_len;
    const uint8_t *key;
    size_t key_len;
    uint8_t *answer;
    size_t answer_room;
    size_t answer_len; /* out */
    long timeout_ms;
    long status; /* out */
    int method;
    int loopback_http;
    int too_large; /* out */
};

static pthread_once_t once = PTHREAD_ONCE_INIT;
static int ready;

/*
 * libcurl copies what passes through it, the client key included, and frees the copies as they
 * are. With these functions as its allocator every block is wiped first.
 */
static void wiping_free(void *block) {
    if (!block) return;
    OPENSSL_cleanse(block, malloc_usable_size(block));
    free(block);
}

/* realloc would move a block and leave the old one as it was. */
static void *wiping_realloc(void *block, size_t size) {
    void *moved = malloc(size);
    if (!moved || !block) return moved;
    size_t held = malloc_usable_size(block);
    memcpy(moved, block, held < size ? held : size);
    wiping_free(block);
    return moved;
}

static void initialise(void) {
    /* The process may leave while a call still runs, and the handler that OpenSSL would run at
       exit frees what that call uses. */
    ready = OPENSSL_init_ssl(OPENSSL_INIT_NO_ATEXIT, NULL) == 1 &&
            curl_global_init_mem(CURL_GLOBAL_DEFAULT, malloc, wiping_free, wiping_realloc,
                                 strdup, calloc) == CURLE_OK;
}

int exodes_upstream_init(void) {
    return pthread_once(&once, initialise) == 0 && ready;
}

static int loopback(const char *host) {
    struct in_addr address;
    if (strcasecmp(host, "localhost") == 0 || strcmp(host, "[::1]") == 0) return 1;
    return inet_pton(AF_INET, host, &address) == 1 && (ntohl(address.s_addr) >> 24) == 127;
}

/* The parsed URL if it may be called, and the one protocol it may use. The handle itself goes to
   the transfer, so that what is checked here and what is called cannot be read differently. */
static CURLU *allowed_url(const char *url, int loopback_http, const char **protocol) {
    CURLU *parsed = curl_url();
    char *scheme = NULL;
    char *host = NULL;
    *protocol = NULL;
    if (parsed && curl_url_set(parsed, CURLUPART_URL, url, CURLU_DISALLOW_USER) == CURLUE_OK &&
        curl_url_get(parsed, CURLUPART_SCHEME, &scheme, 0) == CURLUE_OK &&
        curl_url_get(parsed, CURLUPART_HOST, &host, 0) == CURLUE_OK) {
        if (strcmp(scheme, "https") == 0) *protocol = "https";
        else if (strcmp(scheme, "http") == 0 && loopback_http && loopback(host)) *protocol = "http";
    }
    curl_free(scheme);
    curl_free(host);
    if (*protocol) return parsed;
    curl_url_cleanup(parsed);
    return NULL;
}

/*
 * SSLKEYLOGFILE in the environment would have libcurl write the session keys into that file. And
 * OpenSSL is to wipe the plain text that it holds once it is passed on.
 */
static CURLcode adjust_tls(CURL *curl, void *context, void *userdata) {
    (void)curl;
    (void)userdata;
    SSL_CTX_set_keylog_callback(context, NULL);
    SSL_CTX_set_options(context, SSL_OP_CLEANSE_PLAINTEXT);
    return CURLE_OK;
}

static size_t take(char *data, size_t size, size_t count, void *userdata) {
    struct exodes_call *call = userdata;
    size_t len = size * count;
    if (len > call->answer_room - call->answer_len) {
        call->too_large = 1;
        return CURL_WRITEFUNC_ERROR;
    }
    if (len > 0) memcpy(call->answer + call->answer_len, data, len);
    call->answer_len += len;
    return len;
}

static int add_header(struct curl_slist **list, const char *line) {
    struct curl_slist *longer = curl_slist_append(*list, line);
    if (!longer) return 0;
    *list = longer;
    return 1;
}

#define SET(option, value) (curl_easy_setopt(curl, option, value) == CURLE_OK)

static int set_transfer(CURL *curl, struct exodes_call *call, CURLU *url, const char *protocol) {
    return SET(CURLOPT_CURLU, url) && SET(CURLOPT_PROTOCOLS_STR, protocol) &&
           SET(CURLOPT_HTTP_VERSION, (long)CURL_HTTP_VERSION_1_1) &&
           SET(CURLOPT_FOLLOWLOCATION, 0L) &&
           /* The empty string also keeps the variables of the environment out. */
           SET(CURLOPT_PROXY, "") && SET(CURLOPT_NETRC, (long)CURL_NETRC_IGNORED) &&
           SET(CURLOPT_NOSIGNAL, 1L) && SET(CURLOPT_TIMEOUT_MS, call->timeout_ms) &&
           /* Without it the cleanup waits for a name lookup that outlived the time limit. */
           SET(CURLOPT_QUICK_EXIT, 1L) && SET(CURLOPT_WRITEFUNCTION, take) &&
           SET(CURLOPT_WRITEDATA, (void *)call);
}

static int set_tls(CURL *curl, const struct exodes_call *call) {
    int ok = SET(CURLOPT_SSL_VERIFYPEER, 1L) && SET(CURLOPT_SSL_VERIFYHOST, 2L) &&
             SET(CURLOPT_SSLVERSION, (long)CURL_SSLVERSION_TLSv1_2) &&
             SET(CURLOPT_SSL_SESSIONID_CACHE, 0L) && SET(CURLOPT_SSL_CTX_FUNCTION, adjust_tls) &&
             /* With no password set, OpenSSL asks for that of a protected key on the terminal. */
             SET(CURLOPT_KEYPASSWD, "");
    if (ok && call->ca) {
        struct curl_blob ca = {(void *)call->ca, call->ca_len, CURL_BLOB_NOCOPY};
        /* The bundle replaces the default file only: the default directory would still be
           trusted beside it. */
        ok = SET(CURLOPT_CAINFO, NULL) && SET(CURLOPT_CAPATH, NULL) &&
             SET(CURLOPT_CAINFO_BLOB, &ca);
    }
    if (ok && call->certificate) {
        struct curl_blob certificate = {(void *)call->certificate, call->certificate_len,
                                        CURL_BLOB_NOCOPY};
        struct curl_blob key = {(void *)call->key, call->key_len, CURL_BLOB_NOCOPY};
        ok = SET(CURLOPT_SSLCERTTYPE, "PEM") && SET(CURLOPT_SSLCERT_BLOB, &certificate) &&
             SET(CURLOPT_SSLKEYTYPE, "PEM") && SET(CURLOPT_SSLKEY_BLOB, &key);
    }
    return ok;
}

/* The body is not copied by libcurl here: it lives until the call returns. */
static int set_method(CURL *curl, const struct exodes_call *call) {
    const char *body = call->body ? (const char *)call->body : "";
    curl_off_t len = call->body ? (curl_off_t)call->body_len : 0;
    switch (call->method) {
    case METHOD_GET:
        return SET(CURLOPT_HTTPGET, 1L);
    case METHOD_POST:
        return SET(CURLOPT_POSTFIELDSIZE_LARGE, len) && SET(CURLOPT_POSTFIELDS, body);
    case METHOD_DELETE:
        if (call->body &&
            !(SET(CURLOPT_POSTFIELDSIZE_LARGE, len) && SET(CURLOPT_POSTFIELDS, body)))
            return 0;
        return SET(CURLOPT_CUSTOMREQUEST, "DELETE");
    default:
        return 0;
    }
}

static int verdict(CURLcode code, const struct exodes_call *call) {
    switch (code) {
    case CURLE_BAD_FUNCTION_ARGUMENT:
        /* What libcurl 8.18 says for a client key that does not fit its certificate. */
        return call->certificate ? REFUSED_TLS : BROKEN;
    case CURLE_OK:
        return ANSWERED;
    case CURLE_COULDNT_RESOLVE_HOST:
    case CURLE_COULDNT_CONNECT:
        return UNREACHABLE;
    case CURLE_SSL_CONNECT_ERROR:
    case CURLE_PEER_FAILED_VERIFICATION:
    case CURLE_SSL_CERTPROBLEM:
    case CURLE_SSL_CIPHER:
    case CURLE_SSL_CACERT_BADFILE:
    case CURLE_SSL_ISSUER_ERROR:
        return REFUSED_TLS;
    case CURLE_OPERATION_TIMEDOUT:
        return TIMED_OUT;
    default:
        return BROKEN;
    }
}

static int perform(struct exodes_call *call) {
    /* A write to a connection that the peer closed must be an error, not the end of the process. */
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGPIPE);
    if (pthread_sigmask(SIG_BLOCK, &blocked, NULL) != 0) return BROKEN;

    const char *protocol;
    CURLU *url = allowed_url(call->url, call->loopback_http, &protocol);
    if (!url) return BAD_INPUT;

    int result = BROKEN;
    struct curl_slist *headers = NULL;
    CURL *curl = curl_easy_init();
    /* No wait for a `100 Continue` before the body. */
    int ok = curl != NULL && add_header(&headers, "Expect:");
    for (size_t i = 0; ok && i < call->header_count; i++)
        ok = add_header(&headers, call->headers[i]);
    ok = ok && SET(CURLOPT_HTTPHEADER, headers) && set_transfer(curl, call, url, protocol) &&
         set_tls(curl, call) && set_method(curl, call);
    if (ok) {
        CURLcode code = curl_easy_perform(curl);
        result = call->too_large ? TOO_LARGE : verdict(code, call);
        if (result == ANSWERED &&
            curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &call->status) != CURLE_OK)
            result = BROKEN;
    }
    curl_easy_cleanup(curl);
    curl_slist_free_all(headers);
    curl_url_cleanup(url);
    return result;
}

int exodes_upstream_call(struct exodes_call *call) {
    call->answer_len = 0;
    call->status = 0;
    call->too_large = 0;
    if (!exodes_upstream_init()) return BROKEN;
    ERR_set_mark();
    int result = perform(call);
    ERR_pop_to_mark();
    return result;
}
