/* The HPKE suite, apart so that the known-answer test checks the very one that is used. */
#include <openssl/hpke.h>

static const OSSL_HPKE_SUITE SUITE = {
    OSSL_HPKE_KEM_ID_X25519, OSSL_HPKE_KDF_ID_HKDF_SHA256, OSSL_HPKE_AEAD_ID_AES_GCM_256
};
