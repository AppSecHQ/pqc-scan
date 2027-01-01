/* Not read by Bearer or CBOMkit. The name search reads it and finds MD5, ECDH and the P-256 curve, which the
   other languages use too, and Triple DES and Ed448, which nothing else in this tree uses.
   RC4 is named only in this comment and in a macro that switches it off, so it is not reported. */
#include <openssl/ec.h>
#include <openssl/ecdh.h>
#include <openssl/evp.h>
#include <openssl/md5.h>

#define NO_RC4

int legacy_digest(const unsigned char *data, size_t len, unsigned char *out) {
    return MD5(data, len, out) != NULL;
}

int agree(unsigned char *secret, size_t len, const EC_POINT *peer) {
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    return ECDH_compute_key(secret, len, peer, key, NULL);
}

const EVP_CIPHER *legacy_cipher(void) {
    return EVP_des_ede3_cbc();
}

EVP_PKEY_CTX *signing_context(void) {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_ED448, NULL);
}
