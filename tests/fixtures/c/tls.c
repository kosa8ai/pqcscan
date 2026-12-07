#include <openssl/evp.h>
EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
EVP_PKEY_CTX *x = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
DH *dh = NULL; int r = DH_generate_parameters_ex(dh, 2048, 2, NULL);
