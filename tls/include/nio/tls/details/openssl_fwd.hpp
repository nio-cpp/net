#pragma once

// The OpenSSL types of the public headers, declared as <openssl/types.h> does, so that the headers do not include OpenSSL

typedef struct bio_st BIO;
typedef struct ssl_st SSL;
typedef struct ssl_ctx_st SSL_CTX;
typedef struct x509_store_st X509_STORE;
