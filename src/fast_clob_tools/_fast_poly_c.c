#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <secp256k1.h>
#include <secp256k1_recovery.h>

typedef struct {
    PyObject_HEAD
    secp256k1_context *ctx;
    unsigned char seckey[32];
    unsigned char domain_separator[32];
    unsigned char maker[20];
    unsigned char signer[20];
    uint64_t chain_id;
    uint8_t signature_type;
} FastPolySigner;

static uint64_t rol64(uint64_t x, unsigned int n) {
    return (x << n) | (x >> (64 - n));
}

static uint64_t load64_le(const unsigned char *x) {
    uint64_t r = 0;
    for (int i = 0; i < 8; ++i) {
        r |= ((uint64_t)x[i]) << (8 * i);
    }
    return r;
}

static void store64_le(unsigned char *out, uint64_t x) {
    for (int i = 0; i < 8; ++i) {
        out[i] = (unsigned char)(x >> (8 * i));
    }
}

static void keccakf(uint64_t st[25]) {
    static const uint64_t rc[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
        0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
        0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
        0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
        0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
        0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
        0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
    };
    static const unsigned int rotc[24] = {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    };
    static const unsigned int piln[24] = {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    };

    for (int round = 0; round < 24; ++round) {
        uint64_t c[5], d[5], t;
        for (int x = 0; x < 5; ++x) {
            c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        }
        for (int x = 0; x < 5; ++x) {
            d[x] = c[(x + 4) % 5] ^ rol64(c[(x + 1) % 5], 1);
        }
        for (int x = 0; x < 5; ++x) {
            for (int y = 0; y < 5; ++y) {
                st[x + 5 * y] ^= d[x];
            }
        }

        t = st[1];
        for (int i = 0; i < 24; ++i) {
            int j = (int)piln[i];
            uint64_t tmp = st[j];
            st[j] = rol64(t, rotc[i]);
            t = tmp;
        }

        for (int y = 0; y < 5; ++y) {
            uint64_t b[5];
            for (int x = 0; x < 5; ++x) {
                b[x] = st[x + 5 * y];
            }
            for (int x = 0; x < 5; ++x) {
                st[x + 5 * y] = b[x] ^ ((~b[(x + 1) % 5]) & b[(x + 2) % 5]);
            }
        }
        st[0] ^= rc[round];
    }
}

static void keccak256(const unsigned char *in, size_t inlen, unsigned char out[32]) {
    uint64_t st[25] = {0};
    unsigned char block[136];

    while (inlen >= 136) {
        for (int i = 0; i < 17; ++i) {
            st[i] ^= load64_le(in + 8 * i);
        }
        keccakf(st);
        in += 136;
        inlen -= 136;
    }

    memset(block, 0, sizeof(block));
    memcpy(block, in, inlen);
    block[inlen] ^= 0x01;      /* Keccak padding, not SHA3 padding. */
    block[135] ^= 0x80;
    for (int i = 0; i < 17; ++i) {
        st[i] ^= load64_le(block + 8 * i);
    }
    keccakf(st);
    for (int i = 0; i < 4; ++i) {
        store64_le(out + 8 * i, st[i]);
    }
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex_fixed(const char *s, size_t expected_len, unsigned char *out) {
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
    }
    if (strlen(s) != expected_len * 2) {
        return 0;
    }
    for (size_t i = 0; i < expected_len; ++i) {
        int hi = hex_nibble(s[2 * i]);
        int lo = hex_nibble(s[2 * i + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return 1;
}

static void put_u64_word(unsigned char *out, uint64_t v) {
    memset(out, 0, 32);
    for (int i = 0; i < 8; ++i) {
        out[31 - i] = (unsigned char)(v >> (8 * i));
    }
}

static void put_bytes32(unsigned char *out, const unsigned char in[32]) {
    memcpy(out, in, 32);
}

static void put_address_word(unsigned char *out, const unsigned char addr[20]) {
    memset(out, 0, 12);
    memcpy(out + 12, addr, 20);
}

static PyObject *py_u64_string(uint64_t v) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)v);
    return PyUnicode_FromString(buf);
}

static PyObject *py_0x_hex(const unsigned char *data, size_t len) {
    static const char hex[] = "0123456789abcdef";
    PyObject *obj = PyUnicode_New((Py_ssize_t)(2 + len * 2), 127);
    if (obj == NULL) return NULL;
    void *raw = PyUnicode_DATA(obj);
    int kind = PyUnicode_KIND(obj);
    PyUnicode_WRITE(kind, raw, 0, '0');
    PyUnicode_WRITE(kind, raw, 1, 'x');
    for (size_t i = 0; i < len; ++i) {
        PyUnicode_WRITE(kind, raw, 2 + i * 2, hex[data[i] >> 4]);
        PyUnicode_WRITE(kind, raw, 3 + i * 2, hex[data[i] & 0x0f]);
    }
    return obj;
}

static uint64_t now_ms(void) {
    struct timespec ts;
    timespec_get(&ts, TIME_UTC);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

static uint64_t next_salt(void) {
    static uint64_t counter = 0;
    uint64_t x = now_ms() ^ (++counter * 0x9e3779b97f4a7c15ULL);
    x ^= (uint64_t)(uintptr_t)&counter;
    return x == 0 ? 1 : x;
}

static int parse_side(PyObject *obj, int *side) {
    if (PyLong_Check(obj)) {
        long v = PyLong_AsLong(obj);
        if (PyErr_Occurred()) return 0;
        if (v == 0 || v == 1) {
            *side = (int)v;
            return 1;
        }
        return 0;
    }
    if (PyUnicode_Check(obj)) {
        const char *s = PyUnicode_AsUTF8(obj);
        if (s == NULL) return 0;
        if (strcmp(s, "BUY") == 0) {
            *side = 0;
            return 1;
        }
        if (strcmp(s, "SELL") == 0) {
            *side = 1;
            return 1;
        }
    }
    return 0;
}

static int tick_config(const char *tick_size, int *price_decimals, int *amount_decimals) {
    if (strcmp(tick_size, "0.1") == 0) {
        *price_decimals = 1;
        *amount_decimals = 3;
        return 1;
    }
    if (strcmp(tick_size, "0.01") == 0) {
        *price_decimals = 2;
        *amount_decimals = 4;
        return 1;
    }
    if (strcmp(tick_size, "0.001") == 0) {
        *price_decimals = 3;
        *amount_decimals = 5;
        return 1;
    }
    if (strcmp(tick_size, "0.0001") == 0) {
        *price_decimals = 4;
        *amount_decimals = 6;
        return 1;
    }
    return 0;
}

static double pow10_i(int n) {
    static const double pows[] = {
        1.0, 10.0, 100.0, 1000.0, 10000.0, 100000.0, 1000000.0,
        10000000.0, 100000000.0, 1000000000.0, 10000000000.0
    };
    if (n >= 0 && n < (int)(sizeof(pows) / sizeof(pows[0]))) return pows[n];
    return pow(10.0, (double)n);
}

static double round_normal_d(double x, int decimals) {
    double scale = pow10_i(decimals);
    return nearbyint(x * scale) / scale;
}

static double round_down_d(double x, int decimals) {
    double scale = pow10_i(decimals);
    return floor(x * scale) / scale;
}

static double round_up_d(double x, int decimals) {
    double scale = pow10_i(decimals);
    return ceil(x * scale) / scale;
}

static int has_more_decimals(double x, int decimals) {
    double scale = pow10_i(decimals);
    double y = x * scale;
    return fabs(y - nearbyint(y)) > 1e-9;
}

static void adjust_amount(double *x, int amount_decimals) {
    if (has_more_decimals(*x, amount_decimals)) {
        *x = round_up_d(*x, amount_decimals + 4);
        if (has_more_decimals(*x, amount_decimals)) {
            *x = round_down_d(*x, amount_decimals);
        }
    }
}

static uint64_t to_token_decimals_d(double x) {
    double f = x * 1000000.0;
    if (has_more_decimals(f, 0)) {
        f = nearbyint(f);
    }
    if (f < 0.0) return 0;
    return (uint64_t)f;
}

static int decimal_to_u256_word(const char *s, unsigned char out[32]) {
    memset(out, 0, 32);
    if (*s == '\0') return 0;
    for (; *s; ++s) {
        if (*s < '0' || *s > '9') return 0;
        unsigned int carry = (unsigned int)(*s - '0');
        for (int i = 31; i >= 0; --i) {
            unsigned int v = (unsigned int)out[i] * 10u + carry;
            out[i] = (unsigned char)(v & 0xffu);
            carry = v >> 8;
        }
        if (carry != 0) return 0;
    }
    return 1;
}

static int py_u256_to_word(PyObject *obj, unsigned char out[32]) {
    if (PyBytes_Check(obj) && PyBytes_GET_SIZE(obj) == 32) {
        memcpy(out, PyBytes_AS_STRING(obj), 32);
        return 1;
    }
    PyObject *str = PyObject_Str(obj);
    if (str == NULL) return 0;
    const char *s = PyUnicode_AsUTF8(str);
    int ok = s != NULL && decimal_to_u256_word(s, out);
    Py_DECREF(str);
    return ok;
}

static int py_bytes32_to_raw(PyObject *obj, unsigned char out[32]) {
    if (PyBytes_Check(obj) && PyBytes_GET_SIZE(obj) == 32) {
        memcpy(out, PyBytes_AS_STRING(obj), 32);
        return 1;
    }
    if (PyUnicode_Check(obj)) {
        const char *s = PyUnicode_AsUTF8(obj);
        return s != NULL && parse_hex_fixed(s, 32, out);
    }
    return 0;
}

static int py_bytes32_to_raw_and_string(PyObject *obj, unsigned char out[32], PyObject **str_out) {
    static const char zero[] = "0x0000000000000000000000000000000000000000000000000000000000000000";
    if (obj == NULL || obj == Py_None) {
        memset(out, 0, 32);
        *str_out = PyUnicode_FromString(zero);
        return *str_out != NULL;
    }
    if (PyUnicode_Check(obj)) {
        const char *s = PyUnicode_AsUTF8(obj);
        if (s == NULL || !parse_hex_fixed(s, 32, out)) return 0;
        Py_INCREF(obj);
        *str_out = obj;
        return 1;
    }
    if (PyBytes_Check(obj) && PyBytes_GET_SIZE(obj) == 32) {
        memcpy(out, PyBytes_AS_STRING(obj), 32);
        *str_out = py_0x_hex(out, 32);
        return *str_out != NULL;
    }
    return 0;
}

static void FastPolySigner_dealloc(FastPolySigner *self) {
    if (self->ctx != NULL) {
        secp256k1_context_destroy(self->ctx);
    }
    Py_TYPE(self)->tp_free((PyObject *)self);
}

static PyObject *FastPolySigner_new(PyTypeObject *type, PyObject *args, PyObject *kwds) {
    FastPolySigner *self = (FastPolySigner *)type->tp_alloc(type, 0);
    if (self != NULL) {
        self->ctx = NULL;
        memset(self->seckey, 0, sizeof(self->seckey));
        memset(self->domain_separator, 0, sizeof(self->domain_separator));
        memset(self->maker, 0, sizeof(self->maker));
        memset(self->signer, 0, sizeof(self->signer));
        self->chain_id = 0;
        self->signature_type = 0;
    }
    return (PyObject *)self;
}

static int FastPolySigner_init(FastPolySigner *self, PyObject *args, PyObject *kwds) {
    const char *private_key;
    unsigned long long chain_id;
    const char *exchange;
    const char *maker;
    const char *signer;
    int signature_type;
    static char *kwlist[] = {
        "private_key", "chain_id", "exchange", "maker", "signer", "signature_type", NULL
    };

    if (!PyArg_ParseTupleAndKeywords(
            args, kwds, "sKsssi", kwlist,
            &private_key, &chain_id, &exchange, &maker, &signer, &signature_type)) {
        return -1;
    }

    if (!parse_hex_fixed(private_key, 32, self->seckey)) {
        PyErr_SetString(PyExc_ValueError, "private_key must be 32-byte hex");
        return -1;
    }
    if (!parse_hex_fixed(maker, 20, self->maker) || !parse_hex_fixed(signer, 20, self->signer)) {
        PyErr_SetString(PyExc_ValueError, "maker/signer must be 20-byte hex addresses");
        return -1;
    }
    unsigned char exchange_addr[20];
    if (!parse_hex_fixed(exchange, 20, exchange_addr)) {
        PyErr_SetString(PyExc_ValueError, "exchange must be 20-byte hex address");
        return -1;
    }
    if (signature_type < 0 || signature_type > 255) {
        PyErr_SetString(PyExc_ValueError, "signature_type must fit in uint8");
        return -1;
    }
    self->signature_type = (uint8_t)signature_type;
    self->chain_id = (uint64_t)chain_id;

    self->ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN);
    if (self->ctx == NULL) {
        PyErr_SetString(PyExc_RuntimeError, "secp256k1_context_create failed");
        return -1;
    }
    if (!secp256k1_ec_seckey_verify(self->ctx, self->seckey)) {
        PyErr_SetString(PyExc_ValueError, "invalid private key");
        return -1;
    }

    unsigned char domain_type_hash[32];
    unsigned char name_hash[32];
    unsigned char version_hash[32];
    unsigned char domain_encoded[160];
    keccak256((const unsigned char *)"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)", 82, domain_type_hash);
    keccak256((const unsigned char *)"Polymarket CTF Exchange", 23, name_hash);
    keccak256((const unsigned char *)"2", 1, version_hash);
    put_bytes32(domain_encoded, domain_type_hash);
    put_bytes32(domain_encoded + 32, name_hash);
    put_bytes32(domain_encoded + 64, version_hash);
    put_u64_word(domain_encoded + 96, chain_id);
    put_address_word(domain_encoded + 128, exchange_addr);
    keccak256(domain_encoded, sizeof(domain_encoded), self->domain_separator);

    unsigned char dummy_msg[32] = {0};
    secp256k1_ecdsa_recoverable_signature dummy_sig;
    secp256k1_ecdsa_sign_recoverable(self->ctx, &dummy_sig, dummy_msg, self->seckey, NULL, NULL);
    return 0;
}

static PyObject *FastPolySigner_sign_v2(FastPolySigner *self, PyObject *args, PyObject *kwds) {
    PyObject *token_id;
    PyObject *maker_amount;
    PyObject *taker_amount;
    PyObject *salt = NULL;
    int side;
    unsigned long long timestamp_ms;
    PyObject *metadata = NULL;
    PyObject *builder = NULL;
    static char *kwlist[] = {
        "token_id", "maker_amount", "taker_amount", "side", "timestamp_ms", "metadata", "builder", "salt", NULL
    };

    if (!PyArg_ParseTupleAndKeywords(
            args, kwds, "OOOiK|OOO", kwlist,
            &token_id, &maker_amount, &taker_amount, &side, &timestamp_ms, &metadata, &builder, &salt)) {
        return NULL;
    }
    if (side < 0 || side > 255) {
        PyErr_SetString(PyExc_ValueError, "side must fit in uint8");
        return NULL;
    }

    unsigned char order_type_hash[32];
    unsigned char encoded[384];
    unsigned char digest_input[66];
    unsigned char contents_hash[32];
    unsigned char digest[32];
    unsigned char sig64[64];
    int recid = 0;
    unsigned char zero32[32] = {0};

    keccak256((const unsigned char *)"Order(uint256 salt,address maker,address signer,uint256 tokenId,uint256 makerAmount,uint256 takerAmount,uint8 side,uint8 signatureType,uint256 timestamp,bytes32 metadata,bytes32 builder)", 186, order_type_hash);

    put_bytes32(encoded, order_type_hash);
    if (salt == NULL || salt == Py_None) {
        put_u64_word(encoded + 32, 1);
    } else if (!py_u256_to_word(salt, encoded + 32)) {
        PyErr_SetString(PyExc_ValueError, "salt must be decimal int/string or 32-byte bytes");
        return NULL;
    }
    put_address_word(encoded + 64, self->maker);
    put_address_word(encoded + 96, self->signer);
    if (!py_u256_to_word(token_id, encoded + 128) ||
        !py_u256_to_word(maker_amount, encoded + 160) ||
        !py_u256_to_word(taker_amount, encoded + 192)) {
        PyErr_SetString(PyExc_ValueError, "uint256 fields must be decimal int/string or 32-byte bytes");
        return NULL;
    }
    put_u64_word(encoded + 224, (uint64_t)side);
    put_u64_word(encoded + 256, (uint64_t)self->signature_type);
    put_u64_word(encoded + 288, timestamp_ms);
    if (metadata == NULL || metadata == Py_None) {
        put_bytes32(encoded + 320, zero32);
    } else if (!py_bytes32_to_raw(metadata, encoded + 320)) {
        PyErr_SetString(PyExc_ValueError, "metadata must be bytes32 bytes or 0x hex");
        return NULL;
    }
    if (builder == NULL || builder == Py_None) {
        put_bytes32(encoded + 352, zero32);
    } else if (!py_bytes32_to_raw(builder, encoded + 352)) {
        PyErr_SetString(PyExc_ValueError, "builder must be bytes32 bytes or 0x hex");
        return NULL;
    }

    keccak256(encoded, sizeof(encoded), contents_hash);
    if (self->signature_type == 3) {
        static const char solady_type_string[] =
            "TypedDataSign(Order contents,string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"
            "Order(uint256 salt,address maker,address signer,uint256 tokenId,uint256 makerAmount,uint256 takerAmount,uint8 side,uint8 signatureType,uint256 timestamp,bytes32 metadata,bytes32 builder)";
        unsigned char solady_type_hash[32];
        unsigned char deposit_wallet_name_hash[32];
        unsigned char deposit_wallet_version_hash[32];
        unsigned char sign_struct_encoded[224];
        unsigned char typed_data_sign_struct_hash[32];

        keccak256((const unsigned char *)solady_type_string, strlen(solady_type_string), solady_type_hash);
        keccak256((const unsigned char *)"DepositWallet", 13, deposit_wallet_name_hash);
        keccak256((const unsigned char *)"1", 1, deposit_wallet_version_hash);

        put_bytes32(sign_struct_encoded, solady_type_hash);
        put_bytes32(sign_struct_encoded + 32, contents_hash);
        put_bytes32(sign_struct_encoded + 64, deposit_wallet_name_hash);
        put_bytes32(sign_struct_encoded + 96, deposit_wallet_version_hash);
        put_u64_word(sign_struct_encoded + 128, self->chain_id);
        put_address_word(sign_struct_encoded + 160, self->signer);
        put_bytes32(sign_struct_encoded + 192, zero32);
        keccak256(sign_struct_encoded, sizeof(sign_struct_encoded), typed_data_sign_struct_hash);

        digest_input[0] = 0x19;
        digest_input[1] = 0x01;
        memcpy(digest_input + 2, self->domain_separator, 32);
        memcpy(digest_input + 34, typed_data_sign_struct_hash, 32);
        keccak256(digest_input, sizeof(digest_input), digest);
    } else {
        digest_input[0] = 0x19;
        digest_input[1] = 0x01;
        memcpy(digest_input + 2, self->domain_separator, 32);
        memcpy(digest_input + 34, contents_hash, 32);
        keccak256(digest_input, sizeof(digest_input), digest);
    }

    secp256k1_ecdsa_recoverable_signature sig;
    if (!secp256k1_ecdsa_sign_recoverable(self->ctx, &sig, digest, self->seckey, NULL, NULL)) {
        PyErr_SetString(PyExc_RuntimeError, "secp256k1 sign failed");
        return NULL;
    }
    secp256k1_ecdsa_recoverable_signature_serialize_compact(self->ctx, sig64, &recid, &sig);

    if (self->signature_type == 3) {
        static const char order_type_string[] =
            "Order(uint256 salt,address maker,address signer,uint256 tokenId,uint256 makerAmount,uint256 takerAmount,uint8 side,uint8 signatureType,uint256 timestamp,bytes32 metadata,bytes32 builder)";
        const size_t order_type_len = sizeof(order_type_string) - 1;
        const size_t out_len = 65 + 32 + 32 + order_type_len + 2;
        unsigned char out[65 + 32 + 32 + 186 + 2];
        memcpy(out, sig64, 64);
        out[64] = (unsigned char)(recid + 27);
        memcpy(out + 65, self->domain_separator, 32);
        memcpy(out + 97, contents_hash, 32);
        memcpy(out + 129, order_type_string, order_type_len);
        out[129 + order_type_len] = (unsigned char)((order_type_len >> 8) & 0xff);
        out[130 + order_type_len] = (unsigned char)(order_type_len & 0xff);
        return PyBytes_FromStringAndSize((const char *)out, (Py_ssize_t)out_len);
    } else {
        unsigned char out[65];
        memcpy(out, sig64, 64);
        out[64] = (unsigned char)(recid + 27);
        return PyBytes_FromStringAndSize((const char *)out, 65);
    }
}

static PyObject *FastPolySigner_build_limit_order_v2(FastPolySigner *self, PyObject *args, PyObject *kwds) {
    PyObject *token_id;
    PyObject *side_obj;
    PyObject *metadata = Py_None;
    PyObject *builder = Py_None;
    PyObject *expiration = Py_None;
    double price;
    double size;
    const char *tick_size;
    static char *kwlist[] = {
        "token_id", "price", "size", "side", "tick_size", "metadata", "builder", "expiration", NULL
    };

    if (!PyArg_ParseTupleAndKeywords(
            args, kwds, "OddOs|OOO", kwlist,
            &token_id, &price, &size, &side_obj, &tick_size, &metadata, &builder, &expiration)) {
        return NULL;
    }

    int side;
    int price_decimals;
    int amount_decimals;
    if (!parse_side(side_obj, &side)) {
        PyErr_SetString(PyExc_ValueError, "side must be BUY/SELL or 0/1");
        return NULL;
    }
    if (!tick_config(tick_size, &price_decimals, &amount_decimals)) {
        PyErr_SetString(PyExc_ValueError, "unsupported tick_size");
        return NULL;
    }

    double raw_price = round_normal_d(price, price_decimals);
    double raw_maker_amt;
    double raw_taker_amt;
    if (side == 0) {
        raw_taker_amt = round_down_d(size, 2);
        raw_maker_amt = raw_taker_amt * raw_price;
        adjust_amount(&raw_maker_amt, amount_decimals);
    } else {
        raw_maker_amt = round_down_d(size, 2);
        raw_taker_amt = raw_maker_amt * raw_price;
        adjust_amount(&raw_taker_amt, amount_decimals);
    }

    uint64_t maker_amount_u64 = to_token_decimals_d(raw_maker_amt);
    uint64_t taker_amount_u64 = to_token_decimals_d(raw_taker_amt);
    uint64_t timestamp_ms = now_ms();
    uint64_t salt_u64 = next_salt();

    unsigned char token_word[32];
    unsigned char maker_amount_word[32];
    unsigned char taker_amount_word[32];
    unsigned char salt_word[32];
    unsigned char metadata_raw[32];
    unsigned char builder_raw[32];
    PyObject *metadata_str = NULL;
    PyObject *builder_str = NULL;

    if (!py_u256_to_word(token_id, token_word)) {
        PyErr_SetString(PyExc_ValueError, "token_id must be decimal int/string or 32-byte bytes");
        return NULL;
    }
    put_u64_word(maker_amount_word, maker_amount_u64);
    put_u64_word(taker_amount_word, taker_amount_u64);
    put_u64_word(salt_word, salt_u64);
    if (!py_bytes32_to_raw_and_string(metadata, metadata_raw, &metadata_str)) {
        PyErr_SetString(PyExc_ValueError, "metadata must be bytes32 bytes or 0x hex");
        return NULL;
    }
    if (!py_bytes32_to_raw_and_string(builder, builder_raw, &builder_str)) {
        Py_DECREF(metadata_str);
        PyErr_SetString(PyExc_ValueError, "builder must be bytes32 bytes or 0x hex");
        return NULL;
    }

    unsigned char order_type_hash[32];
    unsigned char encoded[384];
    unsigned char digest_input[66];
    unsigned char contents_hash[32];
    unsigned char digest[32];
    unsigned char sig64[64];
    int recid = 0;
    unsigned char zero32[32] = {0};

    keccak256((const unsigned char *)"Order(uint256 salt,address maker,address signer,uint256 tokenId,uint256 makerAmount,uint256 takerAmount,uint8 side,uint8 signatureType,uint256 timestamp,bytes32 metadata,bytes32 builder)", 186, order_type_hash);

    put_bytes32(encoded, order_type_hash);
    put_bytes32(encoded + 32, salt_word);
    put_address_word(encoded + 64, self->maker);
    put_address_word(encoded + 96, self->signer);
    put_bytes32(encoded + 128, token_word);
    put_bytes32(encoded + 160, maker_amount_word);
    put_bytes32(encoded + 192, taker_amount_word);
    put_u64_word(encoded + 224, (uint64_t)side);
    put_u64_word(encoded + 256, (uint64_t)self->signature_type);
    put_u64_word(encoded + 288, timestamp_ms);
    put_bytes32(encoded + 320, metadata_raw);
    put_bytes32(encoded + 352, builder_raw);

    keccak256(encoded, sizeof(encoded), contents_hash);
    if (self->signature_type == 3) {
        static const char solady_type_string[] =
            "TypedDataSign(Order contents,string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"
            "Order(uint256 salt,address maker,address signer,uint256 tokenId,uint256 makerAmount,uint256 takerAmount,uint8 side,uint8 signatureType,uint256 timestamp,bytes32 metadata,bytes32 builder)";
        unsigned char solady_type_hash[32];
        unsigned char deposit_wallet_name_hash[32];
        unsigned char deposit_wallet_version_hash[32];
        unsigned char sign_struct_encoded[224];
        unsigned char typed_data_sign_struct_hash[32];

        keccak256((const unsigned char *)solady_type_string, strlen(solady_type_string), solady_type_hash);
        keccak256((const unsigned char *)"DepositWallet", 13, deposit_wallet_name_hash);
        keccak256((const unsigned char *)"1", 1, deposit_wallet_version_hash);

        put_bytes32(sign_struct_encoded, solady_type_hash);
        put_bytes32(sign_struct_encoded + 32, contents_hash);
        put_bytes32(sign_struct_encoded + 64, deposit_wallet_name_hash);
        put_bytes32(sign_struct_encoded + 96, deposit_wallet_version_hash);
        put_u64_word(sign_struct_encoded + 128, self->chain_id);
        put_address_word(sign_struct_encoded + 160, self->signer);
        put_bytes32(sign_struct_encoded + 192, zero32);
        keccak256(sign_struct_encoded, sizeof(sign_struct_encoded), typed_data_sign_struct_hash);

        digest_input[0] = 0x19;
        digest_input[1] = 0x01;
        memcpy(digest_input + 2, self->domain_separator, 32);
        memcpy(digest_input + 34, typed_data_sign_struct_hash, 32);
        keccak256(digest_input, sizeof(digest_input), digest);
    } else {
        digest_input[0] = 0x19;
        digest_input[1] = 0x01;
        memcpy(digest_input + 2, self->domain_separator, 32);
        memcpy(digest_input + 34, contents_hash, 32);
        keccak256(digest_input, sizeof(digest_input), digest);
    }

    secp256k1_ecdsa_recoverable_signature sig;
    if (!secp256k1_ecdsa_sign_recoverable(self->ctx, &sig, digest, self->seckey, NULL, NULL)) {
        Py_DECREF(metadata_str);
        Py_DECREF(builder_str);
        PyErr_SetString(PyExc_RuntimeError, "secp256k1 sign failed");
        return NULL;
    }
    secp256k1_ecdsa_recoverable_signature_serialize_compact(self->ctx, sig64, &recid, &sig);

    PyObject *signature_str;
    if (self->signature_type == 3) {
        static const char order_type_string[] =
            "Order(uint256 salt,address maker,address signer,uint256 tokenId,uint256 makerAmount,uint256 takerAmount,uint8 side,uint8 signatureType,uint256 timestamp,bytes32 metadata,bytes32 builder)";
        const size_t order_type_len = sizeof(order_type_string) - 1;
        const size_t out_len = 65 + 32 + 32 + order_type_len + 2;
        unsigned char out[65 + 32 + 32 + 186 + 2];
        memcpy(out, sig64, 64);
        out[64] = (unsigned char)(recid + 27);
        memcpy(out + 65, self->domain_separator, 32);
        memcpy(out + 97, contents_hash, 32);
        memcpy(out + 129, order_type_string, order_type_len);
        out[129 + order_type_len] = (unsigned char)((order_type_len >> 8) & 0xff);
        out[130 + order_type_len] = (unsigned char)(order_type_len & 0xff);
        signature_str = py_0x_hex(out, out_len);
    } else {
        unsigned char out[65];
        memcpy(out, sig64, 64);
        out[64] = (unsigned char)(recid + 27);
        signature_str = py_0x_hex(out, 65);
    }
    if (signature_str == NULL) {
        Py_DECREF(metadata_str);
        Py_DECREF(builder_str);
        return NULL;
    }

    PyObject *token_str = PyObject_Str(token_id);
    PyObject *salt_str = py_u64_string(salt_u64);
    PyObject *maker_amount_str = py_u64_string(maker_amount_u64);
    PyObject *taker_amount_str = py_u64_string(taker_amount_u64);
    PyObject *timestamp_str = py_u64_string(timestamp_ms);
    PyObject *expiration_str = (expiration == NULL || expiration == Py_None) ? py_u64_string(0) : PyObject_Str(expiration);
    if (token_str == NULL || salt_str == NULL || maker_amount_str == NULL ||
        taker_amount_str == NULL || timestamp_str == NULL || expiration_str == NULL) {
        Py_XDECREF(token_str);
        Py_XDECREF(salt_str);
        Py_XDECREF(maker_amount_str);
        Py_XDECREF(taker_amount_str);
        Py_XDECREF(timestamp_str);
        Py_XDECREF(expiration_str);
        Py_DECREF(metadata_str);
        Py_DECREF(builder_str);
        Py_DECREF(signature_str);
        return NULL;
    }

    PyObject *tuple = PyTuple_New(11);
    if (tuple == NULL) {
        Py_DECREF(token_str);
        Py_DECREF(salt_str);
        Py_DECREF(maker_amount_str);
        Py_DECREF(taker_amount_str);
        Py_DECREF(timestamp_str);
        Py_DECREF(expiration_str);
        Py_DECREF(metadata_str);
        Py_DECREF(builder_str);
        Py_DECREF(signature_str);
        return NULL;
    }
    PyTuple_SET_ITEM(tuple, 0, salt_str);
    PyTuple_SET_ITEM(tuple, 1, token_str);
    PyTuple_SET_ITEM(tuple, 2, maker_amount_str);
    PyTuple_SET_ITEM(tuple, 3, taker_amount_str);
    PyTuple_SET_ITEM(tuple, 4, PyLong_FromLong(side));
    PyTuple_SET_ITEM(tuple, 5, PyLong_FromLong((long)self->signature_type));
    PyTuple_SET_ITEM(tuple, 6, timestamp_str);
    PyTuple_SET_ITEM(tuple, 7, metadata_str);
    PyTuple_SET_ITEM(tuple, 8, builder_str);
    PyTuple_SET_ITEM(tuple, 9, expiration_str);
    PyTuple_SET_ITEM(tuple, 10, signature_str);
    if (PyTuple_GET_ITEM(tuple, 4) == NULL || PyTuple_GET_ITEM(tuple, 5) == NULL) {
        Py_DECREF(tuple);
        return NULL;
    }
    return tuple;
}

static PyMethodDef FastPolySigner_methods[] = {
    {"sign_v2", (PyCFunction)FastPolySigner_sign_v2, METH_VARARGS | METH_KEYWORDS, "Sign a V2 Polymarket order and return 65 raw signature bytes."},
    {"build_limit_order_v2", (PyCFunction)FastPolySigner_build_limit_order_v2, METH_VARARGS | METH_KEYWORDS, "Build and sign a V2 limit order."},
    {NULL}
};

static PyTypeObject FastPolySignerType = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "fast_clob_tools._fast_poly_c.FastPolySigner",
    .tp_basicsize = sizeof(FastPolySigner),
    .tp_itemsize = 0,
    .tp_dealloc = (destructor)FastPolySigner_dealloc,
    .tp_flags = Py_TPFLAGS_DEFAULT,
    .tp_doc = "Fast Polymarket V2 signer backed by libsecp256k1.",
    .tp_methods = FastPolySigner_methods,
    .tp_init = (initproc)FastPolySigner_init,
    .tp_new = FastPolySigner_new,
};

static PyModuleDef fast_poly_c_module = {
    PyModuleDef_HEAD_INIT,
    .m_name = "_fast_poly_c",
    .m_doc = "Native Polymarket V2 signer.",
    .m_size = -1,
};

PyMODINIT_FUNC PyInit__fast_poly_c(void) {
    if (PyType_Ready(&FastPolySignerType) < 0) {
        return NULL;
    }
    PyObject *m = PyModule_Create(&fast_poly_c_module);
    if (m == NULL) {
        return NULL;
    }
    Py_INCREF(&FastPolySignerType);
    if (PyModule_AddObject(m, "FastPolySigner", (PyObject *)&FastPolySignerType) < 0) {
        Py_DECREF(&FastPolySignerType);
        Py_DECREF(m);
        return NULL;
    }
    return m;
}
