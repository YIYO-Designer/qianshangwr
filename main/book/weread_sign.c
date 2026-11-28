/* SPDX-License-Identifier: MIT
 * GenSignature 的内核实现。表来自 libencrypt.so rodata 0xd9fc（256 字节，Base64 见归档）。
 * Kernel implementation of GenSignature. The table is libencrypt.so rodata at 0xd9fc
 * (256 bytes; Base64 form lives in docs/WEREAD-APP-CHANNEL.md).
 */
#include "weread_sign.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define WR_SIGN_SALT "5a6f1"
#define WR_SIGN_CAP 8192u /* 单个元素上限；正常输入是 vid/deviceId/refreshToken 之类 */

static const uint8_t kWeReadTable[256] = {
    0x34, 0xca, 0x55, 0x40, 0x1d, 0xb6, 0x93, 0xc6, 0x31, 0x30, 0x29, 0x35, 0x32, 0xa7, 0xb8, 0x11,
    0xc2, 0xb5, 0x16, 0xfa, 0x8b, 0xb1, 0x24, 0xa4, 0x10, 0x90, 0x04, 0xe9, 0x08, 0xf8, 0x3b, 0x8a,
    0x9c, 0x8c, 0x44, 0xf9, 0xbc, 0x5c, 0x69, 0xe2, 0xa1, 0xda, 0xd2, 0xd3, 0x75, 0x89, 0xf7, 0x1e,
    0x2d, 0x50, 0x56, 0xd7, 0x72, 0x53, 0xbf, 0x22, 0xfb, 0x20, 0x0f, 0x01, 0x2e, 0x45, 0x87, 0x6e,
    0x66, 0x48, 0xf2, 0xe0, 0xcd, 0xfe, 0x67, 0xa9, 0x43, 0xf4, 0x94, 0x51, 0xce, 0xa5, 0x4a, 0xee,
    0x13, 0x26, 0x8e, 0xcc, 0xaa, 0x33, 0x14, 0x5d, 0x0e, 0x39, 0xbb, 0xcf, 0x91, 0x2b, 0x81, 0x4d,
    0xea, 0x99, 0xec, 0x1a, 0x2c, 0x85, 0xc5, 0xd9, 0x36, 0x74, 0x4b, 0x18, 0xe1, 0xf1, 0x3d, 0x9d,
    0x41, 0x9f, 0xb4, 0x17, 0x0d, 0xd6, 0x4c, 0xbe, 0xdc, 0xaf, 0x97, 0x28, 0x77, 0xf0, 0x62, 0xff,
    0x71, 0xc1, 0xc8, 0x27, 0x8f, 0x6c, 0x68, 0xa8, 0x9b, 0xe6, 0x59, 0x1c, 0x1b, 0x12, 0x09, 0x98,
    0x4e, 0x3f, 0x06, 0x37, 0x00, 0xba, 0x1f, 0x0a, 0x19, 0x2f, 0xc9, 0xd5, 0xd0, 0x57, 0x49, 0x6f,
    0xfd, 0x25, 0xe4, 0x61, 0x0c, 0x42, 0xcb, 0x96, 0x64, 0x5f, 0xdb, 0xad, 0x60, 0x23, 0x8d, 0x9a,
    0x6d, 0xc3, 0xc4, 0x5e, 0x3e, 0xb9, 0x92, 0x6a, 0xbd, 0x5b, 0x07, 0x7f, 0x76, 0x95, 0xed, 0x4f,
    0xab, 0x84, 0x7a, 0x80, 0xe7, 0x78, 0xc7, 0xe5, 0xeb, 0x73, 0x83, 0x6b, 0xfc, 0x38, 0x46, 0x7d,
    0x47, 0x65, 0xb3, 0x52, 0x63, 0x3a, 0x05, 0xd1, 0xef, 0xa3, 0xa6, 0xde, 0x9e, 0x3c, 0x02, 0xae,
    0xb2, 0x7b, 0xa0, 0xf6, 0xf3, 0x2a, 0xc0, 0xac, 0x86, 0x03, 0x5a, 0x54, 0x0b, 0xf5, 0x82, 0xd4,
    0x7e, 0xe3, 0xdf, 0xb0, 0xd8, 0xdd, 0x21, 0xe8, 0x7c, 0x88, 0xa2, 0x79, 0x58, 0x70, 0xb7, 0x15,
};

/* ------------------------------------------------------------------ SHA-256 */

typedef struct {
    uint32_t h[8];
    uint64_t bits;
    uint8_t block[64];
    unsigned used;
} sha256_ctx_t;

static const uint32_t kK[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static uint32_t rotr(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }

static void sha256_block(sha256_ctx_t *ctx, const uint8_t *p) {
    uint32_t w[64];
    for (unsigned i = 0; i < 16; ++i)
        w[i] = (uint32_t)p[i * 4] << 24 | (uint32_t)p[i * 4 + 1] << 16 |
               (uint32_t)p[i * 4 + 2] << 8 | p[i * 4 + 3];
    for (unsigned i = 16; i < 64; ++i) {
        uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = ctx->h[0], b = ctx->h[1], c = ctx->h[2], d = ctx->h[3];
    uint32_t e = ctx->h[4], f = ctx->h[5], g = ctx->h[6], h = ctx->h[7];
    for (unsigned i = 0; i < 64; ++i) {
        uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + s1 + ch + kK[i] + w[i];
        uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
    ctx->h[4] += e; ctx->h[5] += f; ctx->h[6] += g; ctx->h[7] += h;
}

static void sha256_init(sha256_ctx_t *ctx) {
    ctx->h[0] = 0x6a09e667; ctx->h[1] = 0xbb67ae85;
    ctx->h[2] = 0x3c6ef372; ctx->h[3] = 0xa54ff53a;
    ctx->h[4] = 0x510e527f; ctx->h[5] = 0x9b05688c;
    ctx->h[6] = 0x1f83d9ab; ctx->h[7] = 0x5be0cd19;
    ctx->bits = 0;
    ctx->used = 0;
}

static void sha256_update(sha256_ctx_t *ctx, const void *data, size_t length) {
    const uint8_t *p = data;
    ctx->bits += (uint64_t)length * 8u;
    while (length) {
        size_t n = 64u - ctx->used;
        if (n > length) n = length;
        memcpy(ctx->block + ctx->used, p, n);
        ctx->used += (unsigned)n;
        p += n;
        length -= n;
        if (ctx->used == 64) {
            sha256_block(ctx, ctx->block);
            ctx->used = 0;
        }
    }
}

static void sha256_final(sha256_ctx_t *ctx, uint8_t out[32]) {
    const uint64_t bits = ctx->bits;
    uint8_t pad = 0x80;
    sha256_update(ctx, &pad, 1);
    uint8_t zero = 0;
    while (ctx->used != 56) sha256_update(ctx, &zero, 1);
    uint8_t length[8];
    for (unsigned i = 0; i < 8; ++i) length[i] = (uint8_t)(bits >> (56 - i * 8));
    /* 直接把长度块塞进上下文，避免 update 再改 bits。Write the length block directly. */
    memcpy(ctx->block + 56, length, 8);
    sha256_block(ctx, ctx->block);
    for (unsigned i = 0; i < 8; ++i) {
        out[i * 4] = (uint8_t)(ctx->h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx->h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx->h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)ctx->h[i];
    }
}

static void hex_lower(const uint8_t *in, size_t length, char *out) {
    static const char kHex[] = "0123456789abcdef";
    for (size_t i = 0; i < length; ++i) {
        out[i * 2] = kHex[in[i] >> 4];
        out[i * 2 + 1] = kHex[in[i] & 15];
    }
    out[length * 2] = 0;
}

bool wr_sha256_hex(const char *text, char out[65]) {
    if (!text || !out) return false;
    sha256_ctx_t ctx;
    uint8_t digest[32];
    sha256_init(&ctx);
    sha256_update(&ctx, text, strlen(text));
    sha256_final(&ctx, digest);
    hex_lower(digest, sizeof(digest), out);
    return true;
}

/* ------------------------------------------------------------- GenSignature */

typedef struct {
    uint8_t *data;
    size_t length;
} sign_item_t;

static int item_compare(const void *lhs, const void *rhs) {
    const sign_item_t *a = lhs, *b = rhs;
    const size_t n = a->length < b->length ? a->length : b->length;
    int order = n ? memcmp(a->data, b->data, n) : 0;
    if (order) return order;
    return a->length < b->length ? -1 : (a->length > b->length ? 1 : 0);
}

/*
 * 一遍：XOR 取键 → 左旋 key 字节 → SHA-256。第二轮的输入是上一轮的 32 字节摘要
 * （归档参考实现写的是 bytes.fromhex(hex1)；正文那句“把 ASCII 字节当 src”与代码不符，
 * 以参考实现为准，host 测试也是对着它跑的）。
 * One pass of XOR-rotate + SHA-256. The second round consumes the first round's 32 raw
 * digest bytes, as the archive's reference implementation does (bytes.fromhex(hex1)).
 */
static bool mix_pass(const uint8_t *data, size_t length, uint8_t digest[32], char hex[65]) {
    if (!length) return false;
    uint8_t key = 0;
    for (size_t i = 0; i < length; ++i) key ^= data[i];
    key = (uint8_t)(key % 11u);
    uint8_t *rotated = malloc(length);
    if (!rotated) return false;
    for (size_t i = 0; i < length; ++i) rotated[(key + i) % length] = data[i];
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, rotated, length);
    sha256_final(&ctx, digest);
    free(rotated);
    if (hex) hex_lower(digest, 32, hex);
    return true;
}

bool wr_gen_signature(const char *const *elements, unsigned count, char out[65]) {
    if (!out || !elements || !count) return false;
    const unsigned total = count + 1u; /* 末尾追加盐 / the salt is one more item */
    sign_item_t *items = calloc(total, sizeof(*items));
    if (!items) return false;
    size_t sum = sizeof(WR_SIGN_SALT) - 1;
    bool ok = true;
    for (unsigned i = 0; ok && i < count; ++i) {
        const char *text = elements[i] ? elements[i] : "";
        size_t length = strlen(text);
        if (length > WR_SIGN_CAP) { ok = false; break; }
        items[i].data = malloc(length ? length : 1);
        if (!items[i].data) { ok = false; break; }
        for (size_t j = 0; j < length; ++j)
            items[i].data[j] = kWeReadTable[(uint8_t)text[j]];
        items[i].length = length;
        sum += length;
    }
    if (ok) {
        items[count].length = sizeof(WR_SIGN_SALT) - 1;
        items[count].data = malloc(items[count].length);
        if (!items[count].data) ok = false;
        else memcpy(items[count].data, WR_SIGN_SALT, items[count].length);
    }
    if (ok) {
        qsort(items, total, sizeof(*items), item_compare);
        uint8_t *joined = malloc(sum ? sum : 1);
        if (!joined) ok = false;
        else {
            size_t used = 0;
            for (unsigned i = 0; i < total; ++i) {
                memcpy(joined + used, items[i].data, items[i].length);
                used += items[i].length;
            }
            char first[65];
            uint8_t digest[32], second[32];
            ok = mix_pass(joined, used, digest, first) && mix_pass(digest, 32u, second, out);
            free(joined);
        }
    }
    for (unsigned i = 0; i < total; ++i) free(items[i].data);
    free(items);
    return ok;
}
