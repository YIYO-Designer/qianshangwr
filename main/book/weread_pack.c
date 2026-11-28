/* SPDX-License-Identifier: MIT
 * 微读章节加密包解包（归档 §11）：encryptKey → AES-128-CBC → ZipCrypto 口令，
 * 再按 info.txt 的 files[] 合并分片。只在 encryptKey 非空时接管 ZIP。
 * WeRead encrypted chapter package (archive §11): encryptKey -> AES-128-CBC -> ZipCrypto
 * password, then merge chapter parts listed in info.txt. Only used when encryptKey is set.
 */
#include "weread_internal.h"

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "mbedtls/aes.h"
#include "mbedtls/base64.h"
#include "cJSON.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdint.h>
#include <zlib.h>

#define PACK_TAG "WEREAD"
#define PACK_ENTRY_MAX 512
#define PACK_OUT_MAX (8u * 1024u * 1024u)

typedef struct {
    char *name;
    uint16_t flags, method;
    uint32_t csize, usize, local;
} pack_entry_t;

typedef struct {
    FILE *file;
    pack_entry_t entries[PACK_ENTRY_MAX];
    unsigned count;
} pack_zip_t;

static uint32_t crc_table[256];
static bool crc_ready;

static void crc_init(void) {
    if (crc_ready) return;
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (unsigned k = 0; k < 8; ++k) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
        crc_table[i] = c;
    }
    crc_ready = true;
}

static uint32_t zc_crc(uint32_t crc, uint8_t b) { return (crc >> 8) ^ crc_table[(crc ^ b) & 0xff]; }

typedef struct { uint32_t k0, k1, k2; } zc_keys_t;

static void zc_update(zc_keys_t *k, uint8_t p) {
    k->k0 = zc_crc(k->k0, p);
    k->k1 = (k->k1 + (k->k0 & 0xff)) * 134775813u + 1;
    k->k2 = zc_crc(k->k2, (uint8_t)(k->k1 >> 24));
}

static uint8_t zc_stream(zc_keys_t *k) {
    const uint32_t temp = (k->k2 | 2) & 0xffff;
    return (uint8_t)((temp * (temp ^ 1)) >> 8);
}

static void zc_decrypt(zc_keys_t *k, uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        const uint8_t c = data[i];
        const uint8_t p = c ^ zc_stream(k);
        data[i] = p;
        zc_update(k, p);
    }
}

static uint16_t le16(const uint8_t *p) { uint16_t v; memcpy(&v, p, sizeof(v)); return v; }
static uint32_t le32(const uint8_t *p) { uint32_t v; memcpy(&v, p, sizeof(v)); return v; }

static bool read_at(FILE *f, long offset, void *dst, size_t len) {
    return offset >= 0 && fseek(f, offset, SEEK_SET) == 0 && fread(dst, 1, len, f) == len;
}

static void zip_close(pack_zip_t *z) {
    if (!z) return;
    if (z->file) fclose(z->file);
    for (unsigned i = 0; i < z->count; ++i) free(z->entries[i].name);
    z->file = NULL;
    z->count = 0;
}

static bool zip_open_encrypted(const char *path, pack_zip_t *z) {
    memset(z, 0, sizeof(*z));
    z->file = fopen(path, "rb");
    if (!z->file) return false;
    fseek(z->file, 0, SEEK_END);
    const long size = ftell(z->file);
    if (size < 22) goto fail;
    const long tail = size > 65557 ? size - 65557 : 0;
    const size_t tail_len = (size_t)(size - tail);
    uint8_t *buf = heap_caps_malloc(tail_len, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!buf) goto fail;
    bool ok = read_at(z->file, tail, buf, tail_len);
    long eocd = -1;
    if (ok) for (long i = (long)tail_len - 22; i >= 0; --i)
        if (buf[i] == 0x50 && buf[i + 1] == 0x4b && buf[i + 2] == 0x05 && buf[i + 3] == 0x06) { eocd = tail + i; break; }
    uint32_t count = 0, cd = 0;
    if (eocd >= 0 && (size_t)(eocd + 22 - tail) <= tail_len) {
        count = le16(buf + (eocd + 10 - tail));
        cd = le32(buf + (eocd + 16 - tail));
    }
    free(buf);
    if (eocd < 0 || !count || count > PACK_ENTRY_MAX) goto fail;
    uint8_t hdr[46];
    for (unsigned i = 0; i < count; ++i) {
        if (!read_at(z->file, (long)cd, hdr, sizeof(hdr))) goto fail;
        if (hdr[0] != 0x50 || hdr[1] != 0x4b || hdr[2] != 0x01 || hdr[3] != 0x02) goto fail;
        const uint16_t nlen = le16(hdr + 28), elen = le16(hdr + 30), clen = le16(hdr + 32);
        z->entries[i].flags = le16(hdr + 8);
        z->entries[i].method = le16(hdr + 10);
        z->entries[i].csize = le32(hdr + 20);
        z->entries[i].usize = le32(hdr + 24);
        z->entries[i].local = le32(hdr + 42);
        z->entries[i].name = malloc((size_t)nlen + 1);
        if (!z->entries[i].name || !read_at(z->file, (long)cd + 46, z->entries[i].name, nlen)) goto fail;
        z->entries[i].name[nlen] = 0;
        cd += 46u + nlen + elen + clen;
        z->count = i + 1;
    }
    return true;
fail:
    zip_close(z);
    return false;
}

static bool derive_password(const char *vid, const char *encrypt_key, char *out, size_t cap) {
    out[0] = 0;
    if (!vid || !encrypt_key || !encrypt_key[0] || !cap) return false;
    const size_t vlen = strlen(vid);
    if (!vlen) return false;
    uint8_t raw[512];
    size_t used = 0;
    for (unsigned i = 0; i < 4 && used + vlen < sizeof(raw); ++i) { memcpy(raw + used, vid, vlen); used += vlen; }
    if (used < 32) return false;
    uint8_t key[16], iv[16];
    memcpy(key, raw, 16);
    memcpy(iv, raw + 16, 16);

    char b64[1024];
    size_t j = 0;
    for (const char *p = encrypt_key; *p && j + 1 < sizeof(b64); ++p) {
        if (p[0] == '\\' && p[1] == '/') { b64[j++] = '/'; ++p; }
        else b64[j++] = *p;
    }
    b64[j] = 0;
    uint8_t cipher[1024];
    size_t clen = 0;
    if (mbedtls_base64_decode(cipher, sizeof(cipher), &clen, (const unsigned char *)b64, j) != 0 ||
        !clen || (clen & 15u)) return false;

    uint8_t plain[1024];
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    bool ok = mbedtls_aes_setkey_dec(&aes, key, 128) == 0;
    if (ok) {
        uint8_t iv_copy[16];
        memcpy(iv_copy, iv, sizeof(iv_copy));
        ok = mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, clen, iv_copy, cipher, plain) == 0;
    }
    mbedtls_aes_free(&aes);
    if (!ok) return false;
    const uint8_t pad = plain[clen - 1];
    if (!pad || pad > 16 || pad > clen) return false;
    const size_t plen = clen - pad;
    if (plen + 1 > cap) return false;
    memcpy(out, plain, plen);
    out[plen] = 0;
    return true;
}

static char *zip_entry_extract(pack_zip_t *z, const pack_entry_t *e, const char *password, size_t *out_len) {
    *out_len = 0;
    if (!e || !e->name || e->csize > 16u * 1024u * 1024u || e->usize > PACK_OUT_MAX) return NULL;
    uint8_t local[30];
    if (!read_at(z->file, (long)e->local, local, sizeof(local)) ||
        local[0] != 0x50 || local[1] != 0x4b || local[2] != 0x03 || local[3] != 0x04) return NULL;
    const uint16_t nlen = le16(local + 26), elen = le16(local + 28);
    const long data_start = (long)e->local + 30 + nlen + elen;
    if (e->csize == 0) return NULL;
    uint8_t *comp = heap_caps_malloc(e->csize, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!comp) return NULL;
    if (!read_at(z->file, data_start, comp, e->csize)) { free(comp); return NULL; }
    size_t payload = e->csize;
    if (e->flags & 1) {
        if (!password || !password[0] || payload < 12) { free(comp); wr_error_set("章节包需要口令"); return NULL; }
        crc_init();
        zc_keys_t keys = {0x12345678u, 0x23456789u, 0x34567890u};
        for (const char *p = password; *p; ++p) zc_update(&keys, (uint8_t)*p);  /* 口令先拌入密钥 */
        zc_decrypt(&keys, comp, payload);
        memmove(comp, comp + 12, payload - 12);
        payload -= 12;
    }
    char *out = heap_caps_malloc(e->usize + 1, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!out) { free(comp); return NULL; }
    if (e->method == 0) {
        if (payload > e->usize) { free(comp); free(out); return NULL; }
        memcpy(out, comp, payload);
        *out_len = payload;
    } else if (e->method == 8) {
        z_stream stream;
        memset(&stream, 0, sizeof(stream));
        stream.next_in = comp;
        stream.avail_in = (unsigned)payload;
        stream.next_out = (unsigned char *)out;
        stream.avail_out = (unsigned)e->usize;
        bool ok = inflateInit2(&stream, -15) == Z_OK;
        if (ok) {
            const int rc = inflate(&stream, Z_FINISH);
            ok = rc == Z_STREAM_END;
            inflateEnd(&stream);
        }
        if (!ok) { free(comp); free(out); return NULL; }
        *out_len = (size_t)stream.total_out;
    } else {
        free(comp); free(out);
        return NULL;
    }
    free(comp);
    out[*out_len] = 0;
    return out;
}

static cJSON *json_find_uid(cJSON *node, const char *uid) {
    if (!node) return NULL;
    if (cJSON_IsObject(node)) {
        const cJSON *field = cJSON_GetObjectItemCaseSensitive(node, "chapterUid");
        if (!field) field = cJSON_GetObjectItemCaseSensitive(node, "uid");
        if (!field) field = cJSON_GetObjectItemCaseSensitive(node, "chapterId");
        char text[32];
        bool match = false;
        if (cJSON_IsString(field) && field->valuestring && !strcmp(field->valuestring, uid)) match = true;
        if (cJSON_IsNumber(field)) {
            snprintf(text, sizeof(text), "%d", field->valueint);
            match = !strcmp(text, uid);
        }
        if (match) return node;
    }
    for (cJSON *child = node->child; child; child = child->next) {
        cJSON *hit = json_find_uid(child, uid);
        if (hit) return hit;
    }
    return NULL;
}

/* 归档 §6.4：tar 只读 512 字节头，最多 512 个头；v7/ustar 校验，ustar 拼接 prefix。 */
/* Archive §6.4: 512-byte headers, at most 512 of them, v7/ustar validation, ustar prefix. */
typedef struct {
    char name[256];
    unsigned long long size;
    char type;
} tar_head_t;

static bool tar_head(const uint8_t *h, size_t block, tar_head_t *out) {
    if (block < 512) return false;
    char raw[101];
    memcpy(raw, h, 100);
    raw[100] = 0;
    size_t n = strlen(raw);
    while (n && (raw[n - 1] == ' ' || raw[n - 1] == '\0')) raw[--n] = 0;
    const bool ustar = !memcmp(h + 257, "ustar", 5);
    char name[256];
    if (ustar) {
        char prefix[156];
        memcpy(prefix, h + 345, 155);
        prefix[155] = 0;
        size_t pn = strlen(prefix);
        while (pn && (prefix[pn - 1] == ' ' || prefix[pn - 1] == '\0')) prefix[--pn] = 0;
        snprintf(name, sizeof(name), "%s%s%s", pn ? prefix : "", pn ? "/" : "", raw);
    } else {
        snprintf(name, sizeof(name), "%s", raw);
    }
    if (!name[0]) return false;
    /* 归档 §6.4：fullName 去前导 "./"。 */
    while (name[0] == '.' && name[1] == '/') memmove(name, name + 2, strlen(name + 2) + 1);
    char mode[9];
    memcpy(mode, h + 100, 8);
    mode[8] = 0;
    unsigned digits = 0;
    for (unsigned i = 0; i < 7 && mode[i]; ++i) {
        if (mode[i] < '0' || mode[i] > '7') break;
        ++digits;
    }
    if (digits < 3) return false;            /* v7/ustar 的 mode 必须是八进制 */
    unsigned long long size = 0;
    unsigned size_digits = 0;
    for (unsigned i = 124; i < 136 && h[i] >= '0' && h[i] <= '7'; ++i) {
        size = size * 8 + (unsigned)(h[i] - '0');
        ++size_digits;
    }
    if (size_digits < 1 || size > PACK_OUT_MAX) return false;
    snprintf(out->name, sizeof(out->name), "%s", name);
    out->size = size;
    out->type = (char)h[156];
    return true;
}

static bool tar_body_name(const char *name, const char *book, const char *uid) {
    const size_t n = strlen(name);
    static const char *const exts[] = {".html", ".xhtml", ".htm", ".txt", ".md"};
    for (size_t i = 0; i < sizeof(exts) / sizeof(*exts); ++i) {
        const size_t e = strlen(exts[i]);
        if (n > e && !strcasecmp(name + n - e, exts[i])) return true;
    }
    if (!book || !uid || !*book || !*uid) return false;
    const char *base = strrchr(name, '/');
    base = base ? base + 1 : name;
    if (strncmp(base, book, strlen(book)) || base[strlen(book)] != '_') return false;
    const char *rest = base + strlen(book) + 1;
    const size_t ulen = strcspn(rest, "_.");
    return ulen == strlen(uid) && !strncmp(rest, uid, ulen);
}

static int tar_score(const char *name, const char *book, const char *uid) {
    if (!name) return -1;
    const char *base = strrchr(name, '/');
    base = base ? base + 1 : name;
    const char *dot = strrchr(base, '.');
    const size_t stem = dot ? (size_t)(dot - base) : strlen(base);
    if (!strcmp(book, base) || (stem == strlen(uid) && !strncmp(base, uid, stem))) return 4;
    if (strstr(base, uid)) return 3;
    return 0;
}

char *wr_pack_tar_chapter(const char *path, const char *book, const char *chapter,
                          bool *plain, size_t *length) {
    *length = 0;
    if (plain) *plain = false;
    FILE *file = fopen(path, "rb");
    if (!file) return NULL;
    uint8_t header[512];
    unsigned heads = 0, bodies = 0;
    long single_offset = -1;
    unsigned long long single_size = 0;
    bool single_plain = false;
    char *data = NULL;
    while (heads < 512 && fread(header, 1, sizeof(header), file) == sizeof(header)) {
        if (!memcmp(header, "\0\0\0\0\0\0\0\0", 8)) break;
        tar_head_t meta;
        if (!tar_head(header, sizeof(header), &meta)) break;
        ++heads;
        const bool body = (meta.type == '0' || meta.type == 0) && meta.size > 0;
        const long body_offset = ftell(file);
        if (body && tar_body_name(meta.name, book, chapter)) {
            ++bodies;
            if (bodies == 1) {
                single_offset = body_offset;
                single_size = meta.size;
                single_plain = strlen(meta.name) >= 4 &&
                    !strcasecmp(meta.name + strlen(meta.name) - 4, ".txt");
            }
            if (tar_score(meta.name, book, chapter) >= 3) {
                char *buffer = heap_caps_malloc((size_t)meta.size + 1, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
                if (buffer && fread(buffer, 1, (size_t)meta.size, file) == (size_t)meta.size) {
                    buffer[meta.size] = 0;
                    data = buffer;
                    *length = (size_t)meta.size;
                    if (plain) *plain = strlen(meta.name) >= 4 &&
                        !strcasecmp(meta.name + strlen(meta.name) - 4, ".txt");
                } else {
                    free(buffer);
                }
                break;
            }
        }
        if (fseek(file, (long)(meta.size + ((512 - meta.size % 512) % 512)), SEEK_CUR) != 0) break;
    }
    if (!data && bodies == 1 && single_offset >= 0) {
        if (fseek(file, single_offset, SEEK_SET) == 0) {
            char *buffer = heap_caps_malloc((size_t)single_size + 1, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
            if (buffer && fread(buffer, 1, (size_t)single_size, file) == (size_t)single_size) {
                buffer[single_size] = 0;
                data = buffer;
                *length = (size_t)single_size;
                if (plain) *plain = single_plain;
            } else {
                free(buffer);
            }
        }
    }
    fclose(file);
    if (!data) wr_error_set("缓存失败：章节包内没有可识别的正文条目");
    return data;
}


static const pack_entry_t *zip_find_name(pack_zip_t *z, const char *name) {    for (unsigned i = 0; i < z->count; ++i)
        if (z->entries[i].name && !strcmp(z->entries[i].name, name)) return &z->entries[i];
    return NULL;
}

static bool pack_append(char **out, size_t *used, size_t *cap, const char *data, size_t len) {
    if (!len) return true;
    if (*used + len > PACK_OUT_MAX) return false;
    if (*used + len > *cap) {
        size_t next = *cap ? *cap : 65536;
        while (next < *used + len) next <<= 1;
        if (next > PACK_OUT_MAX) next = PACK_OUT_MAX;
        char *grown = heap_caps_realloc(*out, next + 1, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (!grown) return false;
        *out = grown;
        *cap = next;
    }
    memcpy(*out + *used, data, len);
    *used += len;
    (*out)[*used] = 0;
    return true;
}

char *wr_pack_encrypted_chapter(const char *path, const char *book, const char *chapter,
                                const char *vid, const char *encrypt_key, bool *plain,
                                size_t *length) {
    *length = 0;
    if (plain) *plain = false;
    pack_zip_t zip;
    if (!zip_open_encrypted(path, &zip)) { wr_error_set("章节包解析失败"); return NULL; }
    char password[256];
    if (!derive_password(vid, encrypt_key, password, sizeof(password))) password[0] = 0;

    char *info = NULL;
    size_t info_len = 0;
    for (unsigned i = 0; i < zip.count; ++i) {
        const char *name = zip.entries[i].name;
        if (name && strlen(name) >= 8 && !strcasecmp(name + strlen(name) - 8, "info.txt")) {
            info = zip_entry_extract(&zip, &zip.entries[i], password, &info_len);
            if (info) break;
        }
    }
    char *out = NULL;
    size_t used = 0, cap = 0;
    bool ok = false;
    bool paid = false;
    if (info && info_len) {
        /* 归档 §6.6：info.txt 可能带 UTF-8 BOM，先剥掉再交给 cJSON。 */
        if (info_len >= 3 && info[0] == '\xEF' && info[1] == '\xBB' && info[2] == '\xBF') {
            memmove(info, info + 3, info_len - 3);
            info_len -= 3;
        }
        cJSON *root = cJSON_ParseWithOpts(info, NULL, true);
        cJSON *hit = root ? json_find_uid(root, chapter) : NULL;
        if (hit) {
            const cJSON *paid_field = cJSON_GetObjectItemCaseSensitive(hit, "paid");
            paid = cJSON_IsTrue(paid_field) || (cJSON_IsNumber(paid_field) && paid_field->valueint == 1);
        }
        const cJSON *files = hit ? cJSON_GetObjectItemCaseSensitive(hit, "files") : NULL;
        if (cJSON_IsArray(files)) {
            ok = true;
            for (const cJSON *item = files->child; item && ok; item = item->next) {
                if (!cJSON_IsString(item) || !item->valuestring) { ok = false; break; }
                const pack_entry_t *e = zip_find_name(&zip, item->valuestring);
                size_t part = 0;
                char *data = e ? zip_entry_extract(&zip, e, password, &part) : NULL;
                if (!data) {
                    ESP_LOGW(PACK_TAG, "epub 分片缺失 file=%s", item->valuestring);
                    ok = false;
                    break;
                }
                ok = pack_append(&out, &used, &cap, data, part);
                if (data && strlen(item->valuestring) >= 4 &&
                    !strcasecmp(item->valuestring + strlen(item->valuestring) - 4, ".txt")) {
                    if (plain) *plain = true;
                }
                free(data);
            }
        }
        if (root) cJSON_Delete(root);
    }
    free(info);
    if (!ok || used <= 8) {
        free(out);
        out = NULL;
        used = 0;
        /* TXT/网文：条目名 ^<bookId>_<uid>([_.].*)?$，优先 _s → _o → 唯一文件。 */
        const pack_entry_t *best = NULL;
        int score = -1;
        size_t prefix_len = strlen(book);
        for (unsigned i = 0; i < zip.count; ++i) {
            const char *name = zip.entries[i].name;
            if (!name || strncmp(name, book, prefix_len) || name[prefix_len] != '_') continue;
            const char *rest = name + prefix_len + 1;
            size_t ulen = strcspn(rest, "_.");
            if (ulen != strlen(chapter) || strncmp(rest, chapter, ulen)) continue;
            const char *suffix = rest + ulen;
            int candidate = 0;
            if (!strcmp(suffix, "_s") || !strncmp(suffix, "_s.", 3)) candidate = 2;
            else if (!strcmp(suffix, "_o") || !strncmp(suffix, "_o.", 3)) candidate = 1;
            if (candidate > score) { score = candidate; best = &zip.entries[i]; }
        }
        if (best) {
            size_t part = 0;
            out = zip_entry_extract(&zip, best, password, &part);
            if (out) {
                used = part;
                if (plain) *plain = !strcasecmp(best->name + strlen(best->name) - 4, ".txt");
            }
        }
    }
    zip_close(&zip);
    if (!out || used <= 8) {
        free(out);
        wr_error_set(paid ? "付费章节，仅可试读" : "缓存失败：章节包内没有可识别的正文条目");
        return NULL;
    }
    *length = used;
    return out;
}
