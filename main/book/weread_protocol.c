/* SPDX-License-Identifier: MIT
 * Protocol details adapted from CrossMux WeReadWebApi (commit efee672).
 * The original notice is in licenses/CrossMux-MIT.txt.
 */
#include "weread_internal.h"
#include "esp_timer.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_rom_md5.h"
#include "psa/crypto.h"

static void hex_bytes(const uint8_t *data, unsigned count, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (unsigned i = 0; i < count; ++i) {
        out[2*i] = hex[data[i] >> 4];
        out[2*i+1] = hex[data[i] & 15];
    }
    out[2*count] = 0;
}

static void md5(const void *data, size_t length, char out[33]) {
    md5_context_t context;
    uint8_t digest[16];
    esp_rom_md5_init(&context);
    esp_rom_md5_update(&context, data, length);
    esp_rom_md5_final(digest, &context);
    hex_bytes(digest, sizeof(digest), out);
}

static bool encode_id(const char *id, char out[128]) {
    if (!wr_safe(id) || strlen(id) >= WR_ID) return false;
    char hash[33];
    md5(id, strlen(id), hash);
    bool numeric = strspn(id, "0123456789") == strlen(id);
    int used = snprintf(out, 128, "%.3s%c2%.2s", hash, numeric ? '3' : '4', hash+30);
    if (numeric) {
        for (size_t i = 0, n = strlen(id); i < n; i += 9) {
            unsigned number = 0;
            for (size_t j = i; j < n && j < i+9; ++j) number = number*10 + (unsigned)(id[j]-'0');
            char chunk[12];
            int length = snprintf(chunk, sizeof(chunk), "%x", number);
            used += snprintf(out+used, 128-used, "%s%02x%s", i ? "g" : "", length, chunk);
        }
    } else {
        used += snprintf(out+used, 128-used, "%02x", (unsigned)strlen(id)*2);
        hex_bytes((const uint8_t *)id, strlen(id), out+used);
        used += strlen(id)*2;
    }
    if (used < 20) {
        memcpy(out+used, hash, 20-used);
        used = 20;
    }
    md5(out, (size_t)used, hash);
    memcpy(out+used, hash, 3);
    out[used+3] = 0;
    return true;
}

static void sign_query(const char *query, char signature[12]) {
    uint32_t a = 0x15051505, b = a;
    size_t n = strlen(query);
    for (size_t i = n; i > 1; i -= 2) {
        a = (a ^ ((uint32_t)(uint8_t)query[i-1] << ((n-i+1)%30))) & 0x7fffffff;
        b = (b ^ ((uint32_t)(uint8_t)query[i-2] << ((i-1)%30))) & 0x7fffffff;
    }
    snprintf(signature, 12, "%lx", (unsigned long)(a+b));
}

static bool field(const char *html, const char *key, char *out, size_t cap) {
    char match[24];
    snprintf(match, sizeof(match), "\"%s\"", key);
    const char *p = html;
    while ((p = strstr(p, match))) {
        p += strlen(match);
        while (isspace((unsigned char)*p)) ++p;
        if (*p != ':') continue;
        do { ++p; } while (isspace((unsigned char)*p));
        if (*p != '"') continue;
        const char *end = strchr(++p, '"');
        if (end && end > p && (size_t)(end-p) < cap) {
            memcpy(out, p, end-p);
            out[end-p] = 0;
            if (wr_safe(out)) return true;
        }
    }
    out[0] = 0;
    return false;
}

typedef struct {
    wr_reader_t *reader;
    /* 尾部 512 字节用于跨块的键名接续，正文区按一次读满一整块来开。 */
    /* The trailing 512 bytes carry a key split across two reads; the body part fits one full
     * read unit. */
    char window[512 + WR_FIELD_CHUNK + 1];
    size_t tail;
} reader_scan_t;

static bool reader_fields_chunk(const char *data, size_t length, void *context) {
    reader_scan_t *scan = context;
    wr_reader_t *reader = scan->reader;
    // 契约外的块长直接拒绝：宁可少一次解析，也不能把调用方的缓冲写穿。
    // Reject out-of-contract lengths: a missed parse is better than writing past the buffer.
    if (length > WR_FIELD_CHUNK) return false;
    memcpy(scan->window + scan->tail, data, length);
    size_t size = scan->tail + length;
    scan->window[size] = 0;
    if (!reader->ps[0]) field(scan->window, "psvts", reader->ps, sizeof(reader->ps));
    if (!reader->pc[0]) field(scan->window, "pclts", reader->pc, sizeof(reader->pc));
    if (!reader->token[0]) field(scan->window, "token", reader->token, sizeof(reader->token));
    // 中文：进度上报必须使用 psvts；pclts 与 token 可由 send_position 补齐，无需读完整页。
    // English: Progress upload requires psvts; send_position supplies pclts and token fallbacks,
    // so stop before draining the full reader HTML.
    if (reader->ps[0]) return true;
    scan->tail = size < 512 ? size : 512;
    memmove(scan->window, scan->window + size - scan->tail, scan->tail);
    return false;
}

/* App 通道不存在 /web/reader 这个页面，referer 已无意义：留空串，插图解析只认绝对 URL。
 * There is no reader page on the App channel; keep it empty so only absolute image URLs resolve. */
bool wr_reader_referer_for(const char *book, const char *chapter, char *out, size_t cap) {
    (void)book; (void)chapter;
    if (out && cap) out[0] = 0;
    return true;
}

bool wr_reader(const char *book, const char *chapter, wr_reader_t *reader) {
    if (!reader) return false;
    memset(reader, 0, sizeof(*reader));
    (void)book; (void)chapter;
    return wr_app_logged_in();
}

/*
 * 章节正文：App 通道一次 /book/chapterdownload 就落一个 zip/tar，包内本章条目解出来即可，
 * 不再有 e_0/e_1/e_3 分片、xor 解码与 md5 校验那一套。
 * The App channel returns one zip/tar per chapter; the e_0/e_1/e_3 shards, XOR decode and MD5
 * verification are gone with the web channel.
 */
char *wr_chapter_content(const char *book, const char *chapter, const wr_reader_t *reader,
                         const char *workspace, bool *plain, size_t *length, int64_t deadline_us) {
    if (!plain || !length) return NULL;
    *plain = false;
    *length = 0;
    (void)reader;
    return wr_app_chapter(book, chapter, workspace, plain, length, deadline_us);
}

static bool unsigned_field(const cJSON *object, const char *key, unsigned *value) {
    char text[20];
    if (!wr_value(cJSON_GetObjectItemCaseSensitive(object, key), text, sizeof(text))) return false;
    char *end;
    unsigned long long n = strtoull(text, &end, 10);
    if (!*text || *end || n > UINT32_MAX) return false;
    *value = (unsigned)n;
    return true;
}

bool wr_remote_position_with_chapters(const char *id, wr_chapter_t *chapter, unsigned *offset, unsigned *pct,
                                      const wr_chapter_t *known_chapters, unsigned known_count, bool *absent) {
    char path[120];
    if (absent) *absent = false;
    if (!wr_safe(id)) return false;
    snprintf(path, sizeof(path), "/book/getprogress?bookId=%s", id);
    cJSON *response = wr_json(path, NULL);
    const cJSON *root = cJSON_GetObjectItemCaseSensitive(response, "data");
    if (!cJSON_IsObject(root)) root = response;
    const cJSON *book = cJSON_GetObjectItemCaseSensitive(root, "book");
    if (!cJSON_IsObject(book)) book = root;
    memset(chapter, 0, sizeof(*chapter));
    bool ok = wr_value(cJSON_GetObjectItemCaseSensitive(book, "chapterUid"), chapter->id, sizeof(chapter->id)) &&
        wr_safe(chapter->id) && unsigned_field(book, "chapterOffset", offset) &&
        unsigned_field(book, "progress", pct) && *pct <= 100;
    if (ok && !unsigned_field(book, "chapterIdx", &chapter->index)) {
        bool found = false;
        for (unsigned i = 0; known_chapters && i < known_count; ++i) {
            if (!strcmp(known_chapters[i].id, chapter->id)) {
                chapter->index = known_chapters[i].index;
                found = true;
                break;
            }
        }
        if (known_chapters) ok = found;
        else {
            char query[100];
            snprintf(query, sizeof(query), "{\"bookIds\":[\"%s\"]}", id);
            cJSON *toc = wr_json("/book/chapterInfos", query);
            const cJSON *updated = cJSON_GetObjectItemCaseSensitive(toc, "updated");
            const cJSON *item = cJSON_GetArrayItem(updated, 0);
            const cJSON *chapters = cJSON_GetObjectItemCaseSensitive(item, "chapterInfos");
            const cJSON *entry;
            ok = false;
            cJSON_ArrayForEach(entry, chapters) {
                char uid[WR_ID];
                if (wr_value(cJSON_GetObjectItemCaseSensitive(entry, "chapterUid"), uid, sizeof(uid)) && !strcmp(uid, chapter->id)) {
                    ok = unsigned_field(entry, "chapterIdx", &chapter->index);
                    break;
                }
            }
            cJSON_Delete(toc);
        }
    }
    if (!ok && response) {
        const cJSON *err = cJSON_GetObjectItemCaseSensitive(response, "errCode");
        if (!err) err = cJSON_GetObjectItemCaseSensitive(response, "errcode");
        ESP_LOGW("WEREAD", "cloud progress fields unavailable root_type=%d data_type=%d book_type=%d err_type=%d",
                 response->type, root ? root->type : 0, book ? book->type : 0, err ? err->type : 0);
        // 请求拿到了应答、只是里面没有进度字段：这是"云端还没有读这本书"，不是网络故障。
        // A parsed response without the fields means the book was never read, not a failure.
        if (absent) *absent = true;
        if (!wr_error_message() || !strcmp(wr_error_message(), "操作失败，请检查网络后重试"))
            wr_error_set("微信读书云端尚无可用阅读进度或进度数据格式已变化");
    }
    cJSON_Delete(response);
    return ok;
}

bool wr_remote_position(const char *id, wr_chapter_t *chapter, unsigned *offset, unsigned *pct) {
    return wr_remote_position_with_chapters(id, chapter, offset, pct, NULL, 0, NULL);
}

static void web_app_id(char id[40]) {
    char lengths[13] = {0};
    unsigned count = 0, hash = 0;
    for (const char *p = WR_AGENT; *p; ++p) hash = (hash*131u + (uint8_t)*p) & 0x7fffffff;
    const char *p = WR_AGENT;
    while (*p && count < 12) {
        size_t n = strcspn(p, " ");
        lengths[count++] = (char)('0'+n%10);
        p += n;
        if (*p) ++p;
    }
    snprintf(id, 40, "wb%sh%u", lengths, hash);
}

/*
 * 上报只走 POST /book/read 的 App 形态：下划线 payload + GenSignature(guest, random, ts, payload)。
 * 网页版的 appId/b/c/ci/co/ct/pc/pr/ps/rn/sg/ts + sign_query 全部废弃。
 * Upload is App-only now: the underscore payload signed by GenSignature(guest, random, ts, payload).
 */
static bool send_position(const char *id, const wr_chapter_t *chapter, unsigned offset, unsigned pct,
                          unsigned seconds, wr_reader_t reader, bool *post_started) {
    (void)reader;
    return wr_app_report(id, chapter, offset, pct, seconds, post_started);
}

bool wr_send_position(const char *id, const wr_chapter_t *chapter, unsigned offset, unsigned pct) {
    if (!wr_app_logged_in()) return false;
    return send_position(id, chapter, offset, pct, 0, (wr_reader_t){0}, NULL);
}

bool wr_send_duration(const char *id, const wr_chapter_t *chapter, unsigned offset, unsigned pct,
                      unsigned seconds, const wr_reader_t *reader, bool *post_started) {
    return send_position(id, chapter, offset, pct, seconds, *reader, post_started);
}
