/* SPDX-License-Identifier: MIT
 * 微信读书 App 通道客户端（i.weread.qq.com）。
 * WeRead App-channel client for i.weread.qq.com.
 *
 * 设计原则：这一层只碰 App 通道；网页通道（weread.qq.com 的 web 接口、Cookie 与 sign_query）
 * 在本次改造中整体退场，不再保留双通道分支。
 * This layer speaks only the App channel. The web channel (weread.qq.com web endpoints, cookies and
 * sign_query) is retired by this change; there is deliberately no dual-channel switch.
 */
#include "weread_internal.h"
#include "weread_sign.h"

#include "esp_heap_caps.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "nvs.h"

#include <errno.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <zlib.h>

#include "zip_reader.h"

#define APP_TAG "WEREAD"
#define APP_PKG_MAX (24u * 1024u * 1024u)
#define APP_NVS_NS "weread"

/* 最小 JSON 字符串转义：只处理引号/反斜杠/控制字符，中文原样保留。 */
static void json_escape(char *dst, size_t cap, const char *src) {
    size_t j = 0;
    if (!dst || !cap) return;
    for (; src && *src && j + 1 < cap; ++src) {
        const unsigned char c = (unsigned char)*src;
        if (c == '"' || c == '\\') {
            if (j + 2 >= cap) break;
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c < 0x20) {
            continue;
        } else {
            dst[j++] = (char)c;
        }
    }
    dst[j] = 0;
}

typedef struct {
    char vid[WR_ID];
    char access[768];
    char refresh[768];
    char device[40];
    char install[40];
    char guest[192];
    char name[64];
} wr_app_t;

static wr_app_t s_app;
static bool s_app_loaded;
/* 登录与续期这两支请求，归档要求 accessToken/vid 都送 "-"；用标志临时压住已存会话。
 * Login and renewal must send "-" for both headers; this flag blanks the stored session
 * for the duration of those two calls only. */
static volatile bool s_blank_auth;
/* 续期单飞：归档 §1.3 要求并发请求里只允许一个线程打 /login，其余等结果。
 * Renewal is single-flight: the archive allows exactly one thread to call /login at a time. */
static StaticSemaphore_t s_renew_lock_buf;
static SemaphoreHandle_t s_renew_lock;
/* 归档 §1.3：提前 90 分钟续期、每 25 分钟保活。时间基准用单调 tick，不受 RTC 影响。
 * Archive §1.3: renew 90 minutes ahead and keep alive every 25 minutes; monotonic ticks. */
#define RENEW_PREEMPT_US (90LL * 60LL * 1000000LL)
#define RENEW_KEEPALIVE_US (25LL * 60LL * 1000000LL)
static volatile int64_t s_last_renew_us;
static StaticSemaphore_t s_app_mutex_storage;
static SemaphoreHandle_t s_app_mutex;

/* ---------------------------------------------------------------- 会话存储 */

static void app_lock(void) {
    if (!s_app_mutex) {
        s_app_mutex = xSemaphoreCreateMutexStatic(&s_app_mutex_storage);
    }
    if (s_app_mutex) (void)xSemaphoreTake(s_app_mutex, portMAX_DELAY);
}

static void app_unlock(void) {
    if (s_app_mutex) (void)xSemaphoreGive(s_app_mutex);
}

static bool nvs_string(nvs_handle_t nvs, const char *key, char *out, size_t cap) {
    size_t length = cap;
    out[0] = 0;
    return nvs_get_str(nvs, key, out, &length) == ESP_OK && out[0];
}

static void app_load(void) {
    app_lock();
    if (!s_app_loaded) {
        nvs_handle_t nvs;
        if (nvs_open(APP_NVS_NS, NVS_READONLY, &nvs) == ESP_OK) {
            (void)nvs_string(nvs, "a_vid", s_app.vid, sizeof(s_app.vid));
            (void)nvs_string(nvs, "a_atok", s_app.access, sizeof(s_app.access));
            (void)nvs_string(nvs, "a_rtok", s_app.refresh, sizeof(s_app.refresh));
            (void)nvs_string(nvs, "a_dev", s_app.device, sizeof(s_app.device));
            (void)nvs_string(nvs, "a_inst", s_app.install, sizeof(s_app.install));
            (void)nvs_string(nvs, "a_guest", s_app.guest, sizeof(s_app.guest));
            (void)nvs_string(nvs, "a_name", s_app.name, sizeof(s_app.name));
            nvs_close(nvs);
        }
        s_app_loaded = true;
    }
    app_unlock();
}

static bool app_store(void) {
    nvs_handle_t nvs;
    if (nvs_open(APP_NVS_NS, NVS_READWRITE, &nvs) != ESP_OK) return false;
    esp_err_t result = ESP_OK;
#define PUT(k, v) do { if (result == ESP_OK) result = nvs_set_str(nvs, k, v); } while (0)
    PUT("a_vid", s_app.vid);
    PUT("a_atok", s_app.access);
    PUT("a_rtok", s_app.refresh);
    PUT("a_dev", s_app.device);
    PUT("a_inst", s_app.install);
    PUT("a_guest", s_app.guest);
    PUT("a_name", s_app.name);
#undef PUT
    if (result == ESP_OK) result = nvs_commit(nvs);
    nvs_close(nvs);
    return result == ESP_OK;
}

/* 32 位小写 hex：deviceId / installId 一旦生成就固定，换值等于换设备。
 * Do not regenerate: these are the device identity for every later request. */
static void app_identity(void) {
    if (!s_app.device[0]) {
        for (unsigned i = 0; i < 32; ++i) s_app.device[i] = "0123456789abcdef"[esp_random() & 15];
        s_app.device[32] = 0;
    }
    if (!s_app.install[0]) {
        for (unsigned i = 0; i < 32; ++i) s_app.install[i] = "0123456789abcdef"[esp_random() & 15];
        s_app.install[32] = 0;
    }
}

bool wr_app_account(char *vid, size_t vcap, char *token, size_t tcap, char *name, size_t ncap) {
    app_load();
    app_lock();
    const bool ok = s_app.vid[0] && s_app.access[0];
    if (vid && vcap) snprintf(vid, vcap, "%s", s_app.vid);
    if (token && tcap) snprintf(token, tcap, "%s", s_app.access);
    if (name && ncap) snprintf(name, ncap, "%s", s_app.name);
    app_unlock();
    return ok;
}

void wr_app_logout(void) {
    app_load();
    app_lock();
    memset(s_app.access, 0, sizeof(s_app.access));
    memset(s_app.refresh, 0, sizeof(s_app.refresh));
    memset(s_app.vid, 0, sizeof(s_app.vid));
    memset(s_app.guest, 0, sizeof(s_app.guest));
    memset(s_app.name, 0, sizeof(s_app.name));
    app_unlock();
    (void)app_store();
}

bool wr_app_logged_in(void) {
    app_load();
    return s_app.vid[0] && s_app.access[0];
}

/* ---------------------------------------------------------------- 请求头 */

/*
 * 头名大小写是协议的一部分：accessToken / vid 是驼峰，其余全小写。
 * 未登录或登录/续期请求本身传 "-"，与 App 行为一致。
 * Header casing is part of the protocol; login and renewal themselves send "-".
 */
bool wr_app_headers_min(void *handle, bool post) {
    app_load();
    esp_http_client_handle_t http = handle;
    if (!http) return false;
    app_lock();
    const char *token = (!s_blank_auth && s_app.access[0]) ? s_app.access : "-";
    const char *vid = (!s_blank_auth && s_app.vid[0]) ? s_app.vid : "-";
    esp_http_client_set_header(http, "accessToken", token);
    esp_http_client_set_header(http, "vid", vid);
    app_unlock();
    esp_http_client_set_header(http, "User-Agent", WR_UA);
    esp_http_client_set_header(http, "Accept-Encoding", "identity");
    if (post) esp_http_client_set_header(http, "Content-Type", "application/json; charset=UTF-8");
    return true;
}

bool wr_app_headers(void *handle, bool post) {
    app_load();
    esp_http_client_handle_t http = handle;
    if (!http) return false;
    app_lock();
    const char *token = (!s_blank_auth && s_app.access[0]) ? s_app.access : "-";
    const char *vid = (!s_blank_auth && s_app.vid[0]) ? s_app.vid : "-";
    esp_http_client_set_header(http, "accessToken", token);
    esp_http_client_set_header(http, "vid", vid);
    app_unlock();
    esp_http_client_set_header(http, "baseapi", WR_BASEAPI);
    esp_http_client_set_header(http, "appver", WR_APPVER);
    esp_http_client_set_header(http, "basever", WR_APPVER);
    esp_http_client_set_header(http, "osver", WR_OSVER);
    esp_http_client_set_header(http, "channelId", WR_CHANNEL);
    esp_http_client_set_header(http, "User-Agent", WR_UA);
    /* POST 只认 identity：哪怕写成 gzip 也会被网关回 400。
     * POSTs accept identity only; a gzip value is answered with 400. */
    esp_http_client_set_header(http, "Accept-Encoding", "identity");
    if (post) esp_http_client_set_header(http, "Content-Type", "application/json; charset=UTF-8");
    return true;
}

/* ---------------------------------------------------------------- JSON 小工具 */

static const cJSON *obj(const cJSON *root, const char *key) {
    return cJSON_GetObjectItemCaseSensitive(root, key);
}

static bool text_of(const cJSON *field, char *out, size_t cap) {
    out[0] = 0;
    if (cJSON_IsString(field) && field->valuestring) {
        snprintf(out, cap, "%s", field->valuestring);
        return out[0] != 0;
    }
    if (cJSON_IsNumber(field)) {
        snprintf(out, cap, "%.0f", field->valuedouble);
        return true;
    }
    return false;
}

static bool num_of(const cJSON *field, unsigned long long *out) {
    if (cJSON_IsNumber(field) && field->valuedouble >= 0) { *out = (unsigned long long)field->valuedouble; return true; }
    if (cJSON_IsString(field) && field->valuestring && *field->valuestring) {
        char *end;
        unsigned long long value = strtoull(field->valuestring, &end, 10);
        if (*end == 0) { *out = value; return true; }
    }
    return false;
}

/* 错误码：-2001 / -2012 / -2013 是 token 过期，其余按业务失败处理。 */
static int errcode_of(const cJSON *root) {
    const cJSON *code = obj(root, "errcode");
    if (!code) code = obj(root, "errCode");
    return cJSON_IsNumber(code) ? code->valueint : 0;
}

static bool expired_code(int code) {
    return code == -2001 || code == -2012 || code == -2013;
}

/* ---------------------------------------------------------------- 登录 */

static unsigned app_ms(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (unsigned)((unsigned long long)tv.tv_sec * 1000ull + (unsigned)tv.tv_usec / 1000u);
}

static bool app_get(const char *path, char **body) {
    size_t length = 0;
    *body = wr_http(path, NULL, NULL, 32768, &length);
    return *body != NULL;
}

/* 微信开放平台的三支请求只带 UA，不带 token/vid 与其余指纹。 */
static char *app_wx_get(const char *url, size_t limit) {
    return wr_http(url, NULL, NULL, limit, NULL);
}

static bool app_guest_refresh(void) {
    /* /feature 在登录后可能带 guest_token；拿不到就保持原值，签名元素仍是一字不差的空串。
     * /feature may expose guest_token once logged in; if absent keep the old value. */
    char *body = NULL;
    if (!app_get("/feature?synckey=0", &body)) return false;
    cJSON *root = cJSON_ParseWithOpts(body, NULL, true);
    free(body);
    if (!root) return false;
    const cJSON *feature = obj(root, "feature");
    char guest[192];
    bool ok = text_of(obj(feature, "guest_token"), guest, sizeof(guest)) ||
              text_of(obj(root, "guest_token"), guest, sizeof(guest));
    if (ok) {
        app_lock();
        snprintf(s_app.guest, sizeof(s_app.guest), "%s", guest);
        app_unlock();
        (void)app_store();
    }
    cJSON_Delete(root);
    return ok;
}

/* /login 的公共 body；code 是 wx_code 或 refreshToken。 */
static void app_track_id(char out[37]) {
    /* 归档写 trackId 是 uuid：按 8-4-4-4-12 形状生成，每次新值。
     * The archive names a uuid for trackId: emit the 8-4-4-4-12 shape, fresh each call. */
    char hex[33];
    for (unsigned i = 0; i < 32; ++i) hex[i] = "0123456789abcdef"[esp_random() & 15];
    hex[32] = 0;
    snprintf(out, 37, "%.8s-%.4s-%.4s-%.4s-%.12s", hex, hex + 8, hex + 12, hex + 16, hex + 20);
}

static bool app_login_body(const char *code, const char *signature, const char *track,
                           unsigned random, unsigned long long timestamp, char *out, size_t cap) {
    char fresh[37];
    if (!track || !track[0]) { app_track_id(fresh); track = fresh; }
    app_lock();
    snprintf(out, cap,
             "{\"refCgi\":\"\",\"installId\":\"%s\",\"inBackground\":0,\"trackId\":\"%s\","
             "\"timestamp\":%llu,\"isFromQrcode\":0,\"deviceId\":\"%s\",\"deviceType\":2,"
             "\"code\":\"%s\",\"deviceName\":\"Android\",\"signature\":\"%s\",\"wxToken\":1,"
             "\"isAutoLogout\":0,\"appFirstInstall\":0,\"random\":%u}",
             s_app.install, track, timestamp, s_app.device, code, signature, random);
    app_unlock();
    return true;
}

static bool app_save_login(const cJSON *root) {
    const cJSON *data = obj(root, "data");
    if (!cJSON_IsObject(data)) data = root;
    char vid[WR_ID] = {0}, access[768] = {0}, refresh[768] = {0}, name[64] = {0};
    bool ok = text_of(obj(data, "vid"), vid, sizeof(vid)) ||
              text_of(obj(data, "webLoginVid"), vid, sizeof(vid));
    ok = ok && text_of(obj(data, "accessToken"), access, sizeof(access));
    (void)text_of(obj(data, "refreshToken"), refresh, sizeof(refresh));
    (void)text_of(obj(data, "name"), name, sizeof(name));
    if (!ok) return false;
    app_lock();
    snprintf(s_app.vid, sizeof(s_app.vid), "%s", vid);
    snprintf(s_app.access, sizeof(s_app.access), "%s", access);
    if (refresh[0]) snprintf(s_app.refresh, sizeof(s_app.refresh), "%s", refresh);
    if (name[0]) snprintf(s_app.name, sizeof(s_app.name), "%s", name);
    app_unlock();
    (void)app_store();
    return true;
}

bool wr_app_login(char *qr, size_t cap) {
    app_load();
    app_identity();
    (void)app_store();
    if (qr && cap) qr[0] = 0;

    /* 1) 取 ticket */
    char *body = NULL;
    if (!app_get("/wxticket?nonceStr=weread", &body)) return false;
    cJSON *root = cJSON_ParseWithOpts(body, NULL, true);
    free(body);
    if (!root) return false;
    char stamp[24] = {0}, signature[64] = {0};
    bool ok = text_of(obj(root, "timeStamp"), stamp, sizeof(stamp)) &&
              text_of(obj(root, "signature"), signature, sizeof(signature));
    cJSON_Delete(root);
    if (!ok) { wr_error_set("登录失败：无法获取扫码票据"); return false; }

    /* 2) 换二维码 uuid */
    char url[768];
    snprintf(url, sizeof(url),
             "https://open.weixin.qq.com/connect/sdk/qrconnect?appid=%s&noncestr=weread"
             "&timestamp=%s&scope=snsapi_userinfo,snsapi_friend&signature=%s&scheme_data=(null)",
             WR_WX_APPID, stamp, signature);
    char *qr_body = app_wx_get(url, 65536);
    if (!qr_body) { wr_error_set("登录失败：无法获取二维码"); return false; }
    root = cJSON_ParseWithOpts(qr_body, NULL, true);
    free(qr_body);
    if (!root) { wr_error_set("登录失败：二维码应答无法解析"); return false; }
    char uuid[64] = {0};
    ok = text_of(obj(root, "uuid"), uuid, sizeof(uuid));
    cJSON_Delete(root);
    if (!ok) { wr_error_set("登录失败：二维码应答缺少 uuid"); return false; }
    /* 二维码内容是纯文本 URL（实测由 JPEG 解码所得），沿用现成的文本二维码绘制。
     * The QR payload is this plain URL (measured by decoding the returned JPEG); the firmware
     * keeps drawing a text QR and never needs an image decoder. */
    if (qr && cap) snprintf(qr, cap, "https://open.weixin.qq.com/connect/confirm?uuid=%s", uuid);
    wr_qr_show(qr);

    /* 3) 长轮询：2 秒一次，最多 120 次；兼容 JSON 与脚本两种应答 */
    char poll[768];
    unsigned last = 0;
    char code[256] = {0};
    for (unsigned attempt = 0; attempt < 120 && !wr_cancelled(); ++attempt) {
        vTaskDelay(pdMS_TO_TICKS(2000));
        snprintf(poll, sizeof(poll),
                 "https://long.open.weixin.qq.com/connect/l/qrconnect?uuid=%s&last=%u&f=json",
                 uuid, last);
        char *poll_body = app_wx_get(poll, 4096);
        if (!poll_body) continue;
        cJSON *poll_json = cJSON_ParseWithOpts(poll_body, NULL, true);
        unsigned errcode = 0;
        if (poll_json) {
            unsigned long long value = 0;
            if (num_of(obj(poll_json, "wx_errcode"), &value)) errcode = (unsigned)value;
            char wx_code[256];
            if (text_of(obj(poll_json, "wx_code"), wx_code, sizeof(wx_code)))
                snprintf(code, sizeof(code), "%s", wx_code);
            cJSON_Delete(poll_json);
        } else {
            const char *mark = strstr(poll_body, "wx_errcode=");
            if (mark) errcode = (unsigned)atoi(mark + strlen("wx_errcode="));
            mark = strstr(poll_body, "wx_code='");
            if (!mark) mark = strstr(poll_body, "wx_code=\"");
            if (mark) {
                const char quote = mark[strlen("wx_code=")];
                const char *begin = mark + strlen("wx_code=") + 1;
                const char *end = strchr(begin, quote);
                if (end && (size_t)(end - begin) < sizeof(code))
                    snprintf(code, sizeof(code), "%.*s", (int)(end - begin), begin);
            }
        }
        free(poll_body);
        last = errcode;
        if (errcode == 403) { wr_error_set("扫码已取消或二维码已过期"); return false; }
        if (errcode == 405 && code[0]) break;
    }
    if (!code[0]) { wr_error_set("登录超时，请重新扫码"); return false; }

    /* 4) 用 code 换 token：首包签名是 sha256(ts毫秒 + deviceId + random)，不是 GenSignature */
    unsigned random = esp_random() % 1000;
    const unsigned long long timestamp = app_ms();
    char text[96], first_sig[65], login_body[1400];
    snprintf(text, sizeof(text), "%llu%s%u", timestamp, s_app.device, random);
    if (!wr_sha256_hex(text, first_sig)) { wr_error_set("登录失败：签名计算失败"); return false; }
    app_login_body(code, first_sig, uuid, random, timestamp, login_body, sizeof(login_body));
    s_blank_auth = true;
    body = wr_http("/login", login_body, NULL, 32768, NULL);
    s_blank_auth = false;
    if (!body) { wr_error_set("登录失败：换取登录态失败"); return false; }
    root = cJSON_ParseWithOpts(body, NULL, true);
    free(body);
    if (!root) { wr_error_set("登录失败：登录应答无法解析"); return false; }
    const int errcode = errcode_of(root);
    ok = app_save_login(root);
    cJSON_Delete(root);
    if (!ok) {
        wr_error_set(errcode == -2041 ? "登录失败：登录凭据已作废，请重新扫码" :
                                       "登录失败：服务端未返回登录态");
        return false;
    }
    s_last_renew_us = esp_timer_get_time();
    (void)app_guest_refresh();
    ESP_LOGI(APP_TAG, "login ok vid=%s name=%s", s_app.vid, s_app.name);
    return true;
}

static bool renew_locked(void);

bool wr_app_renew(void) {
    if (!s_renew_lock) s_renew_lock = xSemaphoreCreateMutexStatic(&s_renew_lock_buf);
    if (s_renew_lock) (void)xSemaphoreTake(s_renew_lock, portMAX_DELAY);
    app_load();
    bool ok;
    const int64_t now = esp_timer_get_time();
    if (s_last_renew_us && now - s_last_renew_us < 60000000LL && s_app.access[0]) {
        /* 一分钟内已经有人续过：后来者直接拿这次结果，不再打一次 /login。
         * Renewed within the last minute: reuse that result instead of a second /login. */
        ok = true;
    } else {
        ok = renew_locked();
    }
    if (s_renew_lock) (void)xSemaphoreGive(s_renew_lock);
    return ok;
}

/* 归档 §1.3 的请求前检查：过期标记置位且距上次续期超过 90 分钟，先续再发。 */
bool wr_app_preflight(bool expired) {
    if (!expired) return true;          /* 未过期就不碰 NVS，正常请求零额外开销 */
    app_load();
    if (!s_app.vid[0] || !s_app.access[0]) return true;
    const int64_t now = esp_timer_get_time();
    if (!s_last_renew_us) { s_last_renew_us = now; return true; }
    if (expired && now - s_last_renew_us >= RENEW_PREEMPT_US) return wr_app_renew();
    return true;
}

/* 归档 §1.3 的 ensureAlive(force=true) 等价物：由 worker 每分钟调一次，25 分钟才真正发请求。 */
void wr_app_maintain(void) {
    app_load();
    if (!s_app.vid[0] || !s_app.access[0]) return;
    const int64_t now = esp_timer_get_time();
    if (!s_last_renew_us) { s_last_renew_us = now; return; }
    if (now - s_last_renew_us >= RENEW_KEEPALIVE_US) (void)wr_app_renew();
}

static bool renew_locked(void) {
    app_load();
    if (!s_app.refresh[0]) return false;
    unsigned random = esp_random() % 1000;
    const unsigned long long timestamp = app_ms();
    char random_text[8], stamp_text[24], signature[65], body[1400];
    snprintf(random_text, sizeof(random_text), "%u", random);
    snprintf(stamp_text, sizeof(stamp_text), "%llu", timestamp);
    const char *elements[5] = {s_app.guest, s_app.device, stamp_text, random_text, s_app.refresh};
    if (!wr_gen_signature(elements, 5, signature)) return false;
    app_login_body(s_app.refresh, signature, NULL, random, timestamp, body, sizeof(body));
    s_blank_auth = true;
    char *response = wr_http("/login", body, NULL, 32768, NULL);
    s_blank_auth = false;
    if (!response) return false;
    cJSON *root = cJSON_ParseWithOpts(response, NULL, true);
    free(response);
    if (!root) return false;
    const int errcode = errcode_of(root);
    bool ok = app_save_login(root);
    cJSON_Delete(root);
    if (!ok) {
        if (errcode == -2041) {
            app_lock();
            memset(s_app.access, 0, sizeof(s_app.access));
            app_unlock();
            (void)app_store();
            wr_error_set("登录已失效，请重新扫码");
        }
        return false;
    }
    s_last_renew_us = esp_timer_get_time();
    ESP_LOGI(APP_TAG, "session renewed vid=%s", s_app.vid);
    return true;
}

/* ---------------------------------------------------------------- 书籍元信息 */

static bool meta_path(const char *book, char out[WR_PATH]) {
    if (!wr_safe(book)) return false;
    int n = snprintf(out, WR_PATH, WR_DIR "/meta/%s.txt", book);
    return n > 0 && n < WR_PATH;
}

bool wr_app_meta_set(const char *book, uint32_t version, const char *format) {
    char path[WR_PATH];
    if (!book || !book[0] || !meta_path(book, path)) return false;
    (void)mkdir(WR_DIR, 0777);
    (void)mkdir(WR_DIR "/meta", 0777);
    FILE *file = fopen(path, "wb");
    if (!file) return false;
    bool ok = fprintf(file, "%u\n%s\n", version, format && *format ? format : "epub") > 0;
    if (fclose(file)) ok = false;
    return ok;
}

bool wr_app_meta_get(const char *book, uint32_t *version, char *format, size_t cap) {
    char path[WR_PATH];
    if (version) *version = 0;
    if (format && cap) format[0] = 0;
    if (!book || !book[0] || !meta_path(book, path)) return false;
    FILE *file = fopen(path, "rb");
    if (!file) return false;
    char text[64] = {0};
    size_t n = fread(text, 1, sizeof(text) - 1, file);
    fclose(file);
    text[n] = 0;
    char *end;
    unsigned long value = strtoul(text, &end, 10);
    if (version) *version = (uint32_t)value;
    char *line = strchr(text, '\n');
    if (line && format && cap) {
        ++line;
        size_t length = strcspn(line, "\r\n");
        if (length >= cap) length = cap - 1;
        memcpy(format, line, length);
        format[length] = 0;
    }
    return value > 0;
}

bool wr_app_book_info(const char *book, uint32_t *version, char *format, size_t cap) {
    char path[128];
    snprintf(path, sizeof(path), "/book/info?bookId=%s", book);
    char *body = NULL;
    if (!app_get(path, &body)) return false;
    cJSON *root = cJSON_ParseWithOpts(body, NULL, true);
    free(body);
    if (!root) return false;
    const cJSON *data = obj(root, "data");
    if (!cJSON_IsObject(data)) data = obj(root, "book");
    if (!cJSON_IsObject(data)) data = root;
    unsigned long long value = 0;
    char type[16] = {0};
    bool ok = num_of(obj(data, "bookVersion"), &value);
    (void)text_of(obj(data, "format"), type, sizeof(type));
    cJSON_Delete(root);
    if (version) *version = (uint32_t)value;
    if (format && cap) snprintf(format, cap, "%s", type[0] ? type : "epub");
    if (ok) (void)wr_app_meta_set(book, (uint32_t)value, type);
    return ok;
}

static bool book_version(const char *book, uint32_t *version, char *format, size_t cap) {
    if (wr_app_meta_get(book, version, format, cap) && *version) {
        if (format && !format[0] && cap) snprintf(format, cap, "epub");
        return true;
    }
    return wr_app_book_info(book, version, format, cap);
}

/* ---------------------------------------------------------------- 章节包 */

static bool entry_matches(const char *name, const char *uid) {
    if (!name || !uid || !*uid) return false;
    const char *base = strrchr(name, '/');
    base = base ? base + 1 : name;
    const char *dot = strrchr(base, '.');
    size_t stem = dot ? (size_t)(dot - base) : strlen(base);
    if (stem == strlen(uid) && !strncmp(base, uid, stem)) return true;
    if (strstr(base, uid)) return true;
    /* 有的包按 c<index>.html 命名，兜底交给“唯一正文条目”规则。 */
    return false;
}

static bool body_name(const char *name) {
    const size_t n = strlen(name);
    static const char *const exts[] = {".html", ".xhtml", ".htm", ".txt", ".md"};
    for (size_t i = 0; i < sizeof(exts) / sizeof(exts[0]); ++i) {
        const size_t e = strlen(exts[i]);
        if (n > e && !strcasecmp(name + n - e, exts[i])) return true;
    }
    return false;
}

static char *read_text_file(const char *path, size_t *length) {
    *length = 0;
    FILE *file = fopen(path, "rb");
    if (!file) return NULL;
    fseek(file, 0, SEEK_END);
    const long size = ftell(file);
    char *data = size > 0 && size <= (long)ZIP_OUTPUT_MAX
        ? heap_caps_malloc((size_t)size + 1, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT) : NULL;
    if (data) {
        fseek(file, 0, SEEK_SET);
        if (fread(data, 1, (size_t)size, file) == (size_t)size) {
            data[size] = 0;
            *length = (size_t)size;
        } else {
            free(data);
            data = NULL;
        }
    }
    fclose(file);
    return data;
}

/* 归档 §6.1：200 的正文可能是 gzip。先还原成原始包再判定 tar/zip/HTML。 */
/* Archive §6.1: a 200 chapter body may itself be gzip; unwrap it before sniffing tar/zip/HTML. */
static bool gunzip_package(const char *path) {
    gzFile in = gzopen(path, "rb");
    if (!in) return false;
    char temp[WR_PATH];
    if (snprintf(temp, sizeof(temp), "%s.gunzip", path) >= (int)sizeof(temp)) { gzclose(in); return false; }
    FILE *out = fopen(temp, "wb");
    if (!out) { gzclose(in); return false; }
    bool ok = true;
    unsigned char *buffer = heap_caps_malloc(8192, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!buffer) { ok = false; }
    size_t total = 0;
    while (ok) {
        const int n = buffer ? gzread(in, buffer, 8192) : -1;
        if (n < 0) { ok = false; break; }
        if (n == 0) break;
        if (fwrite(buffer, 1, (size_t)n, out) != (size_t)n) { ok = false; break; }
        total += (size_t)n;
        if (total > APP_PKG_MAX) { ok = false; break; }
    }
    free(buffer);
    if (fclose(out)) ok = false;
    gzclose(in);
    if (!ok || !total) { unlink(temp); return false; }
    if (remove(path) != 0 || rename(temp, path) != 0) { unlink(temp); return false; }
    return true;
}

static char *extract_zip(const char *path, const char *uid, bool *plain, size_t *length) {
    zip_reader_t *zip = NULL;
    if (zip_open(path, &zip) != ESP_OK || !zip) return NULL;
    int hit = -1;
    unsigned bodies = 0;
    const size_t count = zip_entry_count(zip);
    for (size_t i = 0; i < count; ++i) {
        const char *name = zip_entry_name(zip, (int)i);
        if (!name || !body_name(name)) continue;
        ++bodies;
        if (hit < 0 && entry_matches(name, uid)) hit = (int)i;
    }
    if (hit < 0 && bodies == 1) {
        for (size_t i = 0; i < count; ++i) {
            const char *name = zip_entry_name(zip, (int)i);
            if (name && body_name(name)) { hit = (int)i; break; }
        }
    }
    char *data = NULL;
    if (hit >= 0) {
        const size_t size = zip_entry_size(zip, hit);
        if (size && size <= ZIP_OUTPUT_MAX) {
            data = heap_caps_malloc(size + 1, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
            if (data && zip_extract(zip, hit, data, size) == ESP_OK) {
                data[size] = 0;
                *length = size;
                const char *name = zip_entry_name(zip, hit);
                *plain = name && !strcasecmp(name + strlen(name) - 4, ".txt");
            } else {
                free(data);
                data = NULL;
            }
        }
    }
    zip_close(zip);
    if (!data) wr_error_set("缓存失败：章节包内没有可识别的正文条目");
    return data;
}

/* 归档 §6.7：TXT 正文若已经是 HTML（含 <p/<div/<body），按原样渲染，不再逐行转义。 */
/* Archive §6.7: a TXT body that already contains <p/<div/<body is rendered as HTML. */
static bool contains_html_block(const char *text) {
    static const char *const tags[] = {"<p", "<div", "<body"};
    if (!text) return false;
    for (size_t t = 0; t < sizeof(tags) / sizeof(*tags); ++t) {
        const char *tag = tags[t];
        for (const char *p = text; (p = strchr(p, '<')); ++p) {
            size_t i = 0;
            while (tag[i] && p[i] && tolower((unsigned char)p[i]) == tag[i]) ++i;
            if (!tag[i]) return true;
        }
    }
    return false;
}

/*
 * 正文下载。归档 §5 的三种自愈路径都落在这里：499 / -2063 换版本重发一次，402 + -2223 按试读
 * 报错而不是把 JSON 当 zip 解；200 但 body 不是包（常见于版本不符）也归到同一档。
 * Every self-heal from archive §5 lives here: 499/-2063 refetches the version once, 402 + -2223
 * surfaces as "paid chapter, preview only" instead of parsing JSON as a zip.
 */
char *wr_app_chapter(const char *book, const char *chapter_id, const char *workspace,
                     bool *plain, size_t *length, int64_t deadline_us) {
    if (!book || !chapter_id || !chapter_id[0] || !workspace) return NULL;
    uint32_t version = 0;
    char format[16] = {0};
    if (!book_version(book, &version, format, sizeof(format))) {
        if (!wr_error_message()[0] || strstr(wr_error_message(), "操作失败"))
            wr_error_set("缓存失败：无法确定书籍版本");
        return NULL;
    }
    char package[WR_PATH];
    if (snprintf(package, sizeof(package), "%s/chapter.pkg", workspace) >= (int)sizeof(package)) return NULL;
    for (unsigned attempt = 0; attempt < 2; ++attempt) {
        const char *type = !strcasecmp(format, "txt") ? "txt" : "epub";
        char url[640];
        snprintf(url, sizeof(url),
                 "/book/chapterdownload?bookId=%s&bookType=%s&bookVersion=%u&chapters=%s"
                 "&modernVersion=%s&pf=%s&pfkey=pfkey&release=1&screenSize=16x9&synckey=%u&zoneId=1",
                 book, type, version, chapter_id, WR_READER_API, WR_PF, version);
        size_t bytes = 0;
        if (deadline_us) {
            const int64_t ms = (deadline_us - esp_timer_get_time()) / 1000;
            if (ms <= 0) return NULL;
            wr_http_budget((unsigned)ms, false);
        }
        if (!wr_http_chapter_file(url, NULL, NULL, package, APP_PKG_MAX, &bytes) || !bytes) {
            unlink(package);
            if (!wr_error_message()[0]) wr_error_set("缓存失败：本章内容未能取回");
            return NULL;
        }
        FILE *probe = fopen(package, "rb");
        unsigned char magic[16] = {0};
        size_t sample = probe ? fread(magic, 1, sizeof(magic), probe) : 0;
        if (probe) fclose(probe);
        /* 归档 §6.1：先解 gzip，再按真实包的字节判定。 */
        if (sample >= 2 && magic[0] == 0x1f && magic[1] == 0x8b) {
            if (!gunzip_package(package)) {
                unlink(package);
                wr_error_set("缓存失败：章节 gzip 解压失败");
                return NULL;
            }
            probe = fopen(package, "rb");
            memset(magic, 0, sizeof(magic));
            sample = probe ? fread(magic, 1, sizeof(magic), probe) : 0;
            if (probe) fclose(probe);
        }
        const bool json = sample && magic[0] == '{';
        if (json) {
            /* 错误体（版本不符/付费）不是章节包：读出错误码，别交给 zip/tar 解析。 */
            FILE *error_file = fopen(package, "rb");
            char error_text[512] = {0};
            if (error_file) {
                (void)fread(error_text, 1, sizeof(error_text) - 1, error_file);
                fclose(error_file);
            }
            unlink(package);
            const bool paid = strstr(error_text, "-2223") || strstr(error_text, "NeedPay");
            const bool stale = strstr(error_text, "-2063") || strstr(error_text, "499");
            if (paid) { wr_error_set("付费章节，仅可试读"); return NULL; }
            if (stale && attempt == 0) {
                /* 归档 §5：先读 body 里的 info.bookVersion，缺失再走 /book/info。 */
                uint32_t fresh = 0;
                cJSON *root = cJSON_ParseWithOpts(error_text, NULL, true);
                const cJSON *info = root ? obj(root, "info") : NULL;
                if (!info) info = root;
                unsigned long long value = 0;
                if (info && num_of(obj((cJSON *)info, "bookVersion"), &value) && value)
                    fresh = (uint32_t)value;
                if (root) cJSON_Delete(root);
                if (!fresh) {
                    char ignored[16] = {0};
                    (void)wr_app_book_info(book, &fresh, ignored, sizeof(ignored));
                }
                if (fresh) {
                    version = fresh;
                    ESP_LOGW(APP_TAG, "chapterdownload version stale, retry with %u", version);
                    continue;
                }
            }
            wr_error_set("缓存失败：正文接口拒绝（版本不符）");
            return NULL;
        }
        char *content = NULL;
        *plain = !strcasecmp(type, "txt");
        const char *encrypt_key = wr_chapter_encrypt_key();
        if (sample >= 4 && !memcmp(magic, "PK\003\004", 4) && encrypt_key[0]) {
            /* 归档 §6.5：encryptKey 非空 = ZipCrypto 包，先 AES 解出口令再解包。 */
            content = wr_pack_encrypted_chapter(package, book, chapter_id, s_app.vid, encrypt_key,
                                                plain, length);
        } else if (sample >= 4 && !memcmp(magic, "PK\003\004", 4)) {
            content = extract_zip(package, chapter_id, plain, length);
        } else {
            /* 归档 §6.3：先按 tar 读，再按 HTML，最后按 zip（zip 已在上面按魔数分支）。 */
            content = wr_pack_tar_chapter(package, book, chapter_id, plain, length);
            if (!content && sample >= 1 && (magic[0] == '<' ||
                (sample >= 3 && magic[0] == 0xEF && magic[1] == 0xBB && magic[2] == 0xBF)))
                content = read_text_file(package, length);
        }
        unlink(package);
        if (content && *plain && contains_html_block(content)) *plain = false;
        if (content && *length < 4) { free(content); content = NULL; wr_error_set("缓存失败：本章正文为空"); }
        if (content && !*plain && content[0] != '<' && content[0] != '\xef') {
            /* 若拿到的是密文，这里就是第一个能看见的地方：不要静默当正文渲染。 */
            ESP_LOGW(APP_TAG, "chapter body is not HTML head=%02x%02x%02x", (unsigned char)content[0],
                     (unsigned char)content[1], (unsigned char)content[2]);
        }
        return content;
    }
    return NULL;
}

/* ---------------------------------------------------------------- 上报 */

static const char *hour_start(unsigned long long now) {
    static char text[24];
    snprintf(text, sizeof(text), "%llu", (now / 3600ull) * 3600ull);
    return text;
}

bool wr_app_report(const char *book, const wr_chapter_t *chapter, unsigned offset, unsigned pct,
                   unsigned seconds, bool *post_started) {
    if (!book || !chapter || !chapter->id[0]) return false;
    uint32_t version = 0;
    char format[16] = {0};
    if (!book_version(book, &version, format, sizeof(format))) return false;
    app_load();
    const unsigned long long now = (unsigned long long)time(NULL);
    if (now < 1704067200ull) return false;
    const unsigned random = esp_random() % 1000;
    const char *zone = "Asia/Shanghai";
    char random_text[8], stamp_text[24], payload[1024], signature[65], body[3000], chapter_uid[64];
    char summary[801] = "", summary_json[900];
    (void)wr_summary_get(book, chapter->id, summary, sizeof(summary));
    json_escape(summary_json, sizeof(summary_json), summary);
    snprintf(random_text, sizeof(random_text), "%u", random);
    snprintf(stamp_text, sizeof(stamp_text), "%llu", now);
    snprintf(chapter_uid, sizeof(chapter_uid), "%s", chapter->id);
    const bool numeric_uid = strspn(chapter_uid, "0123456789") == strlen(chapter_uid);
    /* payload 字段顺序不可改：vid_deviceId_appId_bookId_risk_zone_rt_tts(+每小时三元组)。
     * Field order is fixed by the server: vid_deviceId_appId_bookId_risk_zone_rt_tts(+hour runs). */
    snprintf(payload, sizeof(payload), "%s_%s_%s_%s_0_%s_%u_0", s_app.vid, s_app.device, s_app.device,
             book, zone, seconds);
    if (seconds) {
        size_t used = strlen(payload);
        snprintf(payload + used, sizeof(payload) - used, "_%s_%s_%u_0", hour_start(now), zone, seconds);
    }
    const char *elements[4] = {s_app.guest, random_text, stamp_text, payload};
    if (!wr_gen_signature(elements, 4, signature)) return false;
    char hours[200] = "";
    if (seconds) {
        snprintf(hours, sizeof(hours),
                 "{\"startOfHour\":%s,\"readingTime\":%u,\"timeZone\":\"%s\",\"ttsTime\":0}",
                 hour_start(now), seconds, zone);
    }
    for (unsigned attempt = 0; attempt < 2; ++attempt) {
        snprintf(body, sizeof(body),
                 "{\"appId\":\"%s\",\"autoTime\":0,\"bookId\":\"%s\",\"bookVersion\":%u,"
                 "\"chapterIdx\":%u,\"chapterOffset\":%u,\"chapterProgress\":0,"
                 "\"chapterUid\":%s%s%s,\"currentProgress\":1,\"deviceId\":\"%s\","
                 "\"hours\":[%s],\"installId\":\"%s\",\"isLecture\":0,\"isStoryFeed\":0,"
                 "\"lectureTextTime\":0,\"lectureTime\":0,\"novalTime\":0,\"progress\":%u,"
                 "\"random\":%u,\"readingTime\":%u,\"recordCreateTimeZone\":\"%s\",\"reviewId\":\"\","
                 "\"risk\":0,\"sourceModule\":\"unknown\",\"summary\":\"%s\",\"timestamp\":%llu,"
                 "\"ttsTime\":0,\"signature\":\"%s\",\"voiceType\":-1,\"wordCount\":0}",
                 s_app.device, book, version, chapter->index, offset,
                 numeric_uid ? "" : "\"", chapter_uid, numeric_uid ? "" : "\"", s_app.device,
                 hours, s_app.install, pct < 100 ? pct : 100, random, seconds, zone,
                 summary_json, now, signature);
        char *data = post_started ? wr_http_report(body, NULL, post_started)
                                  : wr_http("/book/read", body, NULL, 16384, NULL);
        if (!data) return false;
        cJSON *root = cJSON_ParseWithOpts(data, NULL, true);
        free(data);
        if (!root) return false;
        const cJSON *succ = obj(root, "succ");
        unsigned long long synckey = 0;
        const bool ok = (cJSON_IsTrue(succ) || (cJSON_IsNumber(succ) && succ->valueint == 1)) ||
                        (num_of(obj(root, "synckey"), &synckey) && synckey > 0);
        const int code = errcode_of(root);
        cJSON_Delete(root);
        /* 归档 §5.3：bookVersion 不符会以 -2063 拒收；刷新版本后重发一次。 */
        /* The archive rejects a stale bookVersion with -2063; refetch once and resend. */
        if (!ok && code == -2063 && attempt == 0) {
            char ignored[16] = {0};
            if (wr_app_book_info(book, &version, ignored, sizeof(ignored))) continue;
        }
        if (!ok && expired_code(code)) (void)wr_app_renew();
        return ok;
    }
    return false;
}
