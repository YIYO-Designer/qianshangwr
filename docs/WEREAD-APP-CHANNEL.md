# 微读 App 通道接入方案（Kiikoread 固件）

> 依据：`微读App通道接口归档.md`（App 10.2.2 逆向）。本文只记录**落到本仓库**的部分：现状差异、
> 已验证的实测结论、逐文件改造清单、以及三个还没法离线确认的参数。
> 归档原文留在 `docs/` 之外，避免和实现细节混淆；需要参数细节直接查它。

## 1. 现状：仓库用的是网页通道

| 位置 | 现在 | 说明 |
|---|---|---|
| `weread_internal.h` | `WR_HOST https://weread.qq.com` | 网页版域 |
| `weread.c` `login()` | `/api/auth/getLoginUid` + `/web/confirm?uid=` 扫码 → 轮询 `/api/auth/getLoginInfo` | 扫码页是 URL，二维码由 `ui_wifi_qr` 从文本生成 |
| `weread.c` 会话 | Cookie `wr_vid / wr_skey / wr_ql=0 / wr_rt`，续期 `/web/login/renewal` | |
| `weread.c` 书架 | `GET /web/shelf/sync` | |
| `weread_epub.c` 目录 | `POST /web/book/chapterInfos {"bookIds":[…]}` | 无 `bookVersion` |
| `weread_protocol.c` 正文 | 读 `/web/reader/<enc(b)>k<enc(c)>` 抓 `ps/pc/token`，再取 `e_0/e_1/e_3` 或 `t_0/t_1` 分片，MD5 校验后 base64 解码 | 每章多一次 ~900 KB 页面 |
| `weread_protocol.c` 进度 | `GET /web/book/getProgress?bookId=` | |
| `weread_protocol.c` 上报 | `POST /web/book/read`，`s=sign_query(query)` | |

App 通道不是同一套：域是 `i.weread.qq.com`，鉴权走请求头 `accessToken/vid`，签名是
`libencrypt.so` 的 `GenSignature`，正文走 `chapterdownload` 直接给包（不再需要阅读页）。

## 2. 已验证的实测结论（2026-11-28，公网直连）

1. `https://i.weread.qq.com` 可达，`GET /feature?synckey=0` 带归档 UA 直接 200，`check_signature: 1`
   ——签名是强校验，不能指望省略。
2. `GET /wxticket?nonceStr=weread` 返回 `{signature, timeStamp, expires_in}`，秒级时间戳。
3. `GET open.weixin.qq.com/connect/sdk/qrconnect?...` 返回 `uuid` 与 `qrcode.qrcodebase64`。
   **实测该字段是 JPEG（`FF D8 FF`），不是归档里写的 PNG**；470×470。
4. 把二维码图解码后内容是纯 URL：
   `https://open.weixin.qq.com/connect/confirm?uuid=<uuid>`
   → **固件不需要 JPEG/PNG 解码**，沿用现成的 `ui_wifi_qr_prepare_text()` 画文本二维码即可，
   这一步比归档描述的路径省掉一整个图片解码器。
5. 匿名 `/feature` 里没有 `guest_token` 字段。归档说它来自 `/feature`，实测这个版本/未登录态不给；
   登录应答里也没有列。**先用空串参与签名，登录后再从 `/feature` 复核一次**（见 §4 风险 2）。

## 3. 逐文件改造清单

### 3.1 新增 `main/book/weread_sign.c/.h`（已完成，host 测试通过）

- `wr_gen_signature(elements, count, out[65])`：替换表重映射 → 追加盐 `5a6f1` → 无符号字节序排序
  → 拼接 → XOR 键左旋 + SHA-256，两轮。
- `wr_sha256_hex()`：登录首包 `sha256(ts+deviceId+random)` 与上报 `sg` 用。
- 自带 SHA-256，不依赖 PSA/mbedTLS，host 可直接跑。
- 测试：`python3 tools/weread_sign_host_test.py`，46 组（ASCII/中文/空串/1~12 元素）与归档的
  Python 参考逐条一致。
- **注意归档内部矛盾**：正文说第二轮输入是 `hex1` 的 ASCII 字节，参考代码写的是
  `mix(bytes.fromhex(mix(src)))`（32 字节摘要）。实现按参考代码走，测试也对着它；如果真机上报被拒，
  第一个要试的开关就是这里。

### 3.2 `main/book/weread_internal.h`

```c
#define WR_HOST "https://i.weread.qq.com"
#define WR_UA   "WeRead/10.2.2 WRBrand/honor Dalvik/2.1.0 (Linux; U; Android 16; AAK-AN00 Build/HONORAAK-AN00)"
#define WR_APPVER "10.2.2.10167650"
```
`wr_reader_t` 保留但语义变成“会话上下文”（`referer` 不再需要，`ps/pc/token` 只给上报留空）：

- 建议直接换成 `wr_app_ctx { vid, access_token, guest_token }`，把 `wr_reader*` 系列函数
  从 `weread_epub.c` 的调用点删掉（那一整段“复用签名”的优化在 App 通道无意义，因为不再读阅读页）。

### 3.3 `weread.c`

| 函数 | 改动 |
|---|---|
| `http_request*` 头部注入 | 加 `accessToken`、`vid`、`baseapi:36`、`appver/basever`、`osver:16`、`channelId:22`、App UA；POST 强制 `Accept-Encoding: identity`（现有 gzip 分支只对 GET 生效，需显式禁止 POST gzip） |
| Cookie 捕获/续期 | 整套 `capture_cookie`、`wr_ql`、`wr_rt`、百分号编码可以删；会话改为 NVS 里的 `vid/accessToken/refreshToken` |
| `login()` | 改为 §3.4 四步；`s_qr` 填 confirm URL，UI 不用改 |
| `renew_session()` | `POST /login`，body 同登录，`code=refreshToken`，`signature=GenSignature([guest, deviceId, ts_ms, random, refreshToken])`；`-2041` 判死号 |
| `sync_shelf()` | 解析 `{"books":[{bookId,title,author,cover,version,format,chapterCount}], "bookProgress":[…]}`；`books` 也可能在 `data.books`，两者都兼容 |
| `check_session()` | 改为 `GET /shelf/sync?synckey=0&teenmode=0` 看 errcode |
| `save_account` | 增加 `vid/access/refresh/deviceId/installId/guest_token/name` |
| `wr_progress` 上传分支 | App 通道要用 COS（§3.6），第一阶段先明确返回“暂不支持”，不要静默失败 |

### 3.4 登录（替代原 `login()`）

```text
1) GET /wxticket?nonceStr=weread            → timeStamp(秒), signature
2) GET https://open.weixin.qq.com/connect/sdk/qrconnect
        ?appid=wxab9b71ad2b90ff34&noncestr=weread&timestamp={ts}
        &scope=snsapi_userinfo,snsapi_friend&signature={signature}&scheme_data=(null)
   → uuid；卡片二维码文本 = "https://open.weixin.qq.com/connect/confirm?uuid={uuid}"
   （只带 UA，不带 token/vid，和现网行为一致）
3) 长轮询 GET https://long.open.weixin.qq.com/connect/l/qrconnect?uuid={uuid}&last={last}&f=json
   2s 一次、上限 120 次；兼容 JSON 与 window.wx_errcode=… 脚本两种形态；
   405 取 wx_code，403 终止，404 继续，last 传上一次的 wx_errcode
4) POST /login  头 accessToken:- / vid:-，body 见归档 3.4
   signature = sha256(timestamp(毫秒) + deviceId + random)
   → vid / accessToken / refreshToken / name
```

`deviceId`、`installId` 首次生成 32 位小写 hex 后写 NVS 固定；两者都进上报 body，换值等于换设备。

### 3.5 正文（替代 `wr_reader()` + `wr_chapter_content()`）

```text
GET /book/chapterdownload?bookId=&bookType=epub|txt&bookVersion=
    &chapters=<uid 逗号列表>&modernVersion=10.2.3.94
    &pf=wechat_wx-2001-android-100-weread&pfkey=pfkey&release=1&screenSize=16x9&synckey=&zoneId=1
```

- `bookVersion` 优先用目录应答的 `data[0].synckey`，其次书架 `version`，再次 `/book/info.bookVersion`。
- 返回二进制包：EPUB 是 zip、TXT 可能是 tar 或 zip。用现有 `main/book/zip_reader.c` 打开 zip；
  tar 需要一个小顺序扫描器（条目名 + 512 对齐，无压缩）。
- 取条目策略（**待实测**）：先找名字里带 `chapterUid` 的 `.html/.xhtml/.txt`；找不到且包里只有
  一个正文条目就用它；多个且都对不上就报“章节包结构不识别”，不要猜。
- 取出的 HTML 直接交给现有 `render_html()`；它已经在处理 `<img data-src>`、相对路径与插图清单，
  标准 XHTML 章节应当能直接吃下（这一点要在真机验证，见 §4 风险 1）。
- 现有 `plain` 分支留给 TXT：`render_plain()` 原样可用。
- 章节插图包（`chapterInfos.tar`）在 App 通道不存在，`bundle_load()` 会被跳过；
  EPUB 内的相对插图随 zip 一起下来，需要把 zip 里 `images/`、`OEBPS/Images/` 下的条目按文件名
  落到 `stage.images`，并改写正文里的相对 src（归档没写包内布局，按通用 EPUB 处理）。

### 3.6 备份上传（COS）

第一阶段不做。接的话按归档 §6：`/cos/getcredential?name=` → v5 签名（HMAC-SHA1，`q-header-list` 用
`;`，强制 HTTP/1.1）→ PUT → `/cos/notify?name=&path=` 轮询入库。ESP 侧只需要 HMAC-SHA1 与
`x-cos-security-token`，代码量不大，但必须实测对象名编码。

## 4. 三个没法离线确认的点

1. **章节包内部布局与是否加密**。归档说 EPUB “含 encryptKey”，但没给解密步骤。若拉下来的 HTML
   是密文（不是 `<html` 开头），现在的解析会直接失败，需要真机抓一次包再定。
2. **`guest_token` 的实际来源**。匿名 `/feature` 不给；上报签名少它可能直接被判无效。
   抓一次登录后的 `/feature` 应答即可确认字段名与是否为空。
3. **`GenSignature` 第二轮输入**（ASCII hex 还是 32 字节摘要，见 §3.1）。

## 5. 建议的落地顺序

1. `weread_sign`（已就绪）→ 并入 `main/CMakeLists.txt`。
2. 换域 + 请求头 + NVS 会话字段 + 续期（这一步就能让 `check_session`、书架在 App 通道跑通）。
3. `login()` 四步替换，二维码沿用文本绘制。
4. 目录 + `bookVersion` + `getprogress`。
5. 正文 `chapterdownload` + zip/tar 提取，替换 `wr_reader`/分片解码。
6. 上报 `/book/read`（payload 拼接 + `GenSignature`）。
7. COS 备份与其余账号类接口（资料、钱包、会员卡）按需接。

## 6. 落地状态（2026-11-28 完成改造，已合入工作树）

网页通道已整体退场，不再保留任何 `/web/*` 运行时调用。改动落点：

| 文件 | 改动 |
| --- | --- |
| `main/book/weread_app.c` | 新增。NVS 会话（vid/accessToken/refreshToken/deviceId/installId/guest_token/name）、头注入、`/wxticket`→qrconnect→长轮询→`/login`、续期、`/book/chapterInfos` 版本落盘、`/book/chapterdownload` 取包解 zip/tar、`/book/read` 上报 |
| `main/book/weread.c` | 头注入两处改为 App 头（无 Cookie/Referer/Origin）；`login()`/`renew_session()`/`sync_shelf()`/`check_session()` 全部换 App 端点；`wr_http_report` 指向 `/book/read`；退出时清 App 会话；`wr_qr_show` 在扫码前把二维码文本交给 UI |
| `main/book/weread_protocol.c` | `wr_reader()` 退化为会话有效判断；`wr_chapter_content()` 委托 `wr_app_chapter()`；分片/MD5/XOR/`e_0..e_3` 解码整段删除；上报改 `GenSignature` 下划线 payload；进度改 `/book/getprogress` |
| `main/book/weread_epub.c` | 目录请求带 `synckeys/teenmode`，`data[0].synckey` 写 `bookVersion`，供 `chapterdownload` 使用 |
| `main/CMakeLists.txt` | 加入 `book/weread_app.c`、`book/weread_sign.c` |

已做的本地校验：`weread_app.c` 用 `gcc -Wall -Wextra -fsyntax-only` 通过（stub 头），
`tools/weread_sign_host_test.py` 46 组签名用例通过。固件整体未编译：本机无 ESP-IDF 工具链。

### 6.1 仍未闭环的两点（代码里已按"不猜"处理）

1. 章包若返回密文/非 HTML，`wr_app_chapter()` 会记录首字节并让上层报"缓存失败"，不会把密文当正文渲染。
2. `guest_token` 只在登录后从 `/feature?synckey=0` 抓取；拿不到就保持空串参与签名（与参考实现一致）。
3. EPUB 相对插图：本轮只切接口，不从章节 zip 里抽图；正文里的绝对 http(s) 插图仍走 CDN 直连。
   相对插图会缺失，这是已知缺口，不是"静默成功"。
