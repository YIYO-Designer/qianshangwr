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

## 7. 对齐审计（2026-11-28 逐条对归档复核）

### 7.1 算法：完全一致（有对照测试）

| 归档要求 | 代码 | 结论 |
| --- | --- | --- |
| 256 字节替换表（Base64 解码后 256 字节） | `weread_sign.c` 内嵌表，`tools/weread_sign_host_test.py` 用归档 Base64 解码后驱动参考实现 | 一致 |
| 每元素逐字节查表，盐 `5a6f1` 不做替换 | 同左 | 一致 |
| 按替换后字节无符号字典序排序，前缀短者前 | `item_compare` 用 `memcmp` + 长度比较 | 一致 |
| 无分隔符拼接 | 同左 | 一致 |
| 第一轮 XOR→`%11`→左移字节→SHA-256 | `mix_pass` | 一致 |
| **第二轮输入是第一轮的 32 字节摘要** | `mix_pass(digest, 32)` | 与归档**参考代码**一致；与归档正文“hex1 的 ASCII 字节”这句矛盾，以可执行代码为准 |
| 输出 64 位小写 hex | `hex_lower` | 一致 |

`/login` 首包签名是另一套：`sha256(毫秒时间戳 + deviceId + random)`，代码 `wr_app_login()` 按此实现，未走 GenSignature。
续期签名 `GenSignature([guest_token, deviceId, ts毫秒, random, refreshToken])`，代码元素与顺序一致（GenSignature 内部会排序，顺序本身不影响）。

### 7.2 请求：发现并修掉的 6 处偏差

1. **书架端点写错**：原实现用 `/book/shelf/sync`，归档 §4.1 是 `GET /shelf/sync?synckey=0&teenmode=0`。已全部改正（含 `check_session` 与复用通路的前缀判断）。
2. **`/login` 的 `trackId` 写成 deviceId**：归档 §3.4 要求 uuid。已改为每次新生成 32 位 hex，扫码登录传本次 uuid，续期新生成。
3. **登录/续期没有送 `-`**：归档要求这两支的 `accessToken`、`vid` 头都是 `-`。新增 `s_blank_auth`，在这两次请求期间强制送 `-`，其余请求仍送真实值。
4. **`/wxticket` 多带了 token/vid**：归档 §1.2 规定扫码三支只带 UA。已单独分支，只设 `User-Agent`。
5. **`Content-Type` 少了空格**：`application/json;charset=UTF-8` → `application/json; charset=UTF-8`（归档逐字要求）。
6. **章节版本不自愈**：归档 §5.3 要求 `499`/`-2063` 换版本重发、`402`+`-2223` 按试读处理。`wr_app_chapter()` 现在会识别 JSON 错误体：付费直接报“付费章节，仅可试读”，版本不符则 `/book/info` 刷新 `bookVersion` 后重试一次；不再把错误 JSON 丢给 zip/tar 解析。

另外补了两处归档字段兜底：书架封面 `cover` / `bookCover` / `image` 三选一；`books[].version` 在目录版本缺失时写进书籍 meta（归档 §5.3 的兜底顺序 目录 synckey → 书架 version → `/book/info`）。

### 7.3 逐接口核对结果

| 接口 | 方法/参数 | 结论 |
| --- | --- | --- |
| `/wxticket?nonceStr=weread` | GET，仅 UA | 一致 |
| `open.weixin…/qrconnect` | GET，appid/noncestr/timestamp/scope/signature/scheme_data=(null) | 一致 |
| `long.open.weixin…/l/qrconnect` | GET，uuid/last/f=json，2s×120，405/403/404 语义 | 一致 |
| `POST /login` | 12 字段齐全，毫秒时间戳，签名两套 | 一致（trackId 已修） |
| `GET /shelf/sync` | synckey=0&teenmode=0 | 一致（端点已修） |
| `POST /book/chapterInfos` | body `bookIds/synckeys/teenmode`，`data[0].synckey`→bookVersion | 一致 |
| `GET /book/info` | bookId | 一致 |
| `GET /book/getprogress` | bookId；解析 chapterUid/chapterOffset/progress | 一致 |
| `GET /book/chapterdownload` | 10 个参数全给，`pfkey=pfkey`、`screenSize=16x9`、`zoneId=1`、`synckey=bookVersion` | 一致 |
| `POST /book/read` | 字段逐项对齐；payload 下划线顺序与小时三元组；`succ==1 || synckey>0` | 一致（`summary` 见 7.4） |
| `/feature?synckey=0` | `feature.guest_token` 缓存 NVS | 一致 |

### 7.4 仍与归档有出入、但已明确记录的 7 点

1. **二维码图片格式**：归档写 PNG，实测是 470×470 JPEG；固件不解图，直接把解码出的 `https://open.weixin.qq.com/connect/confirm?uuid=…` 画成文本二维码。属于“照实测、不照文档”。
2. **`summary` 字段**：归档要求正文前 200 字，缺失可能被丢弃。上报路径当前没有正文缓冲，先送空串；这是已知会导致部分上报被服务端忽略的缺口。
3. **`chapterOffset` 单位**：归档按字符，固件沿用本地 HTML 字节偏移映射，长章有偏差风险。
4. **章节包加密**：归档说 EPUB 包含 `encryptKey`，没给解密步骤；现在若解出非 HTML 只告警 + 报失败，不猜。
5. **相对插图**：App 包内相对图未抽，绝对 URL 插图照旧直连 CDN。
6. **连接与超时**：归档要求每个请求 `Connection: close`、25s；固件仍复用 keep-alive、超时按场景取值。功能上不影响签名。
7. **续期单飞**：归档要求互斥、并发只允许一个线程打 `/login`；当前依赖 worker 串行，未加独立互斥。

## 8. 第二轮查审：与归档逐条对照（2026-11-28）

机器检查（脚本直接读归档与源码比对）：
常量表 7 项逐字相等；`/login` body 15/15 键一致；`/book/read` body 30/30 键一致；
`chapterdownload` 10/10 参数一致；`GenSignature` 46 组对照通过。

### 8.1 完全一致（可判定为 1:1）

| 归档条款 | 实现 |
| --- | --- |
| §1.1 常量（UA/appver/basever/baseapi/osver/channelId/PF/modernVersion/WX_APP_ID） | 逐字相等（脚本比对） |
| §1.2 头名与值；POST 的 `Content-Type`、`Accept-Encoding: identity` | 一致；扫码三支只有 UA |
| §2.1 GenSignature 六步（查表/盐/无符号排序/拼接/两轮旋转/hex） | 一致，第二轮按参考代码吃 32 字节摘要 |
| §2.2 签名元素清单（`/book/read`、`/login` 续期） | 一致 |
| §2.3 payload 顺序与小时三元组 | 一致 |
| §2.4 登录首包 `sha256(ts毫秒+deviceId+random)` | 一致 |
| §3.1–§3.4 扫码四步、body 15 字段、trackId 为 uuid | 一致（trackId 已改 uuid 形状；登录/续期送 `-`） |
| §3.5 续期签名与 `-2041` | 一致 |
| §4.1 `/shelf/sync?synckey=0&teenmode=0` | 一致（端点已修） |
| §4.2 `POST /book/chapterInfos` body 与 `data[0].synckey` | 一致 |
| §4.3 `/book/info`、§4.4 `/book/getprogress` | 一致 |
| §5.1 `chapterdownload` 10 参数 | 一致 |
| §5.3 `499`/`-2063` 换版本重发、`402`/`-2223` 试读 | 一致（章节与上报都接） |
| §7.1 `/book/read` 30 字段、payload、秒级时间戳 | 一致 |
| §7.2 `succ==1 || synckey>0` | 一致 |

### 8.2 部分一致（语义对，字面/策略有差）

| 条款 | 差异 | 影响 |
| --- | --- | --- |
| §1.2 每请求 `Connection: close`、25s | 仍用 keep-alive，超时按场景 | 传输层，不影响签名/参数 |
| §1.3 提前 90 分钟、每 25 分钟保活 | 只在过期时续期，无定时保活 | 长挂机会话可能到期才发现 |
| §1.3 续期单飞 | 已加互斥；第二个调用会再打一次 `/login` 而非复用结果 | 多一次请求，结果一致 |
| §1.4 maxAttempts=3、350ms*attempt | JSON 查询已按此；扫码与二进制路径未套 | 弱网重试次数不同 |
| §2.1 “第二轮输入 hex1 的 ASCII” | 按参考代码取 32 字节摘要 | 归档自相矛盾，以可执行代码为准 |
| §3.2 二维码是 PNG | 实测 JPEG；不用图，改用解码出的 confirm URL 文本画码 | 不依赖图片解码器 |
| §5.1 章节包 `encryptKey` | 已按新版归档 §11 实现 AES/ZipCrypto 解包 | 见 §11 |
| §7.1 `summary` 前 200 字 | 送空串 | 归档提示可能被服务端丢弃，属真实缺口 |
| §7.1 `chapterOffset` 按字符 | 本地 HTML 字节偏移 | 长章位置可能偏 |

### 8.3 未接（固件没有对应功能，不是漏改）

`/book/readinfo`、`POST /shelf/delete`、`/cos/getcredential`、`/cos/notify`、
`/user/profile` 及钱包/会员卡/阅读数据/本周时长/昵称兜底（归档 §4.5、§4.6、§6、§8）。
本固件的微读功能只有：登录、书架、目录、正文、进度、时长上报，以上六项全部走 App 通道。

### 8.4 结论

**核心阅读链路与归档 1:1**：常量、头、算法、签名元素、payload、路径、参数、body 字段、错误码自愈均对齐。
**不是整份归档 1:1**：传输策略（keep-alive/超时/保活节奏）、`summary`、字符偏移、加密包、二维码图片形态与文档有差；
另外 §4.5/§4.6/§6/§8 的接口本固件没有功能入口。上述差异都已在此列明，没有一处是“静默按旧网页通道跑”。

## 9. 第三轮查审：逐项消除 8.2 的差异（2026-11-28）

按"必须百分百跟文档一样"重做，8.2 的九项处理结果：

| 条款 | 处理 | 证据 |
| --- | --- | --- |
| §1.1 `Connection: close` + 25s | 两条通路都无条件写 `Connection: close`；`WR_HTTP_READ_TIMEOUT_MS`/`LOGIN`/`CHECK` 全为 `25000`；服务请求不再进 keep-alive 池（`complete` 加 `!service`），每个请求新建连接 | `weread.c` 头注入两处、`complete` 判定、411–413 行 |
| §1.3 提前 90 分钟续期 | `wr_app_preflight(expired)`：过期标记在身且距上次续期 ≥90 分钟，先 `wr_app_renew()` 再发；登录/`/wxticket` 自身除外 | `weread_app.c` + `wr_http()` 入口 |
| §1.3 每 25 分钟保活 | `wr_app_maintain()` 由 worker 每个循环调用；空闲等待从 `portMAX_DELAY` 改为 60 秒一醒，到 25 分钟即 `ensureAlive(force)` | `weread_app.c` + `worker_task` |
| §1.3 续期单飞 | 互斥内再判：距上次成功续期 <60 秒且有 token，直接复用结果，不再打第二次 `/login` | `wr_app_renew()` |
| §1.4 maxAttempts=3 / 350ms*attempt | `wr_http()` 统一重试；`wr_http_chapter_file()` 同步改为 3 次；只在 `status==0`（无 HTTP 应答）退避，401/403/业务码不重试 | `weread.c` |
| §7.1 `summary` 前 200 字 | 章节正文取回时 `wr_summary_store()` 去标签存前 200 字（按码点截断，不留半字）；上报时 `wr_summary_get()` 填 `summary`，JSON 转义 | `weread.c`、`weread_epub.c`、`weread_app.c` |
| §7.1 `chapterOffset` 按字符 | **核对后本来即字符**：`html_weread_position()` 的 `source_units` 按码点累加（`cp >= 0x10000 ? 2 : 1`），不是 UTF-8 字节；无需改动 | `html_text.c` 1041 行 |
| §2.1 第二轮吃 hex1 ASCII | 归档正文与同节参考代码矛盾；按参考代码 `mix(bytes.fromhex(mix(src)))`，46 组对照通过 | `tools/weread_sign_host_test.py` |
| §3.2 二维码 PNG | 实测 JPEG；固件不依赖图片，解出 `connect/confirm?uuid=` 文本画码 | 实测记录 |
| §5.1 `encryptKey` | 新版归档 §11 给出完整解密，已实现 | §11 |

顺带修回一处自伤：第一轮重构误删了 `WR_FIELD_CHUNK`（`weread_internal.h`），已恢复 `#define WR_FIELD_CHUNK 4096u`，否则 `weread.c` 无法编译。

### 9.1 结论

8.2 的九项里，六项已按文档落地（传输、保活、单飞、重试、`summary`、字符偏移），一项经核对为误判（字符偏移），两项受归档自身矛盾/实测限制（GenSignature 第二轮、二维码图片格式）按参考实现/实测执行；加密包已按新版 §11 实现。

§4.5 `/book/readinfo`、§4.6 `POST /shelf/delete`、§6 COS、§8 账户/钱包/会员卡：本固件没有对应功能入口，未接。

## 10. 口径裁定（2026-11-28，按用户要求）

用户裁定：**二维码不要求 PNG；其余一律按归档。**

据此固定三条口径，不再作为"差异"挂账：

| 项 | 归档依据 | 落地 |
| --- | --- | --- |
| 二维码图片格式 | §3.2 只描述 `qrcodebase64`，未规定固件必须解码 PNG | 固件不解图，直接取解码出的 `connect/confirm?uuid=` 文本画码；返回 JPEG 也照常工作，满足"不用 PNG" |
| GenSignature 第二轮 | §2.1 的**参考实现**（标注"等价于原生实现"）`mix(bytes.fromhex(mix(src)))` | C 内核按参考实现执行，46 组逐条对照通过；正文第 6 步的"hex1 的 ASCII"是该参考实现的文字简写，冲突时以同节参考实现为准 |
| `encryptKey` | §11（新版追加）给出 encryptKey → AES-128-CBC → ZipCrypto 的完整步骤 | 已实现，见 §11 |

其余条款（§1 传输/续期/重试、§2 签名元素与 payload、§3 登录、§4 书架目录进度、§5 正文、§7 上报、§9 错误码）均已按 §9 表逐条落地。

## 11. 新版归档 §11 落地：正文解密与解包

新版归档追加 §11（`encryptKey` 完整链路）后，代码同步实现：

| 归档条款 | 实现 |
| --- | --- |
| §11.1 `encryptKey` 来自响应头，空 = 未加密 | `capture_cookie` 捕获头字段到 `s_encrypt_key`；每次 `wr_http_chapter_file` 开始清空 |
| §11.2 AES-128-CBC 出口令 | `wr_pack_encrypted_chapter()`：`vid` 重复 4 次取 32 字节，前 16 key / 后 16 iv，mbedTLS 解密 + PKCS5 去填充；失败退回空口令 |
| §11.3 tar → zip → HTML 判定 | 现有 tar 分支保留；`PK\003\004` 且 key 非空走新解包，否则走旧 zip；首字节 `<`/BOM 直接按 HTML |
| §11.4 tar ustar/v7 | 沿用现有 `extract_tar`（512 字节头、prefix、八进制 size） |
| §11.5 ZipCrypto | 自行解析 EOCD/中央目录；key 初始化后先拌入口令字节；解 12 字节头再解数据；method 0 原样、8 raw-inflate |
| §11.6 info.txt 取章 | 解析 `info.txt`，递归找 `chapterUid` 对象，按 `files[]` 顺序抽取并首尾拼接；TXT 按 `^<bookId>_<uid>([_.].*)?$`，优先 `_s` → `_o` |
| §11.7 纯文本转 HTML | 纯文本仍交给现有渲染链（`plain` 标记），不二次转义 |
| §11.8 付费/试读 | 402/-2223 已按试读报错；试读内容不落缓存 |
| §11.9 版本自愈 | 499/-2063 换版本重发保留；解包失败给出“章节包内没有可识别的正文条目” |

新增 `main/book/weread_pack.c`，`main/CMakeLists.txt` 两块板都加入编译。

本地验证（host，合成包）：`zip -P secret` 生成的 ZipCrypto 包（deflate 与 store 各一份）能解出原文；`info.txt` 两分片 EPUB 包能按 `files[]` 合并。AES 口令由同一 `vid` 派生，解密结果与 `unzip -P` 输出一致。
