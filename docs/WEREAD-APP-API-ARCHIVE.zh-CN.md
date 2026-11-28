# 微信读书 App 通道 · 接口归档

> 逆向对象：`weread1022.apk`（10.2.2，`com.tencent.weread`，`libencrypt.so` + `classes*.dex`）。渠道只用安卓，无 iOS 参数。
> 归档时间：2026-11-28。目标：可直接移植到任意语言/平台。

---

## 0. 移植前提

实现这套通道只需要这些基础能力，与语言无关：

| 能力 | 用途 |
|---|---|
| HTTP/1.1 客户端 | COS PUT **强制** HTTP/1.1；其余接口不限 |
| UTF-8 编解码 | 签名替换按 UTF-8 字节，不是字符 |
| Base64 解码 | 还原 256 字节替换表、二维码图 |
| SHA-256 + hex | 两段签名与 `sha256(ts+deviceId+random)` |
| HMAC-SHA1 + hex | COS v5 签名 |
| 毫秒时间戳 + 秒时间戳 | `/login` 用毫秒，`/book/read` 用秒，**不能混** |
| JSON 序列化 | body 必须是 JSON；字段顺序不重要，但键名大小写敏感 |
| URL 编码 | 中文文件名、COS `path` 参数必须编码 |

**最容易踩的三个移植坑**：时间戳单位（毫秒 vs 秒）、`pf` 串（只有一个合法值）、POST 必须 `Accept-Encoding: identity`。

---

## 1. 公共层

### 1.1 常量表

| 名称 | 值 | 用途 |
|---|---|---|
| `BASE` | `https://i.weread.qq.com` | 所有业务接口 |
| `UA` | `WeRead/10.2.2 WRBrand/honor Dalvik/2.1.0 (Linux; U; Android 16; AAK-AN00 Build/HONORAAK-AN00)` | 请求头 `User-Agent` |
| `appver` | `10.2.2.10167650` | 请求头 |
| `basever` | `10.2.2.10167650` | 请求头 |
| `baseapi` | `36` | 请求头 |
| `osver` | `16` | 请求头 |
| `channelId` | `22` | 请求头 |
| `PF` | `wechat_wx-2001-android-100-weread` | 所有 body/query 的 `pf`，**全通道唯一值** |
| `modernVersion` | `10.2.3.94` | 仅 `/book/chapterdownload` |
| `WX_APP_ID` | `wxab9b71ad2b90ff34` | 仅扫码 |
| `COS_BUCKET` | `weread-epub-1258476243` | 由 `/cos/getcredential` 返回 |
| `COS_CONTENT_TYPE` | `text/plain; charset=utf-8` | 备份上传用 |

### 1.2 请求头（必带，缺一即签名/参数校验失败）

```http
accessToken: <token>            // 登录/续期传 "-"
vid:         <vid>              // 登录/续期传 "-"
baseapi:     36
appver:      10.2.2.10167650
basever:     10.2.2.10167650
osver:       16
channelId:   22
User-Agent:  WeRead/10.2.2 WRBrand/honor Dalvik/2.1.0 (Linux; U; Android 16; AAK-AN00 Build/HONORAAK-AN00)
```

POST 追加：

```http
Content-Type: application/json; charset=UTF-8
Accept-Encoding: identity
```

规则：

- 每个请求独立连接，`Connection: close`；超时 25s。
- **不能带 `Accept-Encoding: gzip`**（哪怕只写 gzip 也会被网关 400）。想省流量没有意义，body 都很小。
- 扫码三支（`/wxticket`、`open.weixin` qrconnect、`long.open.weixin`）只带 `User-Agent`，不带 token/vid/其余指纹。
- `deviceId` / `installId` 首次生成后长期固定（各为 32 位小写 hex）。它们的值参与登录签名、上报 `appId`/`deviceId` 字段，换值等于换设备。

### 1.3 过期判定与续期

```text
过期条件（满足任一）：
  HTTP 401 / 403
  body.errcode ∈ {-2001, -2012, -2013}

处理流程：
  请求前若 now - lastRenewAt > 90 分钟且已过期标记 → 先续期
  请求返回过期 → 若本次允许续期：renewNow() → 成功后用新 token 立刻重发一次（本次禁用续期，防递归）
  续期失败 → 标记 expired=true，上层提示重新扫码
  /login 本身永远不触发续期
```

- 提前量 90 分钟（accessToken 约 2 小时、8 位短串）。
- 保活：每 25 分钟调一次 `ensureAlive(force=true)`（等价于一次续期）。
- 续期必须单飞：用互斥锁包住，并发请求只允许一个线程打 `/login`，其余等结果。

### 1.4 重试

```text
maxAttempts = 3
循环 attempt = 1..3：
  发请求
  异常（DNS 失败 / 超时 / 连接重置）→ code = -1，sleep(350ms * attempt)，continue
  成功 → 返回
  过期且 attempt == 1 且允许续期 → 续期，sleep(0)，continue
```

仅对网络层异常重试；`errcode` 业务错误不重试（除 `-2063` 与 `499` 的自愈路径，见正文接口）。

---

## 2. 算法

### 2.1 GenSignature（核心，`libencrypt.so` `weread::GenSignature` @0x2d3c）

输入是一个字符串数组，输出 64 位小写 hex。步骤：

```text
1. RemapString：对每个元素的 UTF-8 字节逐个查表 out[i] = TABLE[b & 0xFF]
   TABLE 是 256 字节，rodata 0xd9fc 起
2. 追加常量盐 "5a6f1" 的 ASCII 字节（不做替换），作为第 n+1 个元素
3. 排序：std::sort，按“替换后的字节”做无符号字典序比较；前缀相同时短者在前
4. 拼接：把所有元素首尾相接，无任何分隔符，得到 src
5. 第一轮混合：
   key = 0；for b in src: key ^= b
   key = key % 11
   out[(key + i) % len] = src[i]        // 左旋 key 位（按字节）
   hex1 = sha256(out) 的小写 hex（64 字符）
6. 第二轮混合：把 hex1 的 ASCII 字节当作 src，重复第 5 步 → 输出 64 位 hex
```

256 字节表的 Base64（解码后正好 256 字节，长度不符就是抄错了）：

```text
NMpVQB22k8YxMCk1Mqe4EcK1FvqLsSSkEJAE6Qj4O4qcjET5vFxp4qHa0tN1ifceLVBW13JTvyL7IA8BLkWH
bmZI8uDN/mepQ/SUUc6lSu4TJo7MqjMUXQ45u8+RK4FN6pnsGiyFxdk2dEsY4fE9nUGftBcN1ky+3K+XK
HfwYv9xwcgnj2xoqJvmWRwbEgmYTj8GNwC6HwoZL8nV0FdJb/0l5GEMQsuWZF/brWAjjZptw8RePrmSar
1bB392le1Pq4R6gOd4x+Xrc4Nr/DhGfUdls1JjOgXR76Om3p48Aq6ye6D28yrArIYDWlQL9YLUfuPfsNj
dIeh8iKJ5WHC3FQ==
```

参考实现（Python 3，可直接跑，等价于原生实现）：

```python
import base64, hashlib

TABLE_B64 = ("NMpVQB22k8YxMCk1Mqe4EcK1FvqLsSSkEJAE6Qj4O4qcjET5vFxp4qHa0tN1ifceLVBW13JTvyL7IA8BLkWH"
             "bmZI8uDN/mepQ/SUUc6lSu4TJo7MqjMUXQ45u8+RK4FN6pnsGiyFxdk2dEsY4fE9nUGftBcN1ky+3K+XK"
             "HfwYv9xwcgnj2xoqJvmWRwbEgmYTj8GNwC6HwoZL8nV0FdJb/0l5GEMQsuWZF/brWAjjZptw8RePrmSar"
             "1bB392le1Pq4R6gOd4x+Xrc4Nr/DhGfUdls1JjOgXR76Om3p48Aq6ye6D28yrArIYDWlQL9YLUfuPfsNj"
             "dIeh8iKJ5WHC3FQ==")
TABLE = base64.b64decode(TABLE_B64)
SALT = b"5a6f1"
assert len(TABLE) == 256

def remap(s: str) -> bytes:
    return bytes(TABLE[b] for b in s.encode("utf-8"))

def mix(data: bytes) -> str:
    key = 0
    for b in data:
        key ^= b
    key %= 11
    n = len(data)
    out = bytearray(n)
    for i, b in enumerate(data):
        out[(key + i) % n] = b
    return hashlib.sha256(bytes(out)).hexdigest()

def gen_signature(elements):
    items = [remap(e) for e in elements] + [SALT]
    items.sort()                       # Python 的 bytes 比较就是无符号字典序
    src = b"".join(items)
    return mix(bytes.fromhex(mix(src)))

def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()
```

`items.sort()` 与原生 `std::sort` 等价的关键：Python 的 `bytes` 比较是逐字节无符号、前缀短者小，与 C++ 字节比较一致。若移植到 Java，要用 `Arrays.sort(byte[], ...)` 配无符号比较器，直接 `byte` 相减会因符号位出错。

### 2.2 签名元素清单

| 接口 | 元素数组（顺序无关，最终会排序） | 时间戳单位 |
|---|---|---|
| `POST /book/read` | `[guest_token, random, timestamp, payload]` | 秒 |
| `POST /login`（refreshToken 续期） | `[guest_token, deviceId, timestamp, random, refreshToken]` | **毫秒** |

`random`：`0..999` 的整数，转十进制字符串参与签名，同时原样写进 body。

### 2.3 payload 拼接（`/book/read` 专用）

`payload` 是下划线拼接的一维串，字段顺序不可改：

```text
payload = vid + "_" + deviceId + "_" + appId + "_" + bookId + "_" + risk + "_"
        + timeZone + "_" + readingTime + "_" + ttsTime + "_"
        + 每个 hour 依次追加：startOfHour + "_" + timeZone + "_" + readingTime + "_" + ttsTime
          （多个 hour 之间也用 "_" 连接，即整体是一条无尾下划线的串）
```

注意：`vid` 用**用户 vid**（不是 guest_token）；`appId` 在 App 里就是 `deviceId` 的值。

### 2.4 登录首包签名（与 GenSignature 不是一套）

```text
POST /login（用 wx_code 换 token）
signature = sha256( timestamp(毫秒) + deviceId + random )
```

即四个字符串直接相加后做 SHA-256，不查替换表、不加盐、不排序。

### 2.5 COS v5 签名（STS 临时密钥）

```text
输入：SecretId / SecretKey / Token（均来自 /cos/getcredential 的 Response.Credentials）

keyTime    = "{now-60};{now+3600}"            // 秒级，中间分号
signKey    = HMAC-SHA1(SecretKey, keyTime)    // 结果用 hex 字符串参与下一步
headers    = 按 key 字典序：
             content-type = text/plain; charset=utf-8
             host         = <bucket>.cos.<region>.myqcloud.com
             x-cos-security-token = <Token>
headerList = 用 ";" 连接上面三个 key，例如 content-type;host;x-cos-security-token
headerStr  = 用 "&" 连接 key=value，value 做 URL 编码
httpStr    = "put\n" + path + "\n\n" + headerStr + "\n"
stringToSign = "sha1\n" + keyTime + "\n" + sha1Hex(httpStr) + "\n"
signature  = HMAC-SHA1(signKey, stringToSign)   // 结果用 hex 字符串

Authorization: q-sign-algorithm=sha1&q-ak={SecretId}&q-sign-time={keyTime}
              &q-key-time={keyTime}&q-header-list={headerList}&q-url-param-list=
              &q-signature={signature}
```

- `path` 必须与实际请求的 URI 路径一致（中文名要 URL 编码后再签）。
- `q-header-list` 用 `;`；用 `&` 必回 `SignatureDoesNotMatch`（403）。
- 请求必须 HTTP/1.1，并带 `x-cos-security-token` 头。

---

## 3. 登录

### 3.1 取 ticket

```http
GET /wxticket?nonceStr=weread HTTP/1.1
Host: i.weread.qq.com
User-Agent: <UA>
```

应答（字段裁剪）：

```json
{"timeStamp":"1795860000","signature":"...","nonceStr":"weread"}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `timeStamp` | string | 秒级时间戳，直接用于下一步 query |
| `signature` | string | 微读服务端给微信开放平台的签名，不要自己算 |

### 3.2 换二维码 uuid

```http
GET https://open.weixin.qq.com/connect/sdk/qrconnect
    ?appid=wxab9b71ad2b90ff34
    &noncestr=weread
    &timestamp={timeStamp}
    &scope=snsapi_userinfo,snsapi_friend
    &signature={signature}
    &scheme_data=(null)
```

应答：

```json
{"uuid":"...","qrcode":{"qrcodebase64":"iVBORw0KGgo..."}}
```

- 只带 UA，不带任何 token。
- `qrcodebase64` 是 PNG base64，可能含 `\/`，展示前替换成 `/`。

### 3.3 长轮询扫码结果

```http
GET https://long.open.weixin.qq.com/connect/l/qrconnect?uuid={uuid}&last={last}&f=json
```

- `last` 初值 `0`，之后每次传上一次应答里的 `wx_errcode`。
- 建议 2 秒一次，最多 120 次。
- 应答有两种形态，解析要兼容：

```text
形态 A（JSON）：{"wx_errcode":405,"wx_code":"..."}
形态 B（脚本）：window.wx_errcode=404;window.wx_code=''
```

- `405` = 已确认，取 `wx_code` 去 `/login`；`403` = 用户取消/过期，终止；`404` = 未扫，继续轮询。

### 3.4 用 code 换 token

```http
POST /login HTTP/1.1
Host: i.weread.qq.com
accessToken: -
vid: -
Content-Type: application/json; charset=UTF-8
Accept-Encoding: identity
User-Agent: <UA>
```

```json
{
  "refCgi": "",
  "installId": "<installId>",
  "inBackground": 0,
  "trackId": "<uuid>",
  "timestamp": 1795860000123,
  "isFromQrcode": 0,
  "deviceId": "<deviceId>",
  "deviceType": 2,
  "code": "<wx_code>",
  "deviceName": "Android",
  "signature": "<sha256(ts+deviceId+random)>",
  "wxToken": 1,
  "isAutoLogout": 0,
  "appFirstInstall": 0,
  "random": 123
}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `refCgi` | string | 固定空串 |
| `installId` | string | 32 位 hex，固定 |
| `inBackground` | int | 0 |
| `trackId` | string | UUID，每次新生成，服务端只当字符串 |
| `timestamp` | long | 毫秒 |
| `isFromQrcode` | int | 0 |
| `deviceId` | string | 32 位 hex，固定，参与签名 |
| `deviceType` | int | 2 = Android |
| `code` | string | 长轮询拿到的 `wx_code` |
| `deviceName` | string | `Android` |
| `signature` | string | `sha256(timestamp + deviceId + random)` |
| `wxToken` | int | 1 |
| `isAutoLogout` | int | 0 |
| `appFirstInstall` | int | 0 |
| `random` | int | 0..999，参与签名 |

应答：

```json
{"vid":"397844434","accessToken":"...","refreshToken":"...","name":"浅殇°"}
```

| 字段 | 说明 |
|---|---|
| `vid` | 用户 id，后续所有请求的 `vid` 头 |
| `accessToken` | 请求头 `accessToken`，约 2 小时 |
| `refreshToken` | 续期用，长期 |
| `name` | 昵称，有就存，别丢 |

### 3.5 续期

```http
POST /login            // 同上，头 accessToken:- / vid:-
```

body 与 3.4 相同，只把 `code` 换成 `refreshToken`，`signature` 换成：

```text
GenSignature([guest_token, deviceId, timestamp(毫秒), random, refreshToken])
```

应答同 3.4（可能不带 `name`）。若返回 `errcode = -2041`，说明 refreshToken 作废，必须重新扫码。

`guest_token` 来源：

```http
GET /feature?synckey=0
```

应答里的 `feature.guest_token` 即 guest_token；取到后缓存，账号维度固定值。

---

## 4. 书架 / 目录 / 进度

### 4.1 书架全量

```http
GET /shelf/sync?synckey=0&teenmode=0
```

| 参数 | 值 | 说明 |
|---|---|---|
| `synckey` | `0` | 0 = 全量拉取；非 0 为增量 |
| `teenmode` | `0` | 青少年模式关 |

应答（字段裁剪，实际每本字段更多）：

```json
{
  "books": [
    {"bookId":"44830746","title":"...","author":"...","cover":"https://...",
     "version":1234567890,"format":"epub","type":0,"chapterCount":435,"readUpdateTime":1795800000}
  ],
  "bookProgress": [
    {"bookId":"44830746","updateTime":1795800000,"chapterIdx":47,"chapterUid":47,"progress":12}
  ],
  "synckey": 123
}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `books[].bookId` | string | 书 id（可能带 `CB_` 前缀） |
| `books[].title/author/cover` | string | 元数据；封面字段也可能是 `bookCover` / `image` |
| `books[].version` | long | 书的版本号，正文下载 `bookVersion` 的兜底来源 |
| `books[].format` | string | `epub` / `txt`，决定 `bookType` |
| `books[].type` | int | >0 时表示其他内容类型 |
| `books[].chapterCount` | int | 章数，兜底字段 `lastChapterIdx` |
| `bookProgress[]` | array | 每本的云端进度，按 `bookId` 关联 |
| `bookProgress[].updateTime` | long | **秒**，本地需要乘 1000 |
| `bookProgress[].chapterIdx/chapterUid/progress` | int | 阅读位置 |

注意：`updateTime` / `readUpdateTime` 是秒；有的版本 `books` 挂在 `data.books` 下，解析要两者都兼容。

### 4.2 目录（章节目录 + bookVersion）

```http
POST /book/chapterInfos
Content-Type: application/json; charset=UTF-8
Accept-Encoding: identity
```

```json
{"bookIds":["44830746"],"synckeys":[0],"teenmode":0}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `bookIds` | string[] | 要查的书，可批量 |
| `synckeys` | int[] | 与 `bookIds` 等长，首查传 `[0]` |
| `teenmode` | int | 0 |

应答有三种历史形态，解析时都要兼容：

```json
// 形态 A（2026 版实测）
{"data":[{"bookId":"44830746","synckey":1234567890,
  "updated":[{"chapterUid":1,"chapterIdx":1,"title":"第一章"}]}]}

// 形态 B（固件文档）
{"data":{"updated":[{"chapterInfos":[...]}]}}

// 形态 C
{"updated":[{"chapters":[...]}]}
```

| 字段 | 说明 |
|---|---|
| `data[0].synckey` | **就是这本书的 `bookVersion`**，正文下载必须带 |
| `updated[].chapterUid` | 章节唯一 id（string），下载 `chapters` 参数用它 |
| `updated[].chapterIdx` | 章节序号 |
| `updated[].title` | 章节标题 |

判断“某数组是不是章节数组”的安全做法：首个元素含 `chapterUid` 或 `chapterIdx`。

### 4.3 单书信息

```http
GET /book/info?bookId=44830746
```

| 字段 | 说明 |
|---|---|
| `bookVersion` | 版本号，与目录 `synckey` 同源 |
| `format` | `epub` / `txt` |
| `payType` | 付费类型 |
| `finished` | 是否完结 |
| `title/author/cover` | 元数据 |

### 4.4 云端进度

```http
GET /book/getprogress?bookId=44830746
```

应答含 `chapterUid` / `chapterOffset` / `progress` / `updateTime`（秒）。章节级进度以 `chapterUid` 为准，`chapterIdx` 仅作展示。

### 4.5 阅读状态

```http
GET /book/readinfo?bookId=44830746&finishedBookCount=1&finishedBookIndex=1&finishedDate=1&readingBookCount=1&readingBookIndex=1
```

开关值都是 `1`（不要问，这是 App 的写法）。应答含阅读状态、`chapterUid`、`finishedDate` 等。

### 4.6 移出书架

```http
POST /shelf/delete
```

```json
{"bookIds":["CB_xxx"],"albumIds":[],"archiveIds":[]}
```

- 三个数组必须全给，缺一个回 `-2003 参数格式错误`（哪怕没有专辑/归档也要给空数组）。
- 应答 `{"succ":1}`。

---

## 5. 正文下载

### 5.1 完整请求

```http
GET /book/chapterdownload?bookId=44830746&bookType=epub&bookVersion=1234567890
    &chapters=375,376,377&modernVersion=10.2.3.94
    &pf=wechat_wx-2001-android-100-weread&pfkey=pfkey
    &release=1&screenSize=16x9&synckey=1234567890&zoneId=1
```

| 参数 | 必填 | 说明 |
|---|---|---|
| `bookId` | 是 | 书 id |
| `bookType` | 是 | `epub`（电子书，含 `encryptKey`）/ `txt`（网文，无 key） |
| `bookVersion` | 是 | 取自目录 `synckey` 或书架 `version` |
| `chapters` | 是 | 章节 uid 列表，逗号分隔，可多章一次拉 |
| `modernVersion` | 是 | 固定 `10.2.3.94` |
| `pf` | 是 | 固定 `wechat_wx-2001-android-100-weread` |
| `pfkey` | 是 | 字面量 `pfkey` |
| `release` | 是 | `1` |
| `screenSize` | 是 | `16x9` |
| `synckey` | 是 | 与 `bookVersion` 同值 |
| `zoneId` | 是 | `1` |

应答是二进制包（不是 JSON）：

| 响应头/内容 | 说明 |
|---|---|
| `Content-Type` | 常见 `application/octet-stream` |
| body | EPUB：zip 字节；TXT：tar 或 zip 字节 |
| zip 头 | `50 4b 03 04` |
| tar 头 | 无固定魔数，条目名从偏移 0 起算 |

### 5.2 精简兜底

```http
GET /book/chapterdownload?bookId=44830746&bookType=epub&bookVersion=1234567890
    &chapters=375,376,377&pf=wechat_wx-2001-android-100-weread&pfkey=pfkey
```

- 用于完整 URL 返回 `499` / `-2063` 时。
- 常见结果：HTTP 200 但**没有 `key`**（说明 `bookVersion` 与书实际版本不符）。

### 5.3 错误码

| 结果 | 含义 | 处理 |
|---|---|---|
| `499` | bookVersion 不匹配 | 重取版本：目录 `synckey` → 书架 `version` → `/book/info.bookVersion`，重发 |
| body `-2063` | 同上（可能是 JSON 错误体） | 写回 `info.bookVersion` 重发一次 |
| `402` + `-2223` | `NeedPayException` | 付费章，只回试读片段，按试读展示 |
| 200 无 `key` | 版本错 | 换版本重试 |

---

## 6. COS 上传（备份用）

### 6.1 取临时密钥

```http
GET /cos/getcredential?name=阅读E-ink_1795860000.txt
```

`name` 必须 URL 编码。应答：

```json
{
  "bucket": "weread-epub-1258476243",
  "region": "accelerate",
  "ObjectName": "/private/397844434/CB_1234567890",
  "Response": {
    "Credentials": {
      "TmpSecretId": "AKID...",
      "TmpSecretKey": "...",
      "Token": "..."
    }
  }
}
```

| 字段 | 说明 |
|---|---|
| `bucket` | 桶名，固定 `weread-epub-1258476243` |
| `region` | `accelerate`（加速域名） |
| `ObjectName` | 对象路径，已带 `CB_` 书 id |
| `Response.Credentials.*` | STS 临时密钥，签 COS 用 |

### 6.2 上传

```http
PUT https://<bucket>.cos.<region>.myqcloud.com<ObjectName> HTTP/1.1
Content-Type: text/plain; charset=utf-8
x-cos-security-token: <Token>
Authorization: <见 2.5>
```

- 强制 HTTP/1.1，`q-header-list` 用 `;`。
- 中文对象名要编码，签名路径与请求路径必须一致。
- host 兜底顺序：`{bucket}.cos.{region}` → `{bucket}.cos.accelerate.myqcloud.com` → `{bucket}.cos.ap-shanghai.myqcloud.com` → `{bucket}.cos.ap-guangzhou.myqcloud.com`，每换 host 重签。

### 6.3 通知入库

```http
GET /cos/notify?name={encodedName}&path={encodedObjectName}&cancel=false
```

```json
{"status":1,"bookId":"CB_1234567890"}
```

- `status = 1` 表示解析入库成功，书会出现在下一次 `/shelf/sync`。
- 轮询策略：第 1 次 0.8s，之后每 3s，最多 12 次。
- `POST /cos/receive` 是死接口，恒 `-2427`，不要用。

---

## 7. 时长上报

### 7.1 请求

```http
POST /book/read
Content-Type: application/json; charset=UTF-8
Accept-Encoding: identity
```

body（完整字段）：

```json
{
  "appId": "<deviceId>",
  "autoTime": 0,
  "bookId": "44830746",
  "bookVersion": 1234567890,
  "chapterIdx": 375,
  "chapterOffset": 120,
  "chapterProgress": 0,
  "chapterUid": 375,
  "currentProgress": 1,
  "deviceId": "<deviceId>",
  "hours": [
    {"startOfHour": 1795856400, "readingTime": 180, "timeZone": "Asia/Shanghai", "ttsTime": 0}
  ],
  "installId": "<installId>",
  "isLecture": 0,
  "isStoryFeed": 0,
  "lectureTextTime": 0,
  "lectureTime": 0,
  "novalTime": 0,
  "progress": 12,
  "random": 321,
  "readingTime": 180,
  "recordCreateTimeZone": "Asia/Shanghai",
  "reviewId": "",
  "risk": 0,
  "sourceModule": "unknown",
  "summary": "<本页正文前 200 字>",
  "timestamp": 1795860000,
  "ttsTime": 0,
  "signature": "<GenSignature([guest_token, random, ts秒, payload])>",
  "voiceType": -1,
  "wordCount": 0
}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `appId` | string | 就是 `deviceId` |
| `autoTime` | int | 0 |
| `bookId` | string | 书 id |
| `bookVersion` | long | 必须与目录 `synckey` 一致，否则可能被丢弃 |
| `chapterIdx` | int | 章节序号 |
| `chapterOffset` | int | 章节内偏移（字符） |
| `chapterProgress` | int | 0 |
| `chapterUid` | int/string | 章节 uid |
| `currentProgress` | int | 1 |
| `deviceId` | string | 同 `appId` |
| `hours` | array | 按小时切片，见下 |
| `installId` | string | 固定 |
| `isLecture` / `isStoryFeed` | int | 0 |
| `lectureTextTime` / `lectureTime` | int | 0（听书才用） |
| `novalTime` | int | 0 |
| `progress` | int | 全书百分比 |
| `random` | int | 0..999，参与签名 |
| `readingTime` | int | 本次上报的总秒数（= 各 hour 之和） |
| `recordCreateTimeZone` | string | 如 `Asia/Shanghai` |
| `reviewId` | string | 空串 |
| `risk` | int | 0，参与 payload |
| `sourceModule` | string | `unknown` |
| `summary` | string | 本页正文片段，截 200 字；缺失容易被服务端丢弃 |
| `timestamp` | long | **秒** |
| `ttsTime` | int | 0 |
| `signature` | string | 见 2.1 / 2.3 |
| `voiceType` | int | -1 |
| `wordCount` | int | 0 |

`hours[]` 单元素结构：

| 字段 | 类型 | 说明 |
|---|---|---|
| `startOfHour` | long | 该小时的整点时间戳（**秒**） |
| `readingTime` | int | 该小时内的阅读秒数 |
| `timeZone` | string | 时区名 |
| `ttsTime` | int | 0 |

同一小时内多次上报要合并读秒；`readingTime`（顶层）= `sum(hours[].readingTime)`。

### 7.2 应答

```json
{"succ":1,"synckey":123}
```

判定成功：`succ == 1` **或** `synckey > 0`。只认 `synckey` 会把 `{"succ":1}` 误判成失败。

---

## 8. 账户

### 8.1 用户资料

```http
GET /user/profile?totalReadingTime=1&curMonthReadTime=1&readHistory=1&continueReadDays=1&readCount=1
```

| 参数 | 说明 |
|---|---|
| `*=1` | **字段开关**：值是 `1` 才返回该字段。不带则只回 4 个福利字段 |

应答（实测完整字段裁剪）：

```json
{
  "name": "浅殇°",
  "nick": "",
  "gender": 0,
  "registTime": 1597626063,
  "totalReadingTime": 37231,
  "curMonthReadTime": 27702,
  "buyCount": 2,
  "readHistoryCount": 41,
  "wechatFriendCount": 141,
  "canExchangeDay": 0,
  "exchangeMsg": "",
  "continueReadDays": 0
}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `name` | string | 昵称（可能为空，需兜底） |
| `totalReadingTime` | int | 累计阅读**秒** |
| `curMonthReadTime` | int | 本月阅读秒 |
| `readHistoryCount` | int | 阅读历史条数 |
| `buyCount` | int | 已购数 |
| `canExchangeDay` / `exchangeMsg` | int/string | 福利兑换状态 |

不带开关时只会回：`welfareTitle/welfareSubtitle`、`canExchangeDay`、`exchangeMsg`、`wechatFriendCount`、`wechatFriendSubscribeCount` —— 这就是“昵称/时长取不到”的根因。

完整开关清单（照抄 App 可最大化兼容）：

```text
articleBookId=1&articleCount=1&articleReadCount=1&articleSubscribeCount=1&articleWordCount=1
&audioCommentedCount=1&audioCount=1&audioLikedCount=1&audioListenCount=1&authorTotalReadCount=1
&bookReviewCount=1&booklistCollectCount=1&booklistCount=1&buyCount=1&canExchange=1&canExchangeDay=1
&continueReadDays=1&curMonthReadTime=1&followerCount=1&followerListCount=1&followingCount=1
&followingListCount=1&gameInfo=1&gender=1&hideSex=1&likeBookCount=1&location=1&medalInfo=1
&noteBookCount=1&readCount=1&readHistory=1&readingTeam=1&reviewCommentedCount=1&reviewCount=1
&reviewLikedCount=1&signature=1&totalLikedCount=1&totalNoteCount=1&totalReadingTime=1
&unfinishOrderCount=1&vDesc=1
```

### 8.2 阅读数据

```http
GET /readdata/detail?baseTime=0&defaultPreferBook=0&mode=overall
GET /readdata/detail?baseTime=0&defaultPreferBook=0&mode=weekly
```

| 参数 | 说明 |
|---|---|
| `baseTime` | `0` = 从最早开始 |
| `defaultPreferBook` | `0` |
| `mode` | `overall` 累计 / `weekly` 本周 |

应答：

```json
{
  "readTimes": {"1795770000": 1800, "1795773600": 2400, "1795856400": 3600},
  "readDays": 4
}
```

| 字段 | 说明 |
|---|---|
| `readTimes` | 键是整点时间戳（秒），值是那一小时的阅读秒数；**求和**得总秒数 |
| `readDays` | 阅读天数 |

### 8.3 本周时长

```http
POST /weekly/exchange
Content-Type: application/json; charset=UTF-8
Accept-Encoding: identity
```

```json
{"awardLevelId":0,"awardChoiceType":0,"isExchangeAward":0,"isVisitReadGoal":1,"unread":0,"pf":"wechat_wx-2001-android-100-weread"}
```

- **必须 POST**，GET 回 `-2003 参数格式错误`。
- 该接口带“领奖”语义，参数按上面固定值传（都是 0 / 1），不要传别的。

应答：

```json
{"readingTime":23868,"readingDay":4,"isMCardVip":0,
 "readtimeAwards":[{"awardLevelId":4,"awardChooseType":1,"awardStatus":2,
   "awardStatusDesc":"已领取","awardLevelDesc":"读 5 分钟","awardChoicesDesc":"可得 1 天体验卡"}]}
```

| 字段 | 说明 |
|---|---|
| `readingTime` | 本周阅读秒数 |
| `readingDay` | 本周阅读天数 |
| `isMCardVip` | 是否会员卡用户 |
| `readtimeAwards[]` | 时长任务奖励状态 |

### 8.4 钱包（书币 / 赠币）

```http
POST /pay/balance
Content-Type: application/json; charset=UTF-8
Accept-Encoding: identity
```

```json
{"zoneid":1,"noSnapshot":0,"requireExpiry":1,"pf":"wechat_wx-2001-android-100-weread","release":1}
```

- **必须 POST**（`@JSONEncoded` 注解接口），GET 必 `-2003`。
- `zoneid` 可以是数字 `1` 或字符串 `"1"`，App 两种都出现过。
- 不要带 `onlyLimitFree` / `snapshot`，这两个不是必填。

应答：

```json
{"balance":0,"giftBalance":0,"peerBalance":2.68,"peerGiftBalance":0,
 "expiryBalance":0,"peerExpiryBalance":0,"isPromoting":0,"paperBalance":0,"incentive":0}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `balance` | number | 本机平台钱包余额（可能 0） |
| `peerBalance` | number | 另一平台钱包余额（可能 0） |
| `giftBalance` | number | 本平台赠币 |
| `peerGiftBalance` | number | 另一平台赠币 |
| `expiryBalance` | number | 本平台限时书币 |
| `peerExpiryBalance` | number | 另一平台限时书币 |
| `isPromoting` | int | 促销中 |
| `paperBalance` | number | 纸书币 |
| `incentive` | number | 激励金 |

**关键口径**：字段是成对的，同一次请求里两个平台始终一个为 0、一个有值。取真实余额：

```text
coin      = balance > 0 ? balance : peerBalance
giftCoin  = giftBalance > 0 ? giftBalance : peerGiftBalance
expiry    = expiryBalance > 0 ? expiryBalance : peerExpiryBalance
```

金额是**小数**（`2.68`），不能用整型接，否则会显示成 2 或 0。

### 8.5 会员卡 / 体验卡

```http
GET /pay/memberCardSummary?pf=android&snapshot=1&source=reader&sn=1&student=1&checkPay=1
```

| 参数 | 值 | 说明 |
|---|---|---|
| `pf` | `android` | 这里**只传 `android`**，不是整串渠道号 |
| `snapshot` | `1` | 快照 |
| `source` | `reader` | 来源 |
| `sn` | `1` | 序列号开关 |
| `student` | `1` | 学生态 |
| `checkPay` | `1` | 校验支付 |

应答：

```json
{
  "startTime": 1752340494,
  "expiredTime": 1796572799,
  "expired": 0,
  "isPaying": 0,
  "permanent": 0,
  "day": 2722,
  "remainTime": 704877,
  "payingRemainTime": 0,
  "canUseDiscount": 0,
  "payingUsedDay": 0,
  "tipForPay": 1,
  "tipForPayDesc": "",
  "tipforpayFlag": "0|0|1",
  "mcardHint": "付费会员卡 9元/月",
  "timestamp": 1795867922,
  "random": 2962,
  "signature": "cdaf0dc7b4d3de2a785f60efc5dbccbce471020f60f32172969d1dde6f6ad849",
  "student": 0,
  "totalFreeReadDay": 0,
  "hintsForRecharge": {
    "pricePerMonth": 900,
    "buttonTitle": "付费会员卡9元/月 · 限时特惠",
    "buttonSubtitle": "你正在使用体验卡 · 升级付费会员卡即可阅读"
  }
}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `startTime` | long | 卡生效时间（秒） |
| `expiredTime` | long | 到期时间（秒） |
| `expired` | int | 1 = 已过期 |
| `permanent` | int | 1 = 永久会员 |
| `day` | int | 累计天数（不是剩余天数） |
| `remainTime` | long | 剩余**秒** |
| `isPaying` | int | 是否付费会员卡在生效 |
| `totalFreeReadDay` | long | 赠送/免费阅读天数 |
| `hintsForRecharge.buttonSubtitle` | string | 文案含“体验卡/试用”即体验卡 |
| `mcardHint` | string | 例如 `付费会员卡 9元/月` |

剩余天数算法（与 App 一致）：

```text
end = expiredTime * 1000                      （expiredTime < 1e9 时视为无效）
  or now + remainTime * 1000                  （没有 expiredTime 时）
remainDays = (end - now) / 86_400_000         // 向上/向下都别做，直接整除 = 向下取整
```

判定顺序：

```text
expired != 0            → 未开通会员
permanent != 0          → 会员 永久
remainDays <= 0         → 未开通会员
体验卡 = buttonSubtitle 含“体验卡/试用/体验” 或 totalFreeReadDay > 0
标签 = 体验卡 ? "体验卡 剩 N 天" : "会员 剩 N 天"
```

### 8.6 昵称兜底

```http
GET /friend/ranking?mine=1&synckey=0
```

| 参数 | 说明 |
|---|---|
| `mine` | `1` = 只回自己那一行 |
| `synckey` | `0` |

应答：

```json
{"ranking":[{"user":{"userVid":"397844434","name":"浅殇°","score":123}}]}
```

- 昵称来源优先级：`/user/profile` 的 `name` → 本接口 `user.name`（`userVid` 与自己的 vid 相等那行）→ 登录应答 `name`。
- `/user/profile` 在某些账号/版本下不回 `name`，这个接口是唯一稳定来源。

---

## 9. 错误码字典

| 码 | 接口 | 含义 | 处理 |
|---|---|---|---|
| `-2001` | 全局 | token 过期 | 续期 |
| `-2003` | 全局 | 参数格式错误（多为 GET/POST 用错、缺必填、body 不是 JSON） | 核对方法 |
| `-2012` / `-2013` | 全局 | token 无效 | 续期 |
| `-2041` | `/login` | refreshToken 作废 | 重新扫码 |
| `-2063` | `/book/chapterdownload` | bookVersion 不匹配 | 写回正确版本重发 |
| `-2223` | `/book/chapterdownload` | 付费内容（`NeedPayException`） | 只展示试读 |
| `-2427` | `/cos/receive` | 死接口 | 弃用 |
| `-2007` | `/book/uploadProgress` | 不支持该上传方式 | 弃用 |
| `499` | `/book/chapterdownload` | 版本不匹配 | 换版本 |
| `402` | `/book/chapterdownload` | 付费 | 试读 |
| `403` | COS PUT | 签名错（`q-header-list` 用了 `&`） | 改 `;` |
| `400` | 任意 POST | 带了 `Accept-Encoding: gzip` | 改 `identity` |

---

## 10. 移植检查清单

按顺序核对，能排除 90% 的“签名正确但服务器拒绝”问题：

1. 请求头名字大小写：`accessToken`、`vid`、`baseapi`、`appver`、`basever`、`osver`、`channelId`（token/vid 是**驼峰**）。
2. `User-Agent` 与 `appver` 版本号必须同源（`WeRead/10.2.2` ↔ `10.2.2.10167650`）。
3. POST 必须同时有 `Content-Type: application/json; charset=UTF-8` 和 `Accept-Encoding: identity`。
4. `/login` 的时间戳是**毫秒**，`/book/read` 的时间戳是**秒**，`payload` 里的 `hours.startOfHour` 也是秒。
5. `random` 范围 `0..999`，同一个值要同时出现在 body 和签名里。
6. `GenSignature` 的元素**顺序无关**（内部排序），但元素内容（尤其 `guest_token`、`refreshToken`）必须一字不差。
7. 替换表必须 256 字节；排序必须无符号字节比较（Java/C# 尤其注意 `byte` 有符号）。
8. 两遍 SHA-256 的旋转键都取“当前输入字节”的 XOR，不是第一遍的键复用。
9. `pf` 全通道只用 `wechat_wx-2001-android-100-weread`；唯一例外是 `/pay/memberCardSummary` 传 `pf=android`。
10. COS 必须 HTTP/1.1；`q-header-list` 分号；`q-signature` 与 `q-key-time` 都不可省。
11. `/shelf/delete` 三个数组必须存在（可为空）。
12. 金额字段用小数类型（`Double` / `BigDecimal` / `float`），不要 `int`。
13. `/user/profile` 必须带 `=1` 开关，否则只有 4 个字段。

---

## 11. 正文解密与解包（完整）

### 11.1 拿到响应后的第一步

```text
raw = GET /book/chapterdownload 的响应字节
if raw 是 gzip（1f 8b 开头）→ GZIPInputStream 解一层，得到 raw
```

`encryptKey` 来自响应头（不是 body 字段），为空表示未加密包。

### 11.2 encryptKey → zip 口令（AES-128-CBC）

```text
rawKey   = (vid 字符串重复 4 次).toByteArray(UTF-8)
key      = rawKey[0..15]       // 16 字节
iv       = rawKey[16..31]      // 16 字节
plain    = AES-128-CBC-PKCS5 解密 ( Base64.decode(encryptKey 中 "\/" 替换为 "/") , key , iv )
password = new String(plain, UTF-8)     // 这个 password 是 zip 的 ZipCrypto 口令
```

要点：

- 用的是**用户 vid**，不是 deviceId、不是 guest_token；vid 变了口令就错。
- `vid.repeat(4)` 至少要 32 字节，所以 vid 长度 ≥ 8 位都能成立；短于 8 位要按原逻辑重复 4 次后仍取前 32 字节（越界会崩，App 里 vid 都够长）。
- 解密失败返回 null，此时按空口令试解（未加密 zip 仍然可读）。

### 11.3 包类型判定顺序（三种都可能出现）

```text
1) tar：readTar(raw)               → 有内容就当作 tar
2) zip：raw[0]=='P' && raw[1]=='K' → unzip(raw, password)
3) 直接是 HTML：文本 trimStart 后以 "<" 开头 → 原样当正文
```

注意顺序：先 tar 再 zip，因为网文的 tar 包名不带 `PK`，而 epub 一定是 zip；网文偶尔下发 ZIP（`info.txt` + `<bookId>_<uid>_o`），第 2 步能覆盖。

### 11.4 tar 读取器（兼容 ustar 与 v7）

```text
每条 512 字节头：
  name       = [0,100)     去尾部 \0 与空格
  mode       = [100,108)   八进制（用于 v7 判定）
  size       = [124,136)   八进制
  prefix     = [345,500)   ustar 长文件名前缀
  fullName   = prefix 非空 ? prefix + "/" + name : name，再去掉前导 "./"
  dataStart  = 头偏移 + 512
  下一头位置 = dataStart + ((size + 511) / 512) * 512
```

- 没有 `ustar` 魔数时按 v7 处理：首条必须 `name` 非空且 `mode` 能按八进制解析，否则判定不是 tar。
- 名字以 `/` 结尾是目录，跳过；`size == 0` 也跳过。
- 最多 512 个条目（防恶意包死循环）。
- 解析失败/为空返回 null。

### 11.5 zip 读取器（支持 ZipCrypto）

`java.util.zip` 不认加密项，所以自己走中央目录：

```text
1) 从尾部向前找 EOCD 魔数 0x06054b50（最多回退 65535 字节）
2) count = EOCD+10 的条目数；offset = EOCD+16 的中央目录起点
3) 逐条读中央目录项（签名 0x02014b50）：
   flags[8]、method[10]、compressedSize[20]、nameLen[28]、extraLen[30]、
   commentLen[32]、localOffset[42]、name[46..]
4) 由 localOffset 读本地头：dataStart = localOffset + 30 + nameLen + extraLen
5) flags & 1 != 0 → ZipCrypto：
   - 用口令初始化 key0=0x12345678 / key1=0x23456789 / key2=0x34567890
   - CRC32 表多项式 0xEDB88320
   - update: k0=crc32(k0,b); k1=(k1+(k0&0xff))*134775813+1; k2=crc32(k2,k1>>>24)
   - decryptByte: temp=((k2|2)&0xffff); ((temp*(temp^1))>>>8)&0xff
   - 先解 12 字节加密头（丢弃），再解 compressedSize-12 得到 payload
6) method 0 = store 原样；method 8 = Inflater(true) 解压
7) 目录项（名字以 / 结尾）忽略；其余放进 map<name, bytes>
```

### 11.6 包内取章

两种书的包结构不同，统一用 `packageChapter(files, bookId, chapterUid)`：

```text
info = files["info.txt"] 或第一个以 info.txt 结尾的条目
chapterFiles = info 中 chapterUid 对应的 files[] 列表
```

| 类型 | info.txt 内容 | 取章方式 |
|---|---|---|
| EPUB | `ChapterList`，每章有 `files[]` 分片 | 按 `files[]` 顺序取每个分片，字节直接首尾拼接（`merge`），拼接结果 > 8 字节就算成功 |
| TXT/网文 | `ChapterInfoTxtList`，`chapters[]` 含 `chapterUid` / `paid` | 条目名匹配 `^<bookId>_<uid>([_.].*)?$`，优先 `_s`（简体）→ `_o`（原文）→ 目录里唯一文件 |

细节：

- `info.txt` 可能带 BOM（`\uFEFF`），解析前 `removePrefix("\uFEFF").trimStart()`。
- 章节数组可能叫 `chapters` 也可能叫 `data`，两个都试。
- 分片缺失时返回 null，外层会打 `epub 分片缺失 + files 列表`。
- 找不到本章且 `info` 里 `paid=true` → 返回 `Parsed(notPurchased = true)`，不当作错误。
- 都没有 → 返回 null，外层打 `包里没有本章 + 前 8 个候选条目名`。

### 11.7 纯文本 → HTML

```text
text = String(bytes, UTF-8).removePrefix("\uFEFF")
如果 text 已含 <p / <div / <body（忽略大小写）→ 原样返回
否则按行转：每行 trim 后包 <p>...</p>，空行丢弃，再套 <html><body>...
转义：& → &amp;、< → &lt;、> → &gt;
```

### 11.8 付费 / 试读

| 情况 | 判定 | 展示 |
|---|---|---|
| HTTP 402 | 付费 | 试读 |
| body `errcode == -2223` | `NeedPayException` | 试读 |
| 包内 `paid=true` 且取不到正文 | 未购买 | “当前章节没购买” |
| `info.summary` 有内容 | 试读片段 | 按行转 HTML |
| 响应 HTML 里 `<` 开头 | 正常正文 | — |

试读内容**不写入本地缓存**：用户购买后再读会重新请求，不能把试读文本固化。

### 11.9 版本自愈（正文 499 / -2063）

```text
1) 完整 URL 请求
2) 失败且 errcode ∈ {499, -2063}：
   info.bookVersion（或顶层 bookVersion）就是正确版本 → 写回缓存 → 重发
   最多自愈 2 轮（服务端版本会在两个值之间来回跳）
3) 仍失败 → 精简 URL（只带 bookId/bookType/bookVersion/chapters/pf/pfkey）
4) 仍失败 → 打一条 `正文请求失败`，带 lite code / version / type / body 前 200 字
5) 200 但解不出正文 → 打 `解不出正文`（head 前 8 字节 hex + body 前 200 字），
   若 body 里还能读出 -2063 的版本号，按 2) 再试一次
```

---

## 12. 备份链路（完整）

### 12.1 备份文件格式（上传到微读的那份 txt）

```text
LEGADO-EINK-BACKUP
VERSION:1
ENCODING:base64
TIME:<秒级时间戳>
BYTES:<zip 字节数>
MD5:<zip 的 md5 hex>
DATA
<整段 base64，一行到底，不折行>
```

- 之所以不折行：微读导入 txt 按换行切章，折行会切出几千章，恢复要逐章拉，极慢。
- 老格式是明文，`%LT%` / `%GT%` 是尖括号占位，读到旧备份时替换回 `<` `>`。
- 文件名固定 `阅读E-ink_<秒级时间戳>.txt`，书名 = 去掉扩展名的文件名，恢复时按前缀 + 时间戳取最新。

### 12.2 上传顺序

```text
1) 生成本地 backup zip
2) buildPayload：头部 + base64（一行）
3) GET /cos/getcredential?name=<URL 编码后的文件名>
4) PUT COS（见 2.5 签名；host 兜底 region → accelerate → ap-shanghai → ap-guangzhou）
5) GET /cos/notify?name=<name>&path=<ObjectName>&cancel=false
   第 1 次等 0.8s，之后每 3s，最多 12 次；status=1 或返回 bookId 即成功
6) 成功后 GET /book/info?bookId=<CB_…> 确认入库
7) 删除历史旧备份：GET /shelf/sync?synckey=0 求差集 → POST /shelf/delete
```

### 12.3 策略

- 微读书架里**永远只保留最新一份**「阅读E-ink_」备份；上传失败一本都不删。
- 不碰本机书架同步；无手动清理入口。
- 上限 50 份时抛 `BackupLimitException`，提示用户去微读删书。
- 恢复：从最新备份书名取 `bookId`，读回 txt → 校验 `BYTES` 与 `MD5` → base64 解码 → 解 zip → 导回本地库。

---

## 13. 时长上报链路（完整）

### 13.1 触发点（阅读页 `ReadBookActivity`）

```text
initReadTimer → 每 60s 心跳 saveReadRecord()
saveReadRecord：spendTime = now - lastRecordTime，< 10s 直接丢弃
翻页（onTurnPage）：saveReadRecord(5000ms, pageAdvance = true)
  停留 ≥ 5s 才结算，只进聚合队列，不立刻发
退出（stopReadTimer）：saveReadRecord(5000ms, flush = true) → flushPending() 立刻发
```

### 13.2 聚合与限流

```text
WeReadReporter.onReadTime 累计 pendingSeconds
发送前置条件：now - lastSendAt >= 60s
按小时切片：hours[] 每项 {startOfHour, readingTime, timeZone, ttsTime}
本地 hour 累计存 weread_state 的 hour_<bookId>_<小时起点>，只保留最近 3 小时
```

### 13.3 单次上报内容

- `readingTime` = 本次聚合秒数；`hours[]` 里是该小时的累计（含之前未发成功的部分）。
- `summary` = 当前页正文前 200 字（服务端校验，缺失容易被静默丢弃）。
- `bookVersion` 必须存在，否则直接 `SendResult.FAIL`（日志：`上报缺 bookVersion`）。
- 签名见 2.1 / 2.3；`timestamp` 秒。

### 13.4 成功判定与失败处理

```text
OK   : body.succ == 1  或  body.synckey > 0
EXPIRED: HTTP 401/403 或 errcode ∈ {-2001, -2012, -2013} → 续期后重发
FAIL : 其它；打 `时长被丢弃` + 服务端原文 + 请求累计秒 + bookId
```

被丢弃时本地小时累计不回滚，下次聚合会带上，避免丢时长。

---

## 14. 导入挂载（完整）

```text
书架 /shelf/sync 全量 →
  for 每本：1 次 /book/chapterInfos 建目录（章节 url = chapterUid）→
            预缓存前 5 章正文 →
            其余章节读到时按需抓（WeReadChapterFetcher）
```

| 项 | 值 |
|---|---|
| 分组名 | `微信` |
| bookUrl 格式 | `weread://<bookId>` |
| 并发 | 4 本书同时挂载，每本内部章节串行 |
| 预缓存 | 5 章 |
| 失败重试 | 最多 5 次，跑完自动补一轮，也可手动「重试失败」 |
| 限速 | 全局 18 req/s，恢复 6 并发 |
| 同名处理 | 本地书架已有同名书则跳过不改动 |
| 目录保护 | 接口只回 N 章少于本地 / 目录为空 → 保留原目录，绝不清空 |

老书兼容：`chapter.url` 可能是章序号（81）而非 `chapterUid`（2036081），取章前用目录缓存核对，`url` 不在 uid 集合里就按 `index` 换成真 uid（日志：`章节 uid 修正`）。

---

## 15. 进度同步（完整）

```text
进 App（MainActivity）：WeReadSync.onEnterApp
  节流 APP_ENTER_THROTTLE_MS（30 秒）→ 续期 ensureAlive →
  强制 /shelf/sync → 有新书则自动导入 → 拉最近阅读书的云端进度
  → 云端章序比本地靠后则提示“已同步到第 N 章”

进阅读页（ReadBookActivity）：WeReadSync.onEnterRead
  拉 /book/getprogress → 章号对应的本地章 → 跳章

退出阅读页：上报 flush（见 13.1）
```

云端进度字段：`chapterUid` / `chapterIdx` / `offset` / `progress` / `updateTime`（秒）。

---

## 16. 账户数据取值（完整）

| 展示项 | 主来源 | 兜底 | 格式 |
|---|---|---|---|
| 昵称 | `user/profile.name` | `friend/ranking` 中 userVid 匹配的 `user.name` → 登录响应 `name` | `微信读书 • 昵称`，全空显示 `微信读书` |
| 累计阅读 | `totalReadingTime` | `readdata/detail?mode=overall` 的 `readTimes` 求和 → 本地 `weread_total_seconds` | `X 小时 Y 分` |
| 本周阅读 | `weekly/exchange.readingTime` | `readdata/detail?mode=weekly` 求和 | `readingDay=0` 且 0 秒显示 `—` |
| 书币 | `balance > 0 ? balance : peerBalance` | — | 保留两位小数，去尾零 |
| 赠币 | `giftBalance > 0 ? giftBalance : peerGiftBalance` | — | 同上 |
| 会员 | `expiredTime` / `remainTime` | `expired=1` 或已过期 → `未开通会员` | `会员 剩 N 天` / `会员 永久` |
| 体验卡 | `hintsForRecharge.buttonSubtitle` 含“体验卡/试用/体验” 或 `totalFreeReadDay > 0` | — | `体验卡 剩 N 天` |

天数：`(end - now) / 86_400_000` 向下取整（与 App 实机一致，8.18 天显示 8 天）。

---

## 17. 本地数据与清理

| prefs | 键 | 内容 | 清理 |
|---|---|---|---|
| `weread_session` | vid / accessToken / refreshToken / updatedAt / guestToken / nickname | 登录态 | token 过期只标记，不删 |
| `weread_session` | `weread_total_seconds` | 本地累计秒（兜底） | 不自动清 |
| `weread_device` | deviceId / installId | 设备身份 | **永不重置** |
| `weread_shelf` | books / time / toc_* / version_* / format_* / shell_* / sync_position | 书架与目录缓存 | 重置伪装时清 |
| `weread_state` | `hour_<bookId>_<小时起点>` | 每小时上报累计 | 只留 3 小时 |
| `wereadBackup` | list | 备份记录 | 最多 8 条 |
| `weread_report` | enabled | 是否上报 | 恒 true |

限速与并发：正文 18 req/s；恢复流程 6 并发；上报聚合窗口 60s；续期提前 90 分钟。

---

## 18. 日志（84 条）

完整明细见同目录 `日志清单.md`。归档只记原则：

- 留：会改变行为的失败（续期、降级、丢弃、跳过）、带服务端原文的错误体、数据异常（格式/缺字段/空目录/解包失败）。
- 删：成功路径（响应体、命中、入账、已同步）、同因重复、UI 已有反馈。
- 当前分布：鉴权 10、网络 2、账户 4、书架目录 7、正文 10、导入挂载 13、上报 7、备份 8、同步 4、UI 16。

---

## 19. 壳书 / 伪装进度（完整）

微读的进度上报必须挂在「微读里真实存在的一本书」上，但用户实际读的是本地书，于是用一本书做壳：

```text
shellBook(context)：
  1) 优先 prefs 里 pinned 的 KEY_SHELL_BOOK（如果它还在书架里）
  2) 否则只在「本地导入书」里挑：bookId 以 CB_ 开头，或 chapterCount <= 0
  3) 多本时取 chapterCount 最大，其次 readUpdateTime 最新
  没有本地导入书 → 返回 null（此时不上报，日志“没有可用的壳书”）
```

伪装推进（每翻一页一次）：

```text
PAGES_PER_CHAPTER = 10
advanceShell(bookId)：
  若当前壳书不是这本 → 记 KEY_SHELL_BOOK=bookId，章=0，页=0，返回
  否则 pages += 1；pages >= 10 → pages -= 10，chapter += 1
```

合成位置：

```text
shellPosition：
  chapter = 已推章号，clamp 到 [0, toc.size-1]
  pages   = 已推页数，clamp 到 [0, 9]
  inChapter = pages / 10
  progress  = ((chapter + inChapter) * 100 / toc.size) 取整，clamp 到 [1,100]
  chapterUid = toc[chapter].uid
```

重置伪装（弹窗按钮「重置伪装」）：`resetShell(shellId)` 把章号、页数清零，壳书不变。

上报时的目标选择（`WeReadReporter.resolveTarget`）：

```text
1) 先按书名/作者匹配书架里的书 → 正常映射真实进度
2) 匹配不到 → 用壳书 + 合成位置（shell = true）
3) 连壳书都没有 → 放弃本次上报
```

---

## 20. 书架缓存 / 封面 / 位置映射（完整）

### 20.1 缓存与 TTL

| 缓存 | 键 | 有效期 | 上限 |
|---|---|---|---|
| 书架列表 | `books` + `time` | 24 小时（`SHELF_TTL_MS`），`force=true` 忽略 | 全量 |
| 章节目录 | `toc_<bookId>` + `toc_time_<bookId>` | 7 天（`TOC_TTL_MS`） | 最多 40 本（`TOC_CACHE_LIMIT`），超出淘汰最旧 |
| 书版本 | `version_<bookId>` | 无 TTL，版本变化时覆盖 | — |
| 书格式 | `format_<bookId>` | 无 TTL | — |
| 封面 | `cover_<bookId>` | 无 TTL | — |
| 阅读位置 | `sync_position` | 无（`isPositionSync` 恒 true） | — |

- 书架同步会把 `updateTime` / `readUpdateTime` 从**秒**转毫秒后入库。
- 目录请求失败自动重试 3 次（间隔 1.5s、3s），全失败退回旧缓存；`lastTocError` 保存最后一次原因给弹窗显示。

### 20.2 书名匹配（本地书 → 微读书）

```text
normalize：去空格、去标点、小写
1) 精确同名集合：多本时优先作者匹配，否则取第一本
2) 模糊集合：长度 ≥ 2 且互相包含
   优先作者匹配；否则取标题长度差最小的
3) 都失败 → null
```

### 20.3 本地章序 → 微读章序

```text
mapPosition(localIndex, localTotal, chapterOffset, chapterLength)：
  index = localIndex * toc.size / localTotal   （clamp 到 [0, toc.size-1]）
  inChapter = chapterLength > 0 ? chapterOffset / chapterLength : 0
  progress  = ((index + inChapter) * 100 / toc.size) 取整，clamp 到 [1,100]
  chapterUid = toc[index].uid
```

`Position(chapterUid, progress, chapterIndex)`；章内偏移上报时用 `chapterOffset`，总长用 `chapterLength`。

### 20.4 封面

`GET /book/info` → `cover` / `bookCover` / `image` 三选一；本地按 `cover_<bookId>` 缓存 URL，不重复请求。

---

## 21. 备份恢复（完整）

### 21.1 找最新备份

```text
latest(forceSync)：
  forceSync → /shelf/sync 强制刷新
  从书架里筛 title 以「阅读E-ink_」开头的书
  时间 = 书名去掉前缀后的数字（秒）
  取时间最大的一本；书架拿不到 → 用本地 wereadBackup 列表兜底
```

### 21.2 读回正文

```text
1) 有缓存 files/wereadText/<bookId>.txt 且非空 → 直接读
2) 否则 /book/chapterInfos 取目录（force）
3) 6 路并发逐章 fetchChapter → toPlainText，按章序拼，换行连接
4) 任何一章失败 → 抛「有 N/M 章读取失败，请重试一次微读恢复」
5) 成功后写缓存
```

### 21.3 校验与还原

| 情况 | 处理 |
|---|---|
| `ENCODING:base64`（新格式） | 校验 `BYTES` 长度与 `MD5` → base64 解码 → 直接得到 zip |
| 旧明文格式 | 按 `=== FILE: <name> ===` … `=== END FILE ===` 切回文件 → `ZipUtils.zipFiles` 重建 zip；必须含 `bookshelf.json`，否则报“内容可能被截断” |
| 恢复失败 | 删掉 `wereadText` 缓存，允许下次重新拉 |

最终都交给 `Restore.restore(context, zip.toUri())` 覆盖本地库；临时目录 `wereadRestore` 与 `weread_restore.zip` 无论成败都删。

### 21.4 移出书架

`removeBooks(bookIds)` → `POST /shelf/delete`，body 三个数组（`bookIds` 有值，`albumIds`/`archiveIds` 空）。

---

## 22. 限速与并发（完整）

| 位置 | 参数 | 说明 |
|---|---|---|
| `WeReadRate` | 18 令牌/秒，桶容量 18 | 令牌桶：按纳秒补令牌，不足则 `delay(至少 5ms)`；**只用于正文下载与 COS 上传**，时长上报不走 |
| 正文下载 | 18 req/s | 每章请求前 `acquire()` |
| 导入挂载 | 4 本书并发 | 每本内部章节串行 |
| 备份恢复 | 6 章并发 | `Semaphore(6)` |
| 上报聚合 | 60s 一次 | 退出 `flushPending` 立即发 |
| 续期提前量 | 90 分钟 | 保活 25 分钟 |
| 进 App 同步节流 | 30 秒（`APP_ENTER_THROTTLE_MS`） | 短时间反复切前后台不重复拉书架 |

---

## 23. 未使用 / 已废弃（避免移植时误接）

| 项 | 状态 |
|---|---|
| `WeReadEpub.write` / `sanitize` / `escape` | **UNUSED**：把抓下的章节打包成 EPUB3（mimetype STORED、container.xml、content.opf、nav.xhtml、toc.ncx、c{i}.xhtml），当前代码里没有任何调用点，移植可跳过 |
| 备份旧明文解析 `FILE_START` / `FILE_TAIL` / `END_MARK` | 仅为兼容历史备份，新备份一律 base64 |
| `POST /cos/receive` | 恒 `-2427`，死接口 |
| `GET /book/uploadProgress` | `-2007`，不支持 |
| `KEY_SHELL_PAGES` / `KEY_SHELL_CHAPTER` | 仅伪装进度使用，不是真实阅读位置 |
