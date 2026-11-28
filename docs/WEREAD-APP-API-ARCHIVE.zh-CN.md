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
