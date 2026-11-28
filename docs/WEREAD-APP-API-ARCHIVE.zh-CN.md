# 微信读书 App 通道 · 接口归档

> 逆向对象：`weread1022.apk`（10.2.2，`com.tencent.weread`，`libencrypt.so` + `classes*.dex`）。渠道只用安卓，无 iOS 参数。
> 归档时间：2026-11-28。目标：可直接移植到任意语言/平台。

---

## 0. 移植前提

| 能力 | 用途 |
|---|---|
| HTTP/1.1 客户端 | COS PUT **强制** HTTP/1.1；其余接口不限 |
| UTF-8 编解码 | 签名替换按 UTF-8 字节，不是字符 |
| Base64 解码 | 256 字节替换表、二维码图、正文口令、备份 payload |
| SHA-256 + hex | `GenSignature` 与 `sha256(ts+deviceId+random)` |
| HMAC-SHA1 + hex | COS v5 签名 |
| AES-128-CBC | 正文 `encryptKey` → zip 口令 |
| 毫秒 / 秒时间戳 | `/login` 用毫秒，`/book/read` 用秒 |
| JSON、URL 编码 | body 键名大小写敏感；中文名与 COS path 必须编码 |

三个最容易踩的坑：时间戳单位、`pf` 只有一个合法值、POST 必须 `Accept-Encoding: identity`。

---

## 1. 公共层

### 1.1 常量

| 名称 | 值 |
|---|---|
| `BASE` | `https://i.weread.qq.com` |
| `UA` | `WeRead/10.2.2 WRBrand/honor Dalvik/2.1.0 (Linux; U; Android 16; AAK-AN00 Build/HONORAAK-AN00)` |
| `appver` | `10.2.2.10167650` |
| `basever` | `10.2.2.10167650` |
| `baseapi` | `36` |
| `osver` | `16` |
| `channelId` | `22` |
| `PF` | `wechat_wx-2001-android-100-weread`（全通道唯一值） |
| `modernVersion` | `10.2.3.94`（仅正文下载） |
| `WX_APP_ID` | `wxab9b71ad2b90ff34`（仅扫码） |
| `COS_BUCKET` | `weread-epub-1258476243`（由 credential 返回） |

### 1.2 请求头

```http
accessToken: <token>       // 登录/续期传 "-"
vid:         <vid>         // 登录/续期传 "-"
baseapi:     36
appver:      10.2.2.10167650
basever:     10.2.2.10167650
osver:       16
channelId:   22
User-Agent:  <UA>
```

POST 追加：

```http
Content-Type: application/json; charset=UTF-8
Accept-Encoding: identity
```

- 每次请求独立连接（`Connection: close`），超时 25s。
- 不能带 `Accept-Encoding: gzip`（网关 400）。
- 扫码三支（`/wxticket`、open.weixin qrconnect、l 长轮询）只带 UA。
- `deviceId` / `installId`：32 位小写 hex，首次生成后固定，参与签名与 body。

### 1.3 过期与续期

```text
过期：HTTP 401/403，或 body.errcode ∈ {-2001, -2012, -2013}
处理：首次请求命中过期且允许续期 → 续期 → 用新 token 重发一次（禁用续期防递归）
     续期失败 → 标记过期，提示重新扫码
     /login 自身永不触发续期
提前量 90 分钟；保活 25 分钟一次；续期互斥单飞（并发只打一次 /login）
```

### 1.4 重试

```text
maxAttempts = 3
网络异常（DNS/超时/重置）→ code = -1，sleep(350ms × attempt) 后重试
第 1 次失败且 expired → 先续期再重发
业务 errcode 不重试（除正文 499/-2063 的自愈路径）
```

---

## 2. 算法

### 2.1 GenSignature

```text
输入：string 数组 elements
1) RemapString：每个元素按 UTF-8 字节逐字节查表 out[i] = TABLE[b & 0xFF]
   TABLE = rodata 0xd9fc 起 256 字节
2) 追加盐 "5a6f1" 的 ASCII 字节（不替换），作为第 n+1 个元素
3) 排序：按替换后的字节做无符号字典序；前缀相同短者在前
4) 无分隔拼接成 src
5) key = 全串字节逐个 XOR 后 % 11
   out[(key + i) % len] = src[i]      // 按字节左旋
   hex1 = sha256(out) → 64 位小写 hex
6) 把 hex1 的 ASCII 字节当输入，重复 5) → 输出最终 64 位 hex
```

256 字节表（Base64，解码正好 256 字节）：

```text
NMpVQB22k8YxMCk1Mqe4EcK1FvqLsSSkEJAE6Qj4O4qcjET5vFxp4qHa0tN1ifceLVBW13JTvyL7IA8BLkWH
bmZI8uDN/mepQ/SUUc6lSu4TJo7MqjMUXQ45u8+RK4FN6pnsGiyFxdk2dEsY4fE9nUGftBcN1ky+3K+XK
HfwYv9xwcgnj2xoqJvmWRwbEgmYTj8GNwC6HwoZL8nV0FdJb/0l5GEMQsuWZF/brWAjjZptw8RePrmSar
1bB392le1Pq4R6gOd4x+Xrc4Nr/DhGfUdls1JjOgXR76Om3p48Aq6ye6D28yrArIYDWlQL9YLUfuPfsNj
dIeh8iKJ5WHC3FQ==
```

Python 参考实现：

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
    items.sort()
    return mix(bytes.fromhex(mix(b"".join(items)))

def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()
```

Java/C# 注意：`byte` 有符号，排序必须用无符号比较器。

### 2.2 签名元素

| 接口 | 元素 | 时间戳 |
|---|---|---|
| `POST /book/read` | `[guest_token, random, timestamp, payload]` | 秒 |
| `POST /login`（refreshToken 续期） | `[guest_token, deviceId, timestamp, random, refreshToken]` | 毫秒 |

`random` 取 `0..999`，十进制字符串参与签名，同时原值写进 body。

### 2.3 payload 拼接（`/book/read`）

```text
payload = vid + "_" + deviceId + "_" + appId + "_" + bookId + "_" + risk + "_"
        + timeZone + "_" + readingTime + "_" + ttsTime + "_"
        + 每个 hour 依次追加：startOfHour + "_" + timeZone + "_" + readingTime + "_" + ttsTime
          （hour 之间同样用 "_" 连接，末尾无下划线）
```

`vid` 是用户 vid（不是 guest_token）；`appId` 的值等于 `deviceId`。

### 2.4 登录首包签名

```text
POST /login（wx_code 换 token）：signature = sha256(timestamp + deviceId + random)
```

不查表、不加盐、不排序，四个字符串直接相连。

### 2.5 COS v5 签名（STS）

```text
keyTime   = "{now-60};{now+3600}"            // 秒
signKey   = HMAC-SHA1(SecretKey, keyTime)    // 结果为 hex 字符串
headers   = 字典序三个键：content-type, host, x-cos-security-token
headerList= "content-type;host;x-cos-security-token"
headerStr = "key=urlencoded(value)" 用 & 连接
httpStr   = "put\n" + path + "\n\n" + headerStr + "\n"
stringToSign = "sha1\n" + keyTime + "\n" + sha1Hex(httpStr) + "\n"
signature = HMAC-SHA1(signKey, stringToSign)  // hex

Authorization: q-sign-algorithm=sha1&q-ak={SecretId}&q-sign-time={keyTime}
              &q-key-time={keyTime}&q-header-list={headerList}&q-url-param-list=
              &q-signature={signature}
```

`q-header-list` 必须 `;`（用 `&` 回 403）；path 必须与实际 URI 一致。

---

## 3. 登录

| # | 请求 | 参数 | 应答 |
|---|---|---|---|
| 3.1 | `GET /wxticket?nonceStr=weread` | 只带 UA | `{"timeStamp":"…","signature":"…"}` |
| 3.2 | `GET https://open.weixin.qq.com/connect/sdk/qrconnect?appid=wxab9b71ad2b90ff34&noncestr=weread&timestamp=<ts>&scope=snsapi_userinfo,snsapi_friend&signature=<sig>&scheme_data=(null)` | 只带 UA | `{"uuid":"…","qrcode":{"qrcodebase64":"…"}}`（`\/` 还原为 `/`） |
| 3.3 | `GET https://long.open.weixin.qq.com/connect/l/qrconnect?uuid=<uuid>&last=<n>&f=json` | `last` 初值 0，之后传上次 `wx_errcode` | `{"wx_errcode":405,"wx_code":"…"}` 或 `window.wx_errcode=404;window.wx_code=''`；405=确认、403=取消、404=待扫 |
| 3.4 | `POST /login` | 见下 | `vid` / `accessToken` / `refreshToken` / `name` |
| 3.5 | `POST /login`（续期） | body 同上，`code` 换 `refreshToken`，签名换 GenSignature | 新 token；`errcode=-2041` 表示 refreshToken 作废 |

3.4 body：

```json
{
  "refCgi": "", "installId": "<installId>", "inBackground": 0,
  "trackId": "<uuid>", "timestamp": 1795860000123,
  "isFromQrcode": 0, "deviceId": "<deviceId>", "deviceType": 2,
  "code": "<wx_code>", "deviceName": "Android",
  "signature": "<sha256(ts+deviceId+random)>", "wxToken": 1,
  "isAutoLogout": 0, "appFirstInstall": 0, "random": 123
}
```

`guest_token` 来源：`GET /feature?synckey=0` → `feature.guest_token`，账号维度缓存。

---

## 4. 书架 / 目录 / 进度

### 4.1 书架

```http
GET /shelf/sync?synckey=0&teenmode=0
```

```json
{"books":[{"bookId":"44830746","title":"…","author":"…","cover":"…",
 "version":1234567890,"format":"epub","type":0,"chapterCount":435,"readUpdateTime":1795800000}],
 "bookProgress":[{"bookId":"44830746","updateTime":1795800000,"chapterIdx":47,"chapterUid":47,"progress":12}],
 "synckey":123}
```

`updateTime` / `readUpdateTime` 是**秒**；`books` 也可能挂在 `data.books` 下。

### 4.2 目录

```http
POST /book/chapterInfos
```

```json
{"bookIds":["44830746"],"synckeys":[0],"teenmode":0}
```

三种应答形态都要兼容：

```json
{"data":[{"bookId":"…","synckey":1234567890,"updated":[{"chapterUid":1,"chapterIdx":1,"title":"…"}]}]}
{"data":{"updated":[{"chapterInfos":[…]}]}}
{"updated":[{"chapters":[…]}]}
```

`data[0].synckey` 就是 `bookVersion`；判断数组是否为章节数组：首元素含 `chapterUid` 或 `chapterIdx`。

### 4.3 其他

| 请求 | 用途 | 关键字段 |
|---|---|---|
| `GET /book/info?bookId=` | 单书信息 | `bookVersion`、`format`、`payType`、`finished`、`cover`/`bookCover`/`image` |
| `GET /book/getprogress?bookId=` | 云端进度 | `chapterUid`、`chapterOffset`、`progress`、`updateTime`（秒） |
| `GET /book/readinfo?bookId=&finishedBookCount=1&finishedBookIndex=1&finishedDate=1&readingBookCount=1&readingBookIndex=1` | 阅读状态 | `chapterUid` 等 |
| `POST /shelf/delete` body `{"bookIds":[],"albumIds":[],"archiveIds":[]}` | 移出书架 | 三数组缺一 → `-2003` |

---

## 5. 正文下载

```http
GET /book/chapterdownload?bookId=<id>&bookType=<epub|txt>&bookVersion=<ver>
    &chapters=<uid逗号列表>&modernVersion=10.2.3.94
    &pf=wechat_wx-2001-android-100-weread&pfkey=pfkey
    &release=1&screenSize=16x9&synckey=<ver>&zoneId=1
```

| 参数 | 说明 |
|---|---|
| `bookType` | 电子书 `epub`（有 `encryptKey`）/ 网文 `txt`（无 key） |
| `bookVersion` | 目录 `synckey` 或书架 `version` |
| `pfkey` | 字面量 `pfkey` |
| `synckey` | 与 `bookVersion` 同值 |

精简兜底：

```http
GET /book/chapterdownload?bookId=<id>&bookType=<epub|txt>&bookVersion=<ver>&chapters=<uids>&pf=<PF>&pfkey=pfkey
```

| 结果 | 含义 | 处理 |
|---|---|---|
| `499` | 版本不匹配 | 读 body 里的 `info.bookVersion` 换版本重发（最多 2 轮） |
| `-2063` | 同上 | 同上 |
| `402` + `-2223` | `NeedPayException` | 只回试读 |
| 200 无 `key` | 版本错 | 换版本重试 |

---

## 6. 正文应答解析

### 6.1 gzip

```text
raw 以 1f 8b 开头 → GZIPInputStream 解一层
encryptKey 在响应头，不在 body
```

### 6.2 encryptKey → zip 口令（AES-128-CBC）

```text
rawKey   = (vid 重复 4 次) 的 UTF-8 字节
key      = rawKey[0..15]
iv       = rawKey[16..31]
plain    = AES-128-CBC-PKCS5 解密(Base64(encryptKey 的 "\/" 还原为 "/"), key, iv)
password = plain 的 UTF-8 字符串        // zip 的 ZipCrypto 口令
```

解密失败按空口令试解（未加密 zip 仍可读）。

### 6.3 包判定顺序

```text
1) tar：readTar(raw) 成功且非空
2) zip：raw[0]=='P' && raw[1]=='K' → unzip(raw, password)
3) 直接 HTML：文本 trimStart 后以 "<" 开头 → 原样当正文
```

### 6.4 tar 读取器

```text
头 512 字节：
  name   = [0,100)    去尾部 \0 与空格
  mode   = [100,108)  八进制
  size   = [124,136)  八进制
  prefix = [345,500)  ustar 前缀
  fullName = prefix 非空 ? prefix/name : name，去前导 "./"
  dataStart = 头偏移 + 512
  下一条 = dataStart + ((size+511)/512)*512
```

无 `ustar` 魔数按 v7：首条 `name` 非空且 `mode` 可按八进制解析。目录（`/` 结尾）与 `size=0` 跳过；最多 512 条。

### 6.5 zip 读取器（ZipCrypto）

```text
找 EOCD 0x06054b50（从尾部最多回退 65535 字节）
count = +10；中央目录起点 = +16
每条中央目录项（0x02014b50）：
  flags[8]、method[10]、compressedSize[20]、nameLen[28]、extraLen[30]、
  commentLen[32]、localOffset[42]、name[46..]
本地头：dataStart = localOffset + 30 + nameLen + extraLen
flags & 1 → ZipCrypto：
  key0=0x12345678 key1=0x23456789 key2=0x34567890；CRC32 多项式 0xEDB88320
  update: k0=crc32(k0,b); k1=(k1+(k0&0xff))*134775813+1; k2=crc32(k2,k1>>>24)
  byte: temp=((k2|2)&0xffff); ((temp*(temp^1))>>>8)&0xff
  先丢 12 字节加密头，再解 compressedSize-12
method 0 = store；method 8 = Inflater(true)
```

### 6.6 包内取章

```text
info = files["info.txt"] 或第一个以 info.txt 结尾的条目（解析前去 BOM）
```

| 类型 | info.txt | 取章 |
|---|---|---|
| EPUB | `ChapterList`，章有 `files[]` | 按 `files[]` 顺序取分片，字节首尾拼接，结果 > 8 字节即成功 |
| TXT | `ChapterInfoTxtList`，`chapters[]` 带 `chapterUid` / `paid` | 条目名 `^<bookId>_<uid>([_.].*)?$`，优先 `_s` → `_o` → 目录里唯一文件 |

章节数组可能叫 `chapters` 或 `data`。找不到章且 `paid=true` → 未购买；都没有 → 视为包里缺章。

### 6.7 纯文本转换

```text
去 BOM；已含 <p/<div/<body → 原样返回
否则按行：trim 后包 <p>…</p>，空行丢；转义 & < >
```

### 6.8 试读

`info.summary` 有内容 → 按行转 HTML 当试读；没有 → “当前章节没购买”。试读不写缓存。

---

## 7. COS 上传

### 7.1 取临时密钥

```http
GET /cos/getcredential?name=<URL 编码后的文件名>
```

```json
{"bucket":"weread-epub-1258476243","region":"accelerate",
 "ObjectName":"/private/397844434/CB_1234567890",
 "Response":{"Credentials":{"TmpSecretId":"…","TmpSecretKey":"…","Token":"…"}}}
```

### 7.2 上传

```http
PUT https://<bucket>.cos.<region>.myqcloud.com<ObjectName> HTTP/1.1
Content-Type: text/plain; charset=utf-8
x-cos-security-token: <Token>
Authorization: <见 2.5>
```

host 兜底：`{bucket}.cos.{region}` → `…cos.accelerate…` → `…cos.ap-shanghai…` → `…cos.ap-guangzhou…`，每换 host 重签。

### 7.3 通知入库

```http
GET /cos/notify?name=<encodedName>&path=<encodedObjectName>&cancel=false
```

```json
{"status":1,"bookId":"CB_1234567890"}
```

第 1 次 0.8s，之后每 3s，最多 12 次；`status=1` 或返回 `bookId` 即成功。

### 7.4 上传文件格式

```text
LEGADO-EINK-BACKUP
VERSION:1
ENCODING:base64
TIME:<秒级时间戳>
BYTES:<zip 字节数>
MD5:<zip md5>
DATA
<整段 base64，一行到底>
```

不折行是因为微读导入 txt 按换行切章，折行会被切成几千章；`<` `>` 在旧明文格式里用 `%LT%` `%GT%` 占位。

---

## 8. 时长上报

```http
POST /book/read
```

```json
{
  "appId":"<deviceId>", "autoTime":0,
  "bookId":"44830746", "bookVersion":1234567890,
  "chapterIdx":375, "chapterOffset":120, "chapterProgress":0,
  "chapterUid":375, "currentProgress":1,
  "deviceId":"<deviceId>",
  "hours":[{"startOfHour":1795856400,"readingTime":180,"timeZone":"Asia/Shanghai","ttsTime":0}],
  "installId":"<installId>",
  "isLecture":0, "isStoryFeed":0, "lectureTextTime":0, "lectureTime":0, "novalTime":0,
  "progress":12, "random":321, "readingTime":180,
  "recordCreateTimeZone":"Asia/Shanghai", "reviewId":"", "risk":0,
  "sourceModule":"unknown", "summary":"<本页正文前 200 字>",
  "timestamp":1795860000, "ttsTime":0,
  "signature":"<GenSignature([guest_token, random, ts秒, payload])>",
  "voiceType":-1, "wordCount":0
}
```

| 字段 | 说明 |
|---|---|
| `appId` / `deviceId` | 同值，都是 deviceId |
| `bookVersion` | 必须与目录 `synckey` 一致 |
| `chapterOffset` | 章内已读字符数 |
| `hours[]` | 每项 `startOfHour`（秒）+ `readingTime`（该小时秒数）+ `timeZone` + `ttsTime` |
| `readingTime`（顶层） | 本次上报总秒数 |
| `timestamp` | **秒** |
| `summary` | 本页正文前 200 字，缺失容易被服务端丢弃 |

成功判定：`succ == 1` **或** `synckey > 0`。

---

## 9. 账户

| # | 请求 | 方法/参数 | 字段 |
|---|---|---|---|
| 9.1 | `/user/profile` | **GET**，必须带 `=1` 开关：`?totalReadingTime=1&curMonthReadTime=1&readHistory=1&continueReadDays=1&readCount=1` | `name`、`totalReadingTime`(秒)、`curMonthReadTime`、`readHistoryCount`；不带开关只回 `canExchangeDay/exchangeMsg/wechatFriendCount/wechatFriendSubscribeCount` |
| 9.2 | `/readdata/detail` | **GET**，`?baseTime=0&defaultPreferBook=0&mode=overall`（或 `weekly`） | `readTimes` = `{整点秒: 秒}`、`readDays` |
| 9.3 | `/weekly/exchange` | **POST JSON**，GET 必 `-2003` | body `{"awardLevelId":0,"awardChoiceType":0,"isExchangeAward":0,"isVisitReadGoal":1,"unread":0,"pf":"<PF>"}`；返回 `readingTime`、`readingDay`、`isMCardVip`、`readtimeAwards[]` |
| 9.4 | `/pay/balance` | **POST JSON**，GET 必 `-2003` | body `{"zoneid":1,"noSnapshot":0,"requireExpiry":1,"pf":"<PF>","release":1}`；返回 `balance`、`peerBalance`、`giftBalance`、`peerGiftBalance`、`expiryBalance`、`peerExpiryBalance`、`isPromoting`、`paperBalance`、`incentive` |
| 9.5 | `/pay/memberCardSummary` | **GET**，`?pf=android&snapshot=1&source=reader&sn=1&student=1&checkPay=1` | `expiredTime`(秒)、`remainTime`(秒)、`expired`、`permanent`、`totalFreeReadDay`、`hintsForRecharge.buttonSubtitle` |
| 9.6 | `/friend/ranking` | **GET**，`?mine=1&synckey=0` | `ranking[i].user.name`、`user.userVid` |

### 9.1 钱包口径

```text
同一次响应里两个平台互斥：balance 与 peerBalance 一个为 0、一个有值
coin     = balance > 0 ? balance : peerBalance
giftCoin = giftBalance > 0 ? giftBalance : peerGiftBalance
金额是小数（2.68），不能用整型接
```

### 9.2 会员口径

```text
expired != 0 → 未开通
permanent != 0 → 永久
end = expiredTime(秒)*1000，缺失时 now + remainTime*1000
剩余天数 = (end - now) / 86_400_000    // 向下取整
体验卡 = buttonSubtitle 含“体验卡/试用/体验” 或 totalFreeReadDay > 0
```

---

## 10. 错误码

| 码 | 含义 | 处理 |
|---|---|---|
| `-2001` / `-2012` / `-2013` | token 过期/无效 | 续期 |
| `-2003` | 参数格式错误（方法用错、缺必填、body 非 JSON） | 核对方法 |
| `-2041` | refreshToken 作废 | 重新扫码 |
| `-2063` | bookVersion 不匹配 | 换版本重发 |
| `-2223` | 付费内容 | 试读 |
| `-2427` | `/cos/receive` 死接口 | 弃用 |
| `499` | 正文版本不匹配 | 换版本 |
| `402` | 正文付费 | 试读 |
| `403` | COS 签名错（`q-header-list` 用了 `&`） | 改 `;` |
| `400` | POST 带了 `Accept-Encoding: gzip` | 改 `identity` |

---

## 11. 废弃 / 未使用

| 项 | 状态 |
|---|---|
| `POST /cos/receive` | 恒 `-2427` |
| `GET /book/uploadProgress` | `-2007` |
| 备份旧明文格式（`=== FILE: ===` / `=== END FILE ===`） | 仅历史兼容，新备份一律 base64 |
| EPUB3 打包（mimetype STORED + container.xml + content.opf + nav.xhtml + toc.ncx + c{i}.xhtml） | 代码里无调用点，移植可跳过 |

---

## 12. 移植检查清单

1. `accessToken` / `vid` 是驼峰，其余头全小写。
2. `User-Agent` 与 `appver` 版本号必须同源。
3. POST 必须 `Content-Type: application/json; charset=UTF-8` + `Accept-Encoding: identity`。
4. `/login` 时间戳毫秒，`/book/read` 秒，`hours[].startOfHour` 秒。
5. `random` 0..999，body 与签名同一个值。
6. `GenSignature` 元素顺序无关，但元素内容（guest_token / refreshToken）一字不差。
7. 替换表 256 字节；排序无符号（Java/C# 注意 byte 有符号）。
8. 两遍 SHA-256 的旋转键各取当前输入的 XOR，不复用第一遍。
9. `pf` 全通道 `wechat_wx-2001-android-100-weread`；唯一例外 `/pay/memberCardSummary` 传 `pf=android`。
10. COS 必须 HTTP/1.1；`q-header-list` 分号；`q-signature`、`q-key-time` 不可省。
11. `/shelf/delete` 三个数组必须存在（可为空）。
12. 金额用小数类型。
13. `/user/profile` 必须带 `=1` 开关。
14. 正文 `encryptKey` 解密用的 key/iv 来自 **vid**，不是 deviceId。
15. 正文包可能 gzip → tar / zip / HTML 三种，判定顺序不能反。
