# kiikoread 最新固件代码地图

本文对应当前工作区的最新固件源码，用于说明 GitHub 仓库 `wegooo-cell/read-pico-reader` 的目录职责、两款设备的差异、共享功能入口和微信读书缓存链路。

## 1. 当前基线

- 分支：`integration/s31-6m`
- 基线提交：`ddfa24a9435b4e97111492d791c6647f04d4c8`
- S31 工程名：`Kiikoread_Metalio_S31`
- Pico 工程名：`Read_Pico`
- 构建系统：ESP-IDF 6.1
- 支持设备：Pico（ESP32-S3）和 S31（ESP32-S31）
- S31 OTA 应用槽：6 MiB，`ota_0` 从 `0x10000` 开始

工作区中仍有针对双设备和微信读书功能的未提交改动。本文描述的是当前文件内容，不代表这些改动已经合并到 GitHub 的 `main`。

## 2. GitHub 目录命名和职责

仓库根目录保持 GitHub 当前命名，不把板型目录改成产品名。这样可以继续使用现有的 CMake 板级覆盖规则。

```text
read-pico-reader/
├─ main/                 共享应用、阅读器、UI、书籍和系统逻辑
├─ boards/               板型差异、硬件实现、板级资源和板级测试
│  ├─ pico/              Pico 板型
│  └─ metalio47/         Metalio S31 板型
├─ components/           可复用 ESP-IDF 组件和外设驱动
├─ cmake/                板型选择和源码覆盖规则
├─ tools/                构建、打包、刷机辅助和主机测试
├─ flash/                可发布刷机包、清单和网页刷机资源
├─ docs/                 用户文档、开发文档、发布记录和代码地图
├─ assets/               仓库级发布或网站资源
├─ licenses/             项目和第三方许可
└─ .github/              GitHub Actions 和仓库配置
```

### `main/`

`main` 是共享源码根目录。除板级替换文件外，两款设备共用这里的入口、应用状态机、UI 和书籍解析代码。

```text
main/
├─ app/                  应用框架、配置、网络空闲、省电和恢复策略
├─ apps/                 首页、书架、文件、传输、设置、阅读应用及阅读器片段
├─ book/                 EPUB/TXT、书架、缓存、阅读进度和微信读书实现
├─ ui/                   通用控件、导航、手势、输入法、锁屏和壁纸
├─ font/                 内建字体、字体缓存、在线字体和字体上下文
├─ factory/               出厂检测、自检和 VCOM 配置
├─ assets/                共享内建字体和图标资源
└─ 系统根文件             启动、睡眠、设置、锁屏、升级和时间服务
```

关键共享入口：

| 功能 | 入口文件 | 主要实现 |
| --- | --- | --- |
| 主循环和应用注册 | `main/app/app_loop.c`、`main/app/app_registry.c` | 页面切换、任务轮询、事件分发 |
| 首页 | `main/apps/app_dashboard.c` | 最近阅读、书架卡片、Wi-Fi 和系统状态 |
| 本地书架与阅读 | `main/apps/app_book.c` | 书架、打开书籍、章节和阅读器入口 |
| 微信读书 | `main/apps/app_weread.c` | 登录验证、书架、缓存操作、同步和阅读入口 |
| 文件传输 | `main/apps/app_transfer.c`、`components/read_pico_transfer/` | Wi-Fi/热点/USB 传输和状态管理 |
| 系统设置 | `main/apps/app_device_settings.c` | 网络、省电、显示、设备和升级设置 |
| 正文阅读 | `main/apps/book_reader_weread.inc`、`main/apps/book_reader_heading.inc` | 微信读书正文显示、章节标题和章节进度 |
| 阅读进度 | `main/apps/book_reader_progress.inc`、`main/book/book_progress.c` | 本地章节进度、状态栏和统计进度 |
| 微信读书协议 | `main/book/weread.c`、`main/book/weread_protocol.c` | 会话、请求、分片、协议字段和错误处理 |
| 微信读书缓存 | `main/book/weread_cache.c`、`main/book/weread_epub.c` | 缓存状态、临时文件、EPUB 组合和原子落盘 |
| 微信读书封面 | `main/book/book_weread_cover.c` | 封面下载、标题更新和封面缓存 |
| 本地书籍解析 | `main/book/book_epub.c`、`main/book/book_txt.c`、`main/book/html_text.c` | EPUB、TXT、HTML 和 ZIP 解析 |
| 低功耗网络策略 | `main/app/app_network_idle.inc`、`main/app/cellular_policy.c` | 普通阅读 Wi-Fi 休眠、微信读书阅读/上报保持网络 |
| OTA 和本地升级 | `main/ota_*.c`、`boards/*/partitions.csv` | 升级校验、双槽切换和分区约束 |

## 3. `boards/` 板级目录

板级目录名称与 GitHub 保持一致。产品名称在 `board.json` 和板级配置中声明，不能用目录重命名代替。

### `boards/pico/`

Pico 目录提供 ESP32-S3 的板级后端、默认配置、分区、显示驱动替换、资源和测试。共享 `main` 中使用 `kiiko_board_sources()` 选择源码时，如果该目录存在同路径文件，就使用 `boards/pico/src/<相对路径>` 覆盖共享实现。

重点内容：

- `board.json`：板型 ID、ESP-IDF target、工程名和版本
- `board.cmake`：读取板级元数据
- `partitions.csv`：Pico 分区布局
- `sdkconfig.defaults`：ESP32-S3 默认配置
- `src/main/`：Pico 的启动、显示、睡眠、设置和资源替换
- `src/main/book/`：Pico 专用阅读缓存和书籍辅助实现
- `tests/tools/`：Pico 板级主机测试

### `boards/metalio47/`

`metalio47` 是 S31 的 GitHub 板型目录。名称保留是为了兼容现有构建接口，但 `board.json` 将产品名声明为 `Metalio S31`，编译目标是 `esp32s31`。

重点内容：

- `board.json`：S31 的工程名 `Kiikoread_Metalio_S31`、版本 `0.3.3-rc118` 和目标芯片
- `partitions.csv`：S31 6 MiB OTA 槽
- `sdkconfig.defaults`：S31 的 Flash、PSRAM、Wi-Fi、TLS、DMA 和 BLE 配置
- `board_hw.c`：板级身份门面
- `src/bootloader_components/`：S31 电源键启动钩子
- `src/components/epdiy/`：S31 面板和 EPDiy 路径
- `src/components/read_pico/`：S31 的 SD、初始化和显示时序替换
- `src/main/`：S31 启动、显示、水波纹、睡眠和传输实现
- `tests/tools/`：S31 主机测试和刷机包验证工具

## 4. `components/` 组件命名

组件名使用 GitHub 目录中的小写 `snake_case`，并与 ESP-IDF 的组件依赖名一致。当前主要分组如下：

| 组件 | 职责 |
| --- | --- |
| `read_pico` | 共享板级初始化、SD、显示、传感器和基础硬件抽象 |
| `read_pico_pmu` | Pico PMU 和电源管理 |
| `read_pico_transfer` | Wi-Fi、热点、传输网页和网络状态 |
| `read_pico_search` | 书籍和书架搜索 |
| `read_pico_webp` | WebP 解码 |
| `cellular_modem` | S31 4G/EC718 蜂窝网络 |
| `metalio_hw` | S31 电源轨、扩展 IO、前光和振动 |
| `e0470_epaper_waveform` | E0470 面板波形 |
| `e0470_page_turn` | E0470 翻页时序 |
| `epdiy` | 电子纸渲染、DMA 和面板输出 |
| `jpegdec` | JPEG 解码 |
| `kiiko_board` | 板级公共接口 |
| `kiiko_device_sync` | 设备数据同步 |
| `kiiko_locale` | 本地化文本 |
| `ble_page_turner` | BLE 翻页器 |
| `fca9555`、`sc7a20`、`sy7636a` | 外部 IO、加速度计和电源芯片 |

## 5. 微信读书最新缓存链路

当前实现采用 CrossMux 风格的“网络分片先落盘，再组合”的路径，但保留 kiikoread 原有的虚拟 EPUB 和阅读器接口。

```text
app_weread.c
    ↓ 登录、书架和缓存任务
weread.c
    ↓ 请求、TLS 连接复用、响应流
weread_protocol.c
    ↓ 分片临时文件、MD5 校验、重排和 Base64 解码
weread_epub.c
    ↓ 组合 EPUB、章节元数据、原子缓存
book_weread_cover.c / book_reader_weread.inc
    ↓ 封面、章节标题和正文阅读
book_reader_progress.inc
    ↓ 本地章节进度和阅读统计
```

当前缓存策略：

1. 每个章节分片先写入工作目录下的 `.part` 临时文件，避免把完整网络响应长期放在内部 RAM。
2. 网络读取使用有界缓冲，S31 的工作缓冲优先放 PSRAM，失败或超时会清理临时文件。
3. 同一主机优先复用 TLS 连接，复用失败时在原有截止时间内重新建立连接。
4. 分片完成后做流式 MD5 校验，再按协议顺序写入编码文件。
5. 使用固定大小的工作缓冲进行 Base64 解码，组合完成后才原子更新章节缓存元数据。
6. 当前章节具有前台优先级，用户打开章节时会提升该章节任务，避免无关预取阻塞正文。
7. 封面请求和正文请求分离，封面放在正文之后处理，避免首章正文被封面下载拖慢。
8. 纯图片章节和没有正文归档的章节走独立的直接下载/后台重试路径。
9. 缓存取消时删除临时分片，保留已完成的合法章节，不把半成品暴露给阅读器。

正文中的章节标题由 `book_reader_heading.inc` 绘制，使用加粗、左对齐和竖线样式。阅读进度和底部进度条现在按本地章节序号/章节总数计算，不再依赖每次翻页读取云端百分比。

## 6. 两款设备的编译选择

```text
cmake/board.cmake
    ├─ KIIKO_BOARD=pico      → boards/pico       → esp32s3
    └─ KIIKO_BOARD=metalio47 → boards/metalio47 → esp32s31
```

`main/CMakeLists.txt` 统一声明共享源码和组件依赖，再由 `kiiko_board_sources()` 选择板级覆盖文件。源码中使用 `KIIKO_BOARD_METALIO47` 区分 S31 专属功能，避免复制整套共享应用。

S31 专属功能主要包括：

- `cellular_modem` 4G 网络
- `metalio_hw` 电源轨、前光、振动和扩展 IO
- S31 面板波形、显示时序和水波纹
- 6 MiB OTA 分区
- S31 的 TLS/DMA 内存策略
- S31 的 BLE 翻页器和板级睡眠策略

Pico 专属功能主要包括：

- ESP32-S3 的 PMU、Flash HPM 和板级初始化
- Pico 面板和显示时序
- Pico 的板级睡眠、设置和资源替换
- Pico 的 4 MiB 分区布局

## 7. 构建和刷机输出命名

构建输出使用板型目录名，不使用产品显示名作为源代码目录名：

```text
build/<版本或配置>/
├─ packages/
│  ├─ metalio47/firmware.bin   # S31 应用镜像
│  └─ pico/firmware.bin        # Pico 应用镜像
├─ metalio47/                  # S31 ESP-IDF 构建目录
└─ pico/                       # Pico ESP-IDF 构建目录
```

正式发布包、TF 升级包和 OTA 清单由 `tools/package_flash.py`、`tools/archive_current_release.py` 和 `tools/stage_public_flash.py` 生成。串口刷写只写入对应板型的应用镜像和对应地址，不能跨设备使用。

## 8. 当前需要注意的目录规则

- 不要把 `boards/metalio47` 重命名为 `boards/s31`。现有构建接口、发布脚本和历史 GitHub 分支都使用 `metalio47`。
- 不要把共享的 `main/book` 或 `main/apps` 复制成 S31/Pico 两份。板级差异应放在 `boards/<board>/src/`，功能差异使用板级宏或接口。
- 不要把 `build/`、`sdkconfig.*`、缓存、串口日志和本机交接账本当作源码目录提交。
- 新增组件目录应使用小写 `snake_case`，组件内部保持 `include/`、源码和 `CMakeLists.txt` 的 ESP-IDF 结构。
- 新增板级实现应优先使用与 `main/` 相同的相对路径，以便 `kiiko_board_sources()` 自动覆盖。
- 修改微信读书缓存时，应同时检查 `weread.c`、`weread_protocol.c`、`weread_epub.c` 和对应主机测试，避免只改网络层而破坏章节元数据或取消路径。

## 9. 本次 16M 全闪存构建产物

本次使用 `tools/build_firmware.py --board all` 生成了两款设备的 16M 全闪存 USB 包，输出目录为：

```text
build/16m-full/packages/
├─ pico/
│  ├─ bootloader.bin
│  ├─ partitions.bin
│  ├─ firmware.bin
│  ├─ ota_data_initial.bin
│  ├─ flash-command.txt
│  ├─ manifest.json
│  ├─ verification.json
│  └─ SHA256SUMS.txt
└─ metalio47/
   ├─ bootloader.bin
   ├─ partitions.bin
   ├─ firmware.bin
   ├─ ota_data_initial.bin
   ├─ flash-command.txt
   ├─ manifest.json
   ├─ verification.json
   └─ SHA256SUMS.txt
```

这里的“16M 全闪存版”是指按 16MB Flash 参数生成的完整刷写包，包含 Bootloader、分区表、应用、OTA 数据和可直接执行的刷写地址；并不是把单个应用镜像无意义地填充到 16MB。刷写脚本已经在 `flash-command.txt` 中固定了 `--flash-size 16MB`。

分区要点：

- Pico：`ota_0/ota_1` 各 4MiB，应用地址 `0x10000`，OTA 数据地址 `0xD10000`。
- S31：`ota_0/ota_1` 各 6MiB，应用地址 `0x10000`，OTA 数据地址 `0xD000`，Bootloader 地址 `0x2000`，分区表地址 `0x8000`。
- S31 当前包包含与早期电源键配置配套的 Bootloader，并在 `manifest.json` 标记 `requires_bootloader_update=true`；因此应作为完整刷写包使用，不应只抽取应用镜像替换。

本次构建结果：

- Pico `0.3.3-rc110`：应用 `0x3C86A0`，4MiB 应用槽剩余 `227680` 字节。
- S31 `0.3.3-rc118`：应用 `0x4F0730`，6MiB OTA 槽剩余 `1112272` 字节。
- 两个包均已生成 `manifest.json`、`verification.json`、`SHA256SUMS.txt`，并完成分区边界和应用尺寸检查。

## 10. 当前源码职责总览

按 GitHub 目录命名，当前全量源码的职责边界如下：

| 目录 | 主要职责 | 设备关系 |
|---|---|---|
| `main/app` | 应用状态机、网络空闲策略、全局生命周期 | 共享 |
| `main/apps` | 首页、书架、阅读器、传输、设置、微读入口和交互 | 共享，必要处用板级宏分支 |
| `main/book` | 本地图书、EPUB、图片章节、微读协议/缓存/组合 | 共享 |
| `main/ui` | UI 基础控件、弹窗、主题和布局 | 共享 |
| `main/hal` | 显示、输入、存储、网络等硬件抽象 | 共享接口、板级实现 |
| `boards/pico` | Pico 的启动、面板、PMU、睡眠和资源覆盖 | Pico 专属 |
| `boards/metalio47` | S31 的启动、面板、PMU、前光、4G、睡眠和资源覆盖 | S31 专属 |
| `components/metalio_hw` | S31 电源轨、前光、振动和扩展 IO；当前前光最大输出限制为原满量程的 30% | S31 专属 |
| `components/cellular_modem` | EC718/4G 蜂窝通信 | S31 专属 |
| `components/epdiy`、`e0470_*` | 电子纸渲染、DMA、波形、翻页时序 | 按板型配置 |
| `components/read_pico_pmu` | PMU、电量采样和 SoC 电量滤波 | 共享适配层、按板型实现 |
| `tools` | 构建、打包、刷写、校验和主机测试 | 工具链 |
| `docs` | 架构、分区、板级接入、构建和交接说明 | 工程文档 |

微读调用关系仍保持单一共享实现：`app_weread.c` 负责入口和任务，`weread.c` 负责请求与 TLS，`weread_protocol.c` 负责分片、校验和解码，`weread_epub.c` 负责章节组合，`book_reader_weread.inc` 和 `book_reader_heading.inc` 负责阅读展示；`book_reader_progress.inc` 负责按章节计算阅读进度和统计。这样 Pico 与 S31 共用功能逻辑，只有网络能力、存储/内存策略和硬件驱动在板级目录或组件层分开。

## 11. 这次梳理结论

当前源码已经按照 GitHub 的板型和组件边界组织。核心目录无需重命名，真正需要固定的是文档化的命名规则和共享/板级职责边界。最新微信读书优化集中在 `main/book/`，界面和阅读进度集中在 `main/apps/`，S31 与 Pico 的硬件差异集中在 `boards/` 和 `components/`，构建输出集中在 `build/<配置>/packages/<board>/`。本次 16M 全闪存包和对应源码索引已经一并落在上述规则下。
