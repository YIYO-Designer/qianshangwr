/* ------------------------------------------------------------------ */
/* 逐章缓存：首开等待页与目录按需下载                                  */
/* ------------------------------------------------------------------ */

/*
 * s_warm_chapter >= 0 表示"这一章还没落地，先别显示占位正文"：阅读页画一张缓存进度卡片，
 * 章节落盘后自动换成正文。s_toc_download >= 0 表示"目录里点了未缓存的章"，下载完成后
 * 自动跳过去。两者都只轮询本地状态，不发起请求，也不会和后台下载任务抢资源。
 * s_warm_chapter >= 0 means "this chapter is not local yet, so do not show the placeholder":
 * the reader paints a cache-progress card and swaps in the text once it lands. s_toc_download
 * >= 0 means an uncached chapter was tapped in the TOC and should open when it arrives.
 * Both only poll local state; neither issues requests nor competes with the download task.
 */
/* 等待页要回到的章内字节偏移：云端进度可能落在一个还没缓存的章上，先记住偏移，
 * 等章节落盘后再用它定位，读者才能停在手机上读到的那一句，而不是章首。
 * Byte offset to resume at once the awaited chapter lands: a cloud position may point into a
 * chapter that is not cached yet, so keep the offset and apply it after the chapter arrives —
 * otherwise the reader lands at the chapter start instead of the sentence the phone stopped on. */
static size_t s_warm_offset;
static int s_toc_download = -1;
static size_t s_toc_download_chapter = SIZE_MAX;
/* 落盘后要不要直接进正文：进书、目录跳转、云端进度是"要"；翻页碰到未缓存的章是"不要"——
 * 读者只是翻了一页，不该被下载完成后的自动跳转带走。
 * Whether to enter the text once the chapter lands: opening, a TOC jump and a cloud position say
 * yes; a page turn that ran into an uncached chapter says no — one flip should not end with the
 * reader being teleported after the download finishes. */
static bool s_warm_enter;
/* 翻到未缓存章的方向：+1 是往后翻（落盘后进本章第一页），-1 是往回翻（进本章最后一页）。
 * 读者从"上一页"进到未缓存的章，想看的是这一章的结尾，而不是它的开头。
 * Direction of the turn into an uncached chapter: +1 forward (enter its first page), -1 backward
 * (enter its last page). Coming back from the previous page, the reader wants the chapter's end,
 * not its start. */
static int s_warm_direction = 1;
/* 目录徽标的新鲜度：章节落盘计数变了就重画，读者停在目录上也能看到"下载中"变成"已缓存"。 */
/* TOC badge freshness: repaint when the landed-chapter counter moves, so a reader sitting on the
 * TOC sees "下载中" turn into "已缓存". */
static unsigned s_toc_cache_epoch;
static bool s_toc_cache_seen;
static int64_t s_cache_poll_ms;
/* 阅读中补排下一章的节流时刻：每 5 秒最多提醒一次，靠缓存层自己去重。 */
/* Throttle for re-queueing the next chapter while reading; the cache layer dedupes the rest. */
static int64_t s_next_prefetch_ms;
static int64_t s_toc_download_ms;
static int64_t s_warm_start_ms;
static int64_t s_cache_frame_started_ms;
static size_t s_cache_frame_chapter;

static void cache_frame_presented(bool shown) {
    if (!s_cache_frame_started_ms || !shown) return;
    if (s_view == READING && s_chapter == s_cache_frame_chapter)
        ESP_LOGI(TAG, "cache first frame chapter=%u elapsed_ms=%lld",
                 (unsigned)s_chapter + 1,
                 (long long)(esp_timer_get_time() / 1000 - s_cache_frame_started_ms));
    s_cache_frame_started_ms = 0;
}
static bool s_warm_failed;
/* 等待期的自动重排：任务停下却没落盘时不要只把卡片改成"未完成"就撒手，按 8 秒退避重排几次，
 * 网络自己恢复时读者不用退出重进。次数用尽才提示可退出重试。
 * Auto re-queue while waiting: when the job ends without landing, do not just relabel the card as
 * unfinished — re-queue every 8 s a few times, so a link that comes back does not force the
 * reader to leave and re-enter. Only after the budget is spent does it suggest leaving. */
static int64_t s_warm_retry_ms;
static unsigned s_warm_retries;
static unsigned s_cache_shown_done, s_cache_shown_percent;
static unsigned s_cache_shown_kib;
static int64_t s_cache_bytes_redraw_ms;

// 等待页只读本地状态：章节数来自目录，百分比来自单章下载阶段。
// The waiting page reads local state only: the total comes from the TOC, the percentage from
// the in-chapter download stage.
/*
 * 正在等哪一章：首开/云端进度/翻页用 s_warm_chapter，目录跳转用 s_toc_download_chapter。
 * 三者共用同一张卡片——同样是"这一章还在下载"，不该被画成三种样子。
 * Which chapter is awaited: s_warm_chapter for first open, cloud position and page turns,
 * s_toc_download_chapter for a TOC jump. All three share one card, so the same wait never
 * looks like three different things.
 */
static size_t wait_chapter(void) {
    if (s_warm_chapter >= 0) return (size_t)s_warm_chapter;
    if (s_toc_download >= 0 && s_toc_download_chapter != SIZE_MAX) return s_toc_download_chapter;
    return 0;
}

static void draw_cache_wait(uint8_t *fb) {
    unsigned done = 0, total = 0, percent = 0;
    (void)book_chapter_cache_progress(&done, &total, &percent);
    const size_t chapter = wait_chapter();
    if (percent > 100) percent = 100;
    /* 云端进度只属于"首开这本书"那条路；目录跳转时这张卡片不该说自己在定位进度。 */
    /* The cloud seed belongs to the first-open path only; a TOC jump must not claim it. */
    const wr_seed_t seed = s_warm_chapter >= 0 ? wr_cloud_seed_state(NULL, NULL) : WR_SEED_IDLE;

    ui_clear_page(fb);
    ui_nav_status(fb);
    /*
     * 版式沿用固件自己的弹窗（账户页、操作菜单）：568 宽、20 圆角、0x50 描边、系统字号。
     * 这张卡片原先画在阅读页字号下（不放大），21/20 px 在墨水屏上只有脚注大小，读者要凑近看。
     * The layout follows the firmware's own dialogs (account page, action menu): 568 wide,
     * 20 radius, 0x50 frame, system type scale. The card used to be painted at reader scale,
     * where 20–21 px reads like a footnote on an ink panel.
     */
    EpdRect card = {58, 320, 568, 440};
    ui_fill_round_rect(fb, card, 20, UI_GRAY_WHITE);
    ui_draw_control_frame(fb, card, 20, 0x50);
    ui_text_set_system_scale(true);

    char line[160];
    const char *book = s_book_title[0] ? s_book_title : s_title;
    if (!book || !book[0]) book = "正在打开";
    snprintf(line, sizeof(line), "%s", book);
    fit_text(line, 34, card.width - 88);
    ui_text_box(fb, (EpdRect){card.x + 44, card.y + 40, card.width - 88, 60}, 34, line,
                EPD_DRAW_ALIGN_CENTER, false);
    ui_hairline(fb, card.y + 118, card.x + 44, card.width - 88, 0x68);

    if (seed == WR_SEED_PENDING) snprintf(line, sizeof(line), "正在读取云端阅读进度");
    /* 只报"当前这一章"：读者要知道的是还有哪一章没到，不是全书总共多少章；
     * "第 7 / 40 章"在墨水屏上还会被误读成"正在缓存第 7 到 40 章"。
     * Report only the chapter being fetched: what matters is which one is still missing, not the
     * book's chapter total, and "7 / 40" on an ink panel even reads as "chapters 7 through 40". */
    else snprintf(line, sizeof(line), "正在缓存第 %u 章", (unsigned)chapter + 1);
    ui_text_box(fb, (EpdRect){card.x + 44, card.y + 142, card.width - 88, 48}, 28, line,
                EPD_DRAW_ALIGN_CENTER, false);

    EpdRect track = {card.x + 44, card.y + 206, card.width - 88, 22};
    ui_fill_round_rect(fb, track, 11, 0xd8);
    int filled = track.width * (int)percent / 100;
    if (filled > 4) ui_fill_round_rect(fb, (EpdRect){track.x + 2, track.y + 2,
                                     filled - 4, track.height - 4}, 9, 0x50);
    const unsigned kib = wr_cache_transfer_kib((unsigned)chapter);
    if (kib) snprintf(line, sizeof(line), "已接收 %u KiB", kib);
    else if (seed != WR_SEED_PENDING && percent <= 5)
        snprintf(line, sizeof(line), "正在获取章节数据");
    else if (percent >= 85) snprintf(line, sizeof(line), "正在保存本章");
    else if (percent >= 45) snprintf(line, sizeof(line), "正在处理本章图文");
    else snprintf(line, sizeof(line), "%u%%", percent);
    ui_text_box(fb, (EpdRect){track.x, track.y + 32, track.width, 44}, 26, line,
                EPD_DRAW_ALIGN_RIGHT, false);

    char chapter_name[160];
    chapter_name[0] = 0;
    if (book_chapter_title(chapter, chapter_name, sizeof(chapter_name)) == ESP_OK && chapter_name[0]) {
        fit_text(chapter_name, 22, card.width - 96);
        ui_text_box(fb, (EpdRect){card.x + 48, card.y + 288, card.width - 96, 40}, 22, chapter_name,
                    EPD_DRAW_ALIGN_CENTER, false);
    }
    /* 目录跳转与首开一样是"下完就进正文"，只有翻页碰到未缓存的章才停在本页。 */
    /* A TOC jump enters the text once the chapter lands, just like first open; only a page
     * turn into an uncached chapter stays put. */
    /* 三种入口都会直接进正文，差别只在落点：往后翻进章首，往回翻进章末，云端进度进那一句。 */
    /* All three entries land in the text; only the landing spot differs: forward goes to the
     * chapter start, backward to its end, a cloud position to the exact sentence. */
    const bool to_end = s_warm_chapter >= 0 && s_warm_direction < 0 && s_warm_offset == 0;
    ui_text_box(fb, (EpdRect){card.x + 44, card.y + 356, card.width - 88, 44}, 22,
                s_warm_failed ? (s_warm_retries < 4 ? "网络不稳定，正在重试缓存" :
                                                     "缓存未完成，可按返回键退出后重试") :
                seed == WR_SEED_PENDING ? "正在定位到手机上停下的那一章" :
                to_end ? "缓存完成后进入本章最后一页" : "缓存完成后自动进入正文",
                EPD_DRAW_ALIGN_CENTER, false);
    /*
     * 这里原来写着"按返回键可退出，本章下完后暂停缓存"。长按返回在固件里是"回主页"，不是
     * 退出书籍，这句话既不准又多占一行；卡片上的进度与章名已经说明了正在做什么。
     * This used to say "press back to leave; caching pauses after this chapter". A long press is
     * bound to Home in this firmware, not to leaving the book, so the line was both wrong and an
     * extra row; the progress and chapter name already say what is happening.
     */
    ui_text_set_system_scale(false);
}

/*
 * 翻页碰到未缓存的章：停在原页、盖上等待卡片，并把这一章排进预取。
 * 绝不把占位正文当正文显示，也不在下载完成后把读者自动带走——落盘后卡片消失，读者再翻
 * 一次才进正文。目录跳转与首开走的是"落盘后直接进正文"的另一条路（s_warm_enter）。
 * Flipping into an uncached chapter keeps the page where it is and puts up the waiting card,
 * queueing that chapter. It never shows the placeholder as text and never moves the reader once
 * the download finishes: the card drops and the next flip enters the text. TOC jumps and first
 * open take the other path, where landing enters the chapter directly (s_warm_enter).
 */
static bool wait_for_chapter(app_ctx_t *ctx, size_t chapter, int direction) {
    const book_ch_cache_t state = book_chapter_cache_state(chapter);
    if (state == BOOK_CH_CACHE_READY || state == BOOK_CH_CACHE_UNKNOWN) return false;
    s_warm_chapter = (int)chapter;
    /* 落盘后一律进正文：翻页等来的章也进去，读者不必再翻一次。方向决定落在章首还是章末。
     * Always enter the text once the chapter lands — including one awaited by a page turn, so the
     * reader never has to flip again. The direction decides first page versus last page. */
    s_warm_enter = true;
    s_warm_direction = direction;
    s_warm_offset = 0;
    s_warm_failed = false;
    s_warm_start_ms = ctx->now_ms;
    s_warm_retry_ms = 0;
    s_warm_retries = 0;
    s_cache_poll_ms = 0;
    s_cache_shown_done = s_cache_shown_percent = 0;
    s_cache_shown_kib = 0;
    s_cache_bytes_redraw_ms = 0;
    (void)book_chapter_cache_request(chapter);
    return true;
}
