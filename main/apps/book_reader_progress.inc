// The progress shown by WeRead is based on the local table of contents.
static size_t reader_chapter_position(size_t total) {
    return s_chapter < total ? s_chapter + 1 : total;
}

static void reader_progress_label(char *text, size_t capacity, size_t page) {
    if (!s_weread_chapter_heading) {
        snprintf(text, capacity, "%u%%", percent(page));
        return;
    }
    const size_t total = book_chapter_count();
    snprintf(text, capacity, "%zu/%zu 章", reader_chapter_position(total), total);
}

static int reader_progress_width(int width, size_t page) {
    if (!s_weread_chapter_heading) return width * (int)percent(page) / 100;
    const size_t total = book_chapter_count();
    return total ? (int)((uint64_t)width * reader_chapter_position(total) / total) : 0;
}
