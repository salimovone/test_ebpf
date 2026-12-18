/*
 * dispatcher.c — eventni turiga qarab handlerga yuboradi.
 *
 * Har bir event `struct event_hdr` bilan boshlanadi. Biz `hdr->type` ni
 * jadvalda indeks sifatida ishlatamiz: bu if/switch zanjiridan tezroq (O(1))
 * va yangi event qo'shish uchun faqat bitta qator yozish kifoya.
 */
#include "dispatcher.h"
#include "handlers/handlers.h"
#include "events.h"

struct handler_entry {
    event_handler_fn fn;       /* chaqiriladigan funksiya */
    size_t           min_size; /* event kamida shuncha bayt bo'lishi shart
                                  (path_event uchun: satrsiz sarlavha qismi) */
};

/* Yangi event qo'shsangiz — shu jadvalga bitta qator qo'shing */
static const struct handler_entry HANDLERS[EVENT_MAX] = {
    // [EVENT_PROC_EXEC]    = { on_proc_exec,    sizeof(struct path_event) },
    // [EVENT_PROC_EXIT]    = { on_proc_exit,    sizeof(struct task_event) },
    // [EVENT_THREAD_START] = { on_thread_start, sizeof(struct task_event) },
    // [EVENT_THREAD_EXIT]  = { on_thread_exit,  sizeof(struct task_event) },
    // [EVENT_FILE_OPEN]    = { on_file_open,    sizeof(struct path_event) },
    [EVENT_FILE_IO]      = { on_file_io,      sizeof(FILE_IO) },
};

int dispatch_event(void *ctx, void *data, size_t size)
{
    (void)ctx; /* ishlatilmaydi */

    if (size < sizeof(struct event_hdr))
        return 0; /* sarlavhadan ham kichik — buzilgan event */

    const struct event_hdr *hdr = data;
    if (hdr->type >= EVENT_MAX)
        return 0; /* noma'lum tur */

    const struct handler_entry *h = &HANDLERS[hdr->type];
    if (!h->fn || size < h->min_size)
        return 0; /* handler yo'q yoki event juda kichik */

    /* hdr->size kernel yozgan to'liq o'lcham. U haqiqatda kelgan baytlardan
       katta bo'lmasligi kerak — handlerlar shu qiymatga tayanadi. */
    if (hdr->size < h->min_size || hdr->size > size)
        return 0;

    h->fn(data);
    return 0; /* 0 = davom etish */
}
