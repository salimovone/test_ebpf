/*
 * common.bpf.h — barcha eBPF modullar uchun umumiy narsalar.
 *
 * Har bir bpf/<nom>.bpf.c fayli alohida eBPF obyektga (.bpf.o) kompilyatsiya
 * qilinadi va shu faylni include qiladi. Demak har bir modulning o'z
 * `events` ring buffer'i bo'ladi; user-space ularning hammasini bitta
 * joyda o'qiydi (src/loader.c ga qarang).
 */
#ifndef COMMON_BPF_H
#define COMMON_BPF_H

#include "vmlinux.h"           /* kernelning barcha turlari (build vaqtida yaratiladi) */
#include <bpf/bpf_helpers.h>   /* SEC(), bpf_ringbuf_reserve() va boshqa helperlar */
#include <bpf/bpf_tracing.h>   /* BPF_PROG() makrosi */
#include <bpf/bpf_core_read.h> /* BPF_CORE_READ(): kernel structlaridan xavfsiz o'qish */

#include "../include/events.h" /* nisbiy yo'l: IDE ham sozlamasiz topadi */

/* eBPF dasturlarining ko'p helperlari faqat GPL litsenziya bilan ishlaydi */
char LICENSE[] SEC("license") = "GPL";

/*
 * Ring buffer — kernel va user-space o'rtasidagi navbat (queue).
 * Kernel eventni shu yerga yozadi, user-space shu yerdan o'qiydi.
 */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024); /* 256 KB */
} events SEC(".maps");

/* ---------------------------------------------------------------------------
 * Debug print
 *
 * dbg("matn %d", x) — printf ga o'xshaydi, lekin natija terminalga emas,
 * kernelning trace bufferiga yoziladi. Ko'rish uchun:
 *     sudo cat /sys/kernel/tracing/trace_pipe
 * Har bir qatorda process nomi va PID avtomatik chiqadi.
 *
 * Cheklovlar: ko'pi bilan 3 ta argument, sekin ishlaydi — faqat debug uchun.
 * O'chirish uchun DEBUG ni 0 qiling.
 * ------------------------------------------------------------------------- */
#ifndef DEBUG
#define DEBUG 1
#endif

#define dbg(fmt, ...)                                   \
    do {                                                \
        if (DEBUG)                                      \
            bpf_printk(fmt, ##__VA_ARGS__);             \
    } while (0)

/* ---------------------------------------------------------------------------
 * Sozlamalar (user-space yozadi, eBPF o'qiydi)
 *
 * Bitta elementli ARRAY map. Loader dastur yuklangandan keyin unga
 * struct tracer_config ni yozadi (src/loader.c ga qarang).
 * ------------------------------------------------------------------------- */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tracer_config);
} cfg_map SEC(".maps");

/*
 * Joriy process kuzatilayotgan process'mi?
 *   pid  == target_pid  — process'ning o'zi
 *   ppid == target_pid  — uning bevosita farzandi
 * target_pid == 0 bo'lsa (berilmagan) — hech kim mos kelmaydi.
 */
static __always_inline bool is_target(void)
{
    __u32 zero = 0;
    struct tracer_config *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
    if (!cfg || cfg->target_pid == 0)
        return false;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u32 pid  = BPF_CORE_READ(task, tgid);
    __u32 ppid = BPF_CORE_READ(task, real_parent, tgid);

    return pid == cfg->target_pid || ppid == cfg->target_pid;
}

/* Event sarlavhasini to'ldiradi */
static __always_inline void fill_hdr(struct event_hdr *hdr, __u32 type, __u32 size)
{
    hdr->ts_ns = bpf_ktime_get_ns();
    hdr->type  = type;
    hdr->size  = size;
}

/* Berilgan task (process/thread) haqidagi umumiy ma'lumotni to'ldiradi */
static __always_inline void fill_task_info(struct task_info *info, struct task_struct *task)
{
    info->pid  = BPF_CORE_READ(task, tgid);
    info->tid  = BPF_CORE_READ(task, pid);
    info->ppid = BPF_CORE_READ(task, real_parent, tgid);
    BPF_CORE_READ_STR_INTO(&info->comm, task, comm);
}

/* Hozir ishlayotgan task uchun qisqa yo'l */
static __always_inline void fill_current_task_info(struct task_info *info)
{
    fill_task_info(info, (struct task_struct *)bpf_get_current_task());
}

/* ---------------------------------------------------------------------------
 * O'zgaruvchan uzunlikdagi satrli eventlar (struct path_event)
 *
 * Muammo: bpf_ringbuf_reserve() ga faqat o'zgarmas o'lcham berish mumkin,
 * stack esa atigi 512 bayt — 4 KB lik yo'lni u yerga sig'dirib bo'lmaydi.
 *
 * Yechim (3 qadam):
 *   1) path_event_begin()  — eventni katta vaqtinchalik buferda (scratch) yig'amiz
 *   2) bpf_probe_read_*_str() — satrni o'qiymiz, u HAQIQIY uzunlikni qaytaradi
 *   3) path_event_submit() — ring buffer'ga faqat kerakli baytlarni nusxalaymiz
 * ------------------------------------------------------------------------- */

/* Vaqtinchalik bufer: path_event sarlavhasi + eng uzun yo'l uchun joy */
struct path_event_buf {
    __u8 data[sizeof(struct path_event) + MAX_PATH_LEN];
};

/*
 * PERCPU_ARRAY — har bir CPU uchun alohida nusxa. Bitta CPU'da bir vaqtda
 * faqat bitta eBPF dastur ishlaydi, shuning uchun bufer to'qnashmaydi.
 */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct path_event_buf);
} path_scratch SEC(".maps");

/* 1-qadam: bo'sh path_event'ni olib, sarlavha va task ma'lumotini to'ldiradi */
static __always_inline struct path_event *path_event_begin(__u32 type)
{
    __u32 zero = 0;
    struct path_event *e = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!e)
        return NULL;

    fill_hdr(&e->hdr, type, 0); /* o'lchamni submit paytida bilamiz */
    fill_current_task_info(&e->task);
    e->path_len = 0;
    return e;
}

/*
 * 3-qadam: eventni ring buffer'ga jo'natadi.
 * `len` — bpf_probe_read_*_str() qaytargan qiymat ('\0' bilan uzunlik yoki xato).
 */
static __always_inline void path_event_submit(struct path_event *e, long len)
{
    /* Xato bo'lsa (len < 0) yo'lsiz jo'natamiz.
       Bu tekshiruvlar verifier uchun ham kerak: u `len` chegarada ekanini
       ko'rmasa, dasturni yuklashga ruxsat bermaydi. */
    if (len < 0)
        len = 0;
    if (len > MAX_PATH_LEN)
        len = MAX_PATH_LEN;

    e->path_len  = len;
    e->hdr.size  = sizeof(*e) + len;

    /* bpf_ringbuf_output() — reserve/submit'dan farqli, o'lchamni o'zgaruvchan
       qilib berish mumkin. Evaziga ma'lumot bir marta nusxalanadi. */
    bpf_ringbuf_output(&events, e, sizeof(*e) + len, 0);
}

#endif /* COMMON_BPF_H */
