/*
 * process.bpf.c — process hayot sikli: boshlanish (exec) va tugash (exit).
 *
 * Ikkalasi ham bitta EVENT_PROCESS turida, `action` maydoni bilan farqlanadi:
 *   LIFECYCLE_START — execve muvaffaqiyatli bo'ldi (dastur yo'li bilan)
 *   LIFECYCLE_STOP  — process tugadi (chiqish kodi bilan)
 *
 * Windows'dagi ProcessTraceData ga mos keladi (reference/ ga qarang).
 *
 * "Tracepoint" — kernel ichidagi tayyor kuzatuv nuqtasi. Ro'yxatini ko'rish:
 *     sudo ls /sys/kernel/tracing/events/sched/
 * Har birining maydonlari:
 *     sudo cat /sys/kernel/tracing/events/sched/sched_process_exec/format
 */
#include "common.bpf.h"

/*
 * Yo'lli event stack'ga sig'maydi (stack atigi 512 bayt, yo'l 4 KB gacha), shuning
 * uchun eventni per-CPU map ichidagi vaqtinchalik buferda yig'amiz va ring
 * buffer'ga faqat haqiqiy uzunlikni nusxalaymiz. PERCPU_ARRAY — har CPU'da
 * alohida nusxa, shuning uchun to'qnashuv bo'lmaydi.
 */
#define PATH_AREA 8192

struct process_event_buf {
    /* path (<= MAX_PATH_LEN) dan keyin cmdline keladi; offset o'zgaruvchan bo'lgani
       uchun verifier'ga qulay bo'lsin deb path joyi 8192 gacha yaxlitlangan */
    __u8 data[sizeof(struct process_event) + PATH_AREA + MAX_CMDLINE_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct process_event_buf);
} process_scratch SEC(".maps");

/* Har safar biror process yangi dastur ishga tushirganda (execve) chaqiriladi */
SEC("tp/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
{
    __u32 zero = 0;
    struct process_event *e = bpf_map_lookup_elem(&process_scratch, &zero);
    if (!e)
        return 0;

    fill_hdr(&e->hdr, EVENT_PROCESS, 0); /* o'lcham pastda aniqlanadi */
    fill_current_task_info(&e->task);
    e->is_start    = LIFECYCLE_START;
    e->exit_code = 0;

    /* Fayl nomi tracepoint ichida "__data_loc" usulida saqlanadi: pastki
       16 bit — ctx boshidan boshlab qancha nariroqda turgani */
    unsigned int offset = ctx->__data_loc_filename & 0xFFFF;
    long len = bpf_probe_read_kernel_str(e->path, MAX_PATH_LEN, (void *)ctx + offset);

    /* Xato bo'lsa yo'lsiz jo'natamiz. Bu tekshiruvlar verifier uchun ham kerak:
       u `len` chegarada ekanini ko'rmasa, dasturni yuklashga ruxsat bermaydi. */
    if (len < 0)
        len = 0;
    if (len > MAX_PATH_LEN)
        len = MAX_PATH_LEN;

    e->path_len = len;

    /* Command line: execve'dan keyin yangi dastur argv'i o'z xotirasida
       mm->arg_start..arg_end oralig'ida turadi (argumentlar '\0' bilan ajratilgan) */
    long clen = 0;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    unsigned long arg_start = BPF_CORE_READ(task, mm, arg_start);
    unsigned long arg_end   = BPF_CORE_READ(task, mm, arg_end);
    if (arg_end > arg_start) {
        unsigned long n = arg_end - arg_start;
        if (n > MAX_CMDLINE_LEN)
            n = MAX_CMDLINE_LEN;
        /* cmdline path'dan keyin yoziladi; offset chegarasini verifier'ga ko'rsatamiz */
        char *dst = e->path + (len & (PATH_AREA - 1));
        if (bpf_probe_read_user(dst, n & (MAX_CMDLINE_LEN * 2 - 1), (void *)arg_start) == 0)
            clen = n & (MAX_CMDLINE_LEN * 2 - 1);
        if (clen > MAX_CMDLINE_LEN)
            clen = MAX_CMDLINE_LEN;
    }
    e->cmdline_len = clen;

    e->hdr.size = sizeof(*e) + len + clen;
    bpf_ringbuf_output(&events, e, sizeof(*e) + len + clen, 0);
    return 0;
}

/* Har bir thread tugaganda chaqiriladi. Bizga faqat asosiy thread kerak:
   asosiy thread'da tid == pid bo'ladi va u process tugaganini bildiradi. */
SEC("tp/sched/sched_process_exit")
int handle_exit(void *ctx)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    __u32 pid = BPF_CORE_READ(task, tgid);
    __u32 tid = BPF_CORE_READ(task, pid);
    if (pid != tid)
        return 0; /* bu oddiy thread — uni thread.bpf.c kuzatadi */

    struct process_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    fill_hdr(&e->hdr, EVENT_PROCESS, sizeof(*e));
    fill_task_info(&e->task, task);
    e->is_start = LIFECYCLE_STOP;
    /* exit_code ichida: (chiqish kodi << 8) | signal raqami */
    e->exit_code = BPF_CORE_READ(task, exit_code) >> 8;
    e->path_len  = 0;
    e->cmdline_len = 0;

    bpf_ringbuf_submit(e, 0);
    return 0;
}
