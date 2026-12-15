/*
 * process.bpf.c — process hayot sikli: ishga tushish (exec) va tugash (exit).
 *
 * Windows'dagi ProcessTraceData ga mos keladi (reference/ ga qarang).
 *
 * "Tracepoint" — kernel ichidagi tayyor kuzatuv nuqtasi. Ro'yxatini ko'rish:
 *     sudo ls /sys/kernel/tracing/events/sched/
 * Har birining maydonlari:
 *     sudo cat /sys/kernel/tracing/events/sched/sched_process_exec/format
 */
#include "common.bpf.h"

/* Har safar biror process yangi dastur ishga tushirganda (execve) chaqiriladi */
SEC("tp/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
{
    /* 1) Vaqtinchalik buferdan bo'sh event olamiz (sarlavha va task to'ldirilgan) */
    struct path_event *e = path_event_begin(EVENT_PROC_EXEC);
    if (!e)
        return 0;

    /* 2) Fayl nomini o'qiymiz. U tracepoint ichida "__data_loc" usulida
       saqlanadi: pastki 16 bit — ctx boshidan boshlab qancha nariroqda turgani */
    unsigned int offset = ctx->__data_loc_filename & 0xFFFF;
    long len = bpf_probe_read_kernel_str(e->path, MAX_PATH_LEN, (void *)ctx + offset);

    /* 3) Ring buffer'ga faqat haqiqiy uzunlikni jo'natamiz */
    path_event_submit(e, len);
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

    struct task_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    fill_hdr(&e->hdr, EVENT_PROC_EXIT, sizeof(*e));
    fill_task_info(&e->task, task);
    /* exit_code ichida: (chiqish kodi << 8) | signal raqami */
    e->exit_code = BPF_CORE_READ(task, exit_code) >> 8;

    bpf_ringbuf_submit(e, 0);
    return 0;
}
