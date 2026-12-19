/*
 * thread.bpf.c — thread yaratilishi va tugashi.
 *
 * Ikkalasi ham bitta EVENT_THREAD turida, `action` maydoni bilan farqlanadi
 * (LIFECYCLE_START / LIFECYCLE_STOP).
 *
 * Windows'dagi ThreadTraceData ga mos keladi.
 *
 * Linuxda process ham, thread ham kernel uchun bitta narsa — "task".
 * Farqi: thread o'z process'ining ID'sini (tgid) baham ko'radi.
 *   asosiy thread:  tid == pid
 *   oddiy thread:   tid != pid
 */
#include "common.bpf.h"

/*
 * Yangi task yaratilganda (fork/clone) chaqiriladi.
 * "tp_btf" turi bizga to'g'ridan-to'g'ri task_struct pointerlarini beradi.
 */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(handle_fork, struct task_struct *parent, struct task_struct *child)
{
    if (child->pid == child->tgid)
        return 0; /* bu yangi process (thread emas) — o'tkazib yuboramiz */

    struct thread_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    fill_hdr(&e->hdr, EVENT_THREAD, sizeof(*e));
    fill_task_info(&e->task, child);
    e->action    = LIFECYCLE_START;
    e->exit_code = 0;

    bpf_ringbuf_submit(e, 0);
    return 0;
}

/* Har bir thread tugaganda chaqiriladi. Asosiy thread'ni process.bpf.c kuzatadi. */
SEC("tp/sched/sched_process_exit")
int handle_thread_exit(void *ctx)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    __u32 pid = BPF_CORE_READ(task, tgid);
    __u32 tid = BPF_CORE_READ(task, pid);
    if (pid == tid)
        return 0; /* asosiy thread = process exit, bu bizning ishimiz emas */

    struct thread_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    fill_hdr(&e->hdr, EVENT_THREAD, sizeof(*e));
    fill_task_info(&e->task, task);
    e->action = LIFECYCLE_STOP;
    e->exit_code = BPF_CORE_READ(task, exit_code) >> 8;

    bpf_ringbuf_submit(e, 0);
    return 0;
}
