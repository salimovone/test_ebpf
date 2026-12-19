/*
 * events.h — kernel (eBPF) va user-space o'rtasidagi "shartnoma".
 *
 * Bu fayl IKKALA tomonda ham include qilinadi:
 *   - bpf/<nom>.bpf.c   — eventni to'ldirib, ring buffer'ga yozadi
 *   - src/<nom>.c       — ring buffer'dan o'qib, eventni ishlatadi
 *
 * Shuning uchun bu yerdagi structlar ikkala tomonda baytma-bayt bir xil
 * bo'lishi shart. Faqat fix o'lchamli turlardan (__u32, __u64 ...)
 * foydalaning; `int`, `long`, pointer ishlatmang.
 *
 * Yangi event qo'shish tartibi (README.md dagi "Yangi event qo'shish"):
 *   1) enum event_type ga yangi nom qo'shing
 *   2) kerak bo'lsa yangi struct yozing (boshida albatta `struct event_hdr`)
 */
#ifndef EVENTS_H
#define EVENTS_H

/*
 * __u32, __u64 turlari: eBPF tomonida ular vmlinux.h dan keladi,
 * user-space tomonida esa <linux/types.h> dan.
 */
#ifndef __VMLINUX_H__  /* vmlinux.h oldin include qilingan bo'lsa, turlar allaqachon bor */
#include <linux/types.h>
#endif

#include "file_tracepoints.h"

#define TASK_COMM_LEN 16   /* process nomi uzunligi (kernel bilan bir xil) */
#define MAX_PATH_LEN  4096 /* yo'lning MAKSIMAL uzunligi (Linuxdagi PATH_MAX).
                              Bu faqat chegara: eventda haqiqiy uzunlik ketadi. */
#define MAX_CMDLINE_LEN 4096 /* command line (argv) ning MAKSIMAL uzunligi; undan
                                uzun bo'lsa oxiri kesib tashlanadi */

/* Event turlari. Har bir yangi tur shu ro'yxatga qo'shiladi. */
enum event_type {
    EVENT_NONE = 0,
    EVENT_FILE_IO,
    EVENT_PROCESS,
    EVENT_THREAD,
    EVENT_IMAGE_LOAD,
    EVENT_NETWORK_IO,
    EVENT_NETWORK_PACKET,
    EVENT_API_CALL,
    EVENT_MAX            /* doim oxirida turadi: turlar soni */
};

typedef enum {
    FILE_ACTION_DELETE = 0,
    FILE_ACTION_CREATE = 1,
} file_action;

/*
* Sozlamalar: user-space (loader) `cfg_map` ga yozadi, eBPF o'qiydi.
*/
struct tracer_config {
    __u32 target_pid; /* faqat shu PID va uning farzandlari kuzatiladi (0 = hech kim) */
};

/*
* Har bir event shu sarlavha bilan boshlanadi.
* User-space avval faqat shuni o'qiydi, `type` ga qarab qolganini
* qaysi struct sifatida o'qishni hal qiladi.
*/
struct event_hdr {
    __u64 ts_ns;  /* vaqt: kompyuter yoqilgandan beri nanosekund */
    __u32 type;   /* enum event_type */
    __u32 size;   /* butun eventning bayt o'lchami */
};

/* Process / thread haqida umumiy ma'lumot (deyarli barcha eventlarda bor) */
struct task_info {
    __u32 pid;    /* process ID   (Linuxda "tgid") */
    __u32 tid;    /* thread ID    (Linuxda "pid")  */
    __u32 ppid;   /* ota-process ID */
    char  comm[TASK_COMM_LEN];  /* process nomi, masalan "bash" */
};

/* EVENT_PROCESS va EVENT_THREAD: boshlanish yoki tugash */
enum lifecycle_action {
    LIFECYCLE_STOP  = 0,
    LIFECYCLE_START = 1,
};

/*
 * EVENT_THREAD — thread boshlandi yoki tugadi.
 * `task` — o'sha thread haqida (task.tid = thread ID, task.pid = u tegishli process).
 */
struct thread_event {
    struct event_hdr hdr;
    struct task_info task;
    __u32 action;     /* enum lifecycle_action */
    __s32 exit_code;  /* faqat STOP da ma'noli, START da 0 */
};


typedef struct {
    struct event_hdr hdr;          // type = EVENT_FILE
    struct task_info task;         // pid, tid, ppid, comm
    FileTracepoint op;             // qaysi syscall: FILE_OP_OPENAT, FILE_OP_UNLINKAT ...
    __s64 ret;                     // natija (>= 0 muvaffaqiyat, < 0 -errno)
    __s32 fd;                      // fd yoki dfd (bo'lmasa -1)
    __u32 flags;
    __u32 mode;
    __u32 uid, gid;                // chown uchun
    __u64 offset;                  // pwrite, pread, fallocate
    __u64 length;                  // count, len, truncate uzunligi
    __u32 path_len;                // '\0' bilan
    __u32 target_path_len;         // rename, link, symlink uchun (0 = yo'q)
    char  paths[];                 // [path\0][target_path\0]
} FILE_IO, * PFILE_IO;

/*
 * EVENT_PROCESS — process boshlandi (START) yoki tugadi (STOP).
 *
 * START: `execve` muvaffaqiyatli bo'lganda yuboriladi, `path` — ishga
 *        tushgan dastur fayli (masalan "/usr/bin/ls").
 * STOP : process tugaganda yuboriladi, `exit_code` ma'noli, path_len = 0.
 *
 * `path` — o'lchamsiz massiv (flexible array member): struct'ning o'zi
 * faqat sarlavha qismini egallaydi, satr esa uning ortidan keladi:
 *
 *   [hdr][task][action][exit_code][path_len = 12]["/usr/bin/ls\0"]
 *   |<------- sizeof(process_event) ----------->|<-- path_len -->|
 *
 * Eventning to'liq o'lchami: sizeof(struct process_event) + path_len
 * (u hdr.size da ham yozilgan bo'ladi).
 */
struct process_event {
    struct event_hdr hdr;
    struct task_info task;
    __u32 is_start;     /* enum lifecycle_action */
    __s32 exit_code;  /* faqat STOP da ma'noli, START da 0 */
    __u32 path_len;   /* path ichidagi bayt soni, '\0' bilan birga (0 = yo'l yo'q) */
    __u32 cmdline_len; /* command line baytlari (START da); argv elementlari '\0' bilan
                          ajratilgan. 0 = yo'q */
    char  path[];     /* [path\0][cmdline: arg0\0arg1\0...] */
};

#endif /* EVENTS_H */
