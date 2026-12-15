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

    EVENT_PROC_EXEC,     /* process yangi dastur ishga tushirdi  -> struct path_event */
    EVENT_PROC_EXIT,     /* process tugadi                       -> struct task_event */
    EVENT_THREAD_START,  /* yangi thread yaratildi               -> struct task_event */
    EVENT_THREAD_EXIT,   /* thread tugadi                        -> struct task_event */
    EVENT_FILE_OPEN,     /* fayl ochildi                         -> struct path_event */
    EVENT_MAX            /* doim oxirida turadi: turlar soni */
};

typedef enum {
    FILE_ACTION_DELETE = 0,
    FILE_ACTION_CREATE = 1,
} file_action;

// typedef struct {
//     __u64 Offset; // windows driverda LONGLONG edi
//     __u32 ProcessId; // ULONG
//     __u32 Length; // ULONG
//     file_action Action;
//     __u32 FilePathLen;
//     __u32 TargetFilePathLen;
//     char Paths[];
// } FILE_IO, * PFILE_IO;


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

/* PROC_EXIT, THREAD_START, THREAD_EXIT uchun */
struct task_event {
    struct event_hdr hdr;
    struct task_info task;
    __s32 exit_code;  /* faqat EXIT eventlarda ma'noli */
};


typedef struct {
    struct event_hdr hdr;          // type = EVENT_FILE
    struct task_info task;         // pid, tid, ppid, comm
    FileTracepoint op;             // qaysi syscall: FILE_OP_OPENAT, FILE_OP_UNLINKAT ...
    __u32 action;                  // CRUD: CREATE / READ / UPDATE / DELETE / RENAME ...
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
 * PROC_EXEC va FILE_OPEN uchun: qo'shimcha ravishda fayl yo'li bor.
 *
 * `path` — o'lchamsiz massiv (flexible array member). Struct'ning o'zi
 * faqat sarlavha qismini egallaydi, satr esa uning ortidan keladi:
 *
 *   [hdr][task][path_len = 12]["/usr/bin/ls\0"]
 *   |<---- sizeof(path_event) --->|<- path_len ->|
 *
 * Eventning to'liq o'lchami: sizeof(struct path_event) + path_len
 * (u hdr.size da ham yozilgan bo'ladi).
 */
struct path_event {
    struct event_hdr hdr;
    struct task_info task;
    __u32 path_len;  /* path ichidagi bayt soni, '\0' bilan birga (0 = yo'l yo'q) */
    char  path[];    /* masalan "/usr/bin/ls" */
};

#endif /* EVENTS_H */
