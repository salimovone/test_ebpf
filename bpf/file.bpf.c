/*
 * file.bpf.c — fayl operatsiyalari (CRUD) uchun syscall tracepoint'lari.
 *
 * Windows'dagi FileIOTraceData ga mos keladi.
 *
 * Har bir syscall uchun ikkita hook bor, ikkalasi ham bitta qolipda:
 *
 *   sys_enter_<nom> — syscall BOSHLANISHIDA
 *       1) is_target() — kuzatilayotgan process (yoki uning farzandi) emasmi? -> chiqamiz
 *       2) kerak bo'lsa yo'l satrini o'qiymiz (read_user_str)
 *       3) dbg() — muhim argumentlarni yozamiz
 *
 *   sys_exit_<nom>  — syscall TUGAGANDA
 *       1) is_target()
 *       2) dbg() — natija: ret >= 0 muvaffaqiyat (fd, baytlar soni ...),
 *                         ret <  0 xato (-errno, masalan -2 = ENOENT)
 *
 * Argumentlar: ctx->args[0], ctx->args[1], ... (prototipdagi tartibda).
 * Aniq maydonlarni ko'rish:
 *     sudo cat /sys/kernel/tracing/events/syscalls/sys_enter_<nom>/format
 *
 * Yozish formati haqida:
 *   - bpf_printk sakkizlik (%o) ni bilmaydi, shuning uchun mode hex'da:
 *     0644 = 0x1a4, 0755 = 0x1ed
 *   - dfd = -100 bu AT_FDCWD: "joriy papkaga nisbatan"
 *   - yo'llar DBG_PATH_LEN baytgacha qisqartiriladi (faqat debug uchun)
 *
 * Eslatma (LTS): ba'zi syscall'lar hamma joyda yo'q:
 *   - open, creat, mkdir, rename, unlink ... (eski nomlar) arm64'da yo'q
 *   - fchmodat2 (6.6+), setxattrat / removexattrat (6.13+) eski kernellarda yo'q
 * Loader bunday hook'larni ogohlantirish bilan o'tkazib yuboradi.
 */
#include "common.bpf.h"

/* Debug uchun yo'lning nechta baytini o'qiymiz.
   eBPF stack'i atigi 512 bayt, ba'zi funksiyalarda ikkita yo'l bor. */
#define DBG_PATH_LEN 128

/* User-space'dagi satrni (fayl yo'li, xattr nomi) buf ga o'qiydi */
static __always_inline void read_user_str(char *buf, unsigned long user_ptr)
{
    if (bpf_probe_read_user_str(buf, DBG_PATH_LEN, (const void *)user_ptr) < 0)
        buf[0] = '\0'; /* NULL yoki o'qib bo'lmaydigan manzil */
}

/* ===========================================================================
 * CREATE / OPEN — fayl/papka/link yaratish va ochish
 * ========================================================================= */

/* openat(int dfd, const char *filename, int flags, umode_t mode) */
// SEC("tp/syscalls/sys_enter_openat")
// int handle_openat_enter(struct trace_event_raw_sys_enter *ctx)
// {
//     if (!is_target())
//         return 0;

//     char path[DBG_PATH_LEN];
//     read_user_str(path, ctx->args[1]);
//     dbg("openat enter: path=%s flags=0x%lx mode=0x%lx",
//         path, (unsigned long)ctx->args[2], (unsigned long)ctx->args[3]);
//     return 0;
// }

// SEC("tp/syscalls/sys_exit_openat")
// int handle_openat_exit(struct trace_event_raw_sys_exit *ctx)
// {
//     if (!is_target())
//         return 0;

//     dbg("openat exit: ret=%ld", ctx->ret);
//     return 0;
// }

/* open(const char *filename, int flags, umode_t mode) */
SEC("tp/syscalls/sys_enter_open")
int handle_open_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    read_user_str(path, ctx->args[0]);
    dbg("open enter: path=%s flags=0x%lx mode=0x%lx",
        path, (unsigned long)ctx->args[1], (unsigned long)ctx->args[2]);
    return 0;
}

SEC("tp/syscalls/sys_exit_open")
int handle_open_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("open exit: ret=%ld", ctx->ret);
    return 0;
}

/* openat2(int dfd, const char *filename, struct open_how *how, size_t usize) */
SEC("tp/syscalls/sys_enter_openat2")
int handle_openat2_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    read_user_str(path, ctx->args[1]);
    dbg("openat2 enter: dfd=%d path=%s",
        (int)ctx->args[0], path);
    return 0;
}

SEC("tp/syscalls/sys_exit_openat2")
int handle_openat2_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("openat2 exit: ret=%ld", ctx->ret);
    return 0;
}

/* creat(const char *pathname, umode_t mode) */
SEC("tp/syscalls/sys_enter_creat")
int handle_creat_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    read_user_str(path, ctx->args[0]);
    dbg("creat enter: path=%s mode=0x%lx",
        path, (unsigned long)ctx->args[1]);
    return 0;
}

SEC("tp/syscalls/sys_exit_creat")
int handle_creat_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("creat exit: ret=%ld", ctx->ret);
    return 0;
}

/* mknod(const char *filename, umode_t mode, unsigned dev) */
SEC("tp/syscalls/sys_enter_mknod")
int handle_mknod_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    read_user_str(path, ctx->args[0]);
    dbg("mknod enter: path=%s mode=0x%lx dev=0x%lx",
        path, (unsigned long)ctx->args[1], (unsigned long)ctx->args[2]);
    return 0;
}

SEC("tp/syscalls/sys_exit_mknod")
int handle_mknod_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("mknod exit: ret=%ld", ctx->ret);
    return 0;
}

/* mknodat(int dfd, const char *filename, umode_t mode, unsigned dev) */
SEC("tp/syscalls/sys_enter_mknodat")
int handle_mknodat_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    read_user_str(path, ctx->args[1]);
    dbg("mknodat enter: dfd=%d path=%s mode=0x%lx",
        (int)ctx->args[0], path, (unsigned long)ctx->args[2]);
    return 0;
}

SEC("tp/syscalls/sys_exit_mknodat")
int handle_mknodat_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("mknodat exit: ret=%ld", ctx->ret);
    return 0;
}

/* mkdir(const char *pathname, umode_t mode) */
SEC("tp/syscalls/sys_enter_mkdir")
int handle_mkdir_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    read_user_str(path, ctx->args[0]);
    dbg("mkdir enter: path=%s mode=0x%lx",
        path, (unsigned long)ctx->args[1]);
    return 0;
}

SEC("tp/syscalls/sys_exit_mkdir")
int handle_mkdir_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("mkdir exit: ret=%ld", ctx->ret);
    return 0;
}

/* mkdirat(int dfd, const char *pathname, umode_t mode) */
SEC("tp/syscalls/sys_enter_mkdirat")
int handle_mkdirat_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    read_user_str(path, ctx->args[1]);
    dbg("mkdirat enter: dfd=%d path=%s mode=0x%lx",
        (int)ctx->args[0], path, (unsigned long)ctx->args[2]);
    return 0;
}

SEC("tp/syscalls/sys_exit_mkdirat")
int handle_mkdirat_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("mkdirat exit: ret=%ld", ctx->ret);
    return 0;
}

/* link(const char *oldname, const char *newname) */
SEC("tp/syscalls/sys_enter_link")
int handle_link_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char old[DBG_PATH_LEN];
    char new[DBG_PATH_LEN];
    read_user_str(old, ctx->args[0]);
    read_user_str(new, ctx->args[1]);
    dbg("link enter: old=%s new=%s",
        old, new);
    return 0;
}

SEC("tp/syscalls/sys_exit_link")
int handle_link_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("link exit: ret=%ld", ctx->ret);
    return 0;
}

/* linkat(int olddfd, const char *oldname, int newdfd, const char *newname, int flags) */
SEC("tp/syscalls/sys_enter_linkat")
int handle_linkat_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char old[DBG_PATH_LEN];
    char new[DBG_PATH_LEN];
    read_user_str(old, ctx->args[1]);
    read_user_str(new, ctx->args[3]);
    dbg("linkat enter: old=%s new=%s flags=0x%lx",
        old, new, (unsigned long)ctx->args[4]);
    return 0;
}

SEC("tp/syscalls/sys_exit_linkat")
int handle_linkat_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("linkat exit: ret=%ld", ctx->ret);
    return 0;
}

/* symlink(const char *oldname, const char *newname) */
SEC("tp/syscalls/sys_enter_symlink")
int handle_symlink_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char target[DBG_PATH_LEN];
    char link[DBG_PATH_LEN];
    read_user_str(target, ctx->args[0]);
    read_user_str(link, ctx->args[1]);
    dbg("symlink enter: target=%s link=%s",
        target, link);
    return 0;
}

SEC("tp/syscalls/sys_exit_symlink")
int handle_symlink_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("symlink exit: ret=%ld", ctx->ret);
    return 0;
}

/* symlinkat(const char *oldname, int newdfd, const char *newname) */
SEC("tp/syscalls/sys_enter_symlinkat")
int handle_symlinkat_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char target[DBG_PATH_LEN];
    char link[DBG_PATH_LEN];
    read_user_str(target, ctx->args[0]);
    read_user_str(link, ctx->args[2]);
    dbg("symlinkat enter: target=%s dfd=%d link=%s",
        target, (int)ctx->args[1], link);
    return 0;
}

SEC("tp/syscalls/sys_exit_symlinkat")
int handle_symlinkat_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("symlinkat exit: ret=%ld", ctx->ret);
    return 0;
}

/* ===========================================================================
 * READ — fayldan o'qish
 * ========================================================================= */

/* read(unsigned int fd, char *buf, size_t count) */
SEC("tp/syscalls/sys_enter_read")
int handle_read_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    dbg("read enter: fd=%d count=%lu",
        (int)ctx->args[0], (unsigned long)ctx->args[2]);
    return 0;
}

SEC("tp/syscalls/sys_exit_read")
int handle_read_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("read exit: ret=%ld", ctx->ret);
    return 0;
}

/* pread64(unsigned int fd, char *buf, size_t count, loff_t pos) */
SEC("tp/syscalls/sys_enter_pread64")
int handle_pread64_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    dbg("pread64 enter: fd=%d count=%lu pos=%ld",
        (int)ctx->args[0], (unsigned long)ctx->args[2], (long)ctx->args[3]);
    return 0;
}

SEC("tp/syscalls/sys_exit_pread64")
int handle_pread64_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("pread64 exit: ret=%ld", ctx->ret);
    return 0;
}

/* readv(unsigned long fd, const struct iovec *vec, unsigned long vlen) */
SEC("tp/syscalls/sys_enter_readv")
int handle_readv_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    dbg("readv enter: fd=%d vlen=%lu",
        (int)ctx->args[0], (unsigned long)ctx->args[2]);
    return 0;
}

SEC("tp/syscalls/sys_exit_readv")
int handle_readv_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("readv exit: ret=%ld", ctx->ret);
    return 0;
}

/* preadv(unsigned long fd, const struct iovec *vec, unsigned long vlen, unsigned long pos_l, unsigned long pos_h) */
SEC("tp/syscalls/sys_enter_preadv")
int handle_preadv_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    dbg("preadv enter: fd=%d vlen=%lu pos=%ld",
        (int)ctx->args[0], (unsigned long)ctx->args[2], (long)ctx->args[3]);
    return 0;
}

SEC("tp/syscalls/sys_exit_preadv")
int handle_preadv_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("preadv exit: ret=%ld", ctx->ret);
    return 0;
}

/* preadv2(unsigned long fd, const struct iovec *vec, unsigned long vlen, unsigned long pos_l, unsigned long pos_h, rwf_t flags) */
SEC("tp/syscalls/sys_enter_preadv2")
int handle_preadv2_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    dbg("preadv2 enter: fd=%d vlen=%lu pos=%ld",
        (int)ctx->args[0], (unsigned long)ctx->args[2], (long)ctx->args[3]);
    return 0;
}

SEC("tp/syscalls/sys_exit_preadv2")
int handle_preadv2_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("preadv2 exit: ret=%ld", ctx->ret);
    return 0;
}

/* ===========================================================================
 * UPDATE — faylga yozish va nusxalash
 * ========================================================================= */

/* write(unsigned int fd, const char *buf, size_t count) */
SEC("tp/syscalls/sys_enter_write")
int handle_write_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    dbg("write enter: fd=%d count=%lu",
        (int)ctx->args[0], (unsigned long)ctx->args[2]);
    return 0;
}

SEC("tp/syscalls/sys_exit_write")
int handle_write_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("write exit: ret=%ld", ctx->ret);
    return 0;
}

/* pwrite64(unsigned int fd, const char *buf, size_t count, loff_t pos) */
SEC("tp/syscalls/sys_enter_pwrite64")
int handle_pwrite64_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    dbg("pwrite64 enter: fd=%d count=%lu pos=%ld",
        (int)ctx->args[0], (unsigned long)ctx->args[2], (long)ctx->args[3]);
    return 0;
}

SEC("tp/syscalls/sys_exit_pwrite64")
int handle_pwrite64_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("pwrite64 exit: ret=%ld", ctx->ret);
    return 0;
}

/* writev(unsigned long fd, const struct iovec *vec, unsigned long vlen) */
SEC("tp/syscalls/sys_enter_writev")
int handle_writev_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    dbg("writev enter: fd=%d vlen=%lu",
        (int)ctx->args[0], (unsigned long)ctx->args[2]);
    return 0;
}

SEC("tp/syscalls/sys_exit_writev")
int handle_writev_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("writev exit: ret=%ld", ctx->ret);
    return 0;
}

/* pwritev(unsigned long fd, const struct iovec *vec, unsigned long vlen, unsigned long pos_l, unsigned long pos_h) */
SEC("tp/syscalls/sys_enter_pwritev")
int handle_pwritev_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    dbg("pwritev enter: fd=%d vlen=%lu pos=%ld",
        (int)ctx->args[0], (unsigned long)ctx->args[2], (long)ctx->args[3]);
    return 0;
}

SEC("tp/syscalls/sys_exit_pwritev")
int handle_pwritev_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("pwritev exit: ret=%ld", ctx->ret);
    return 0;
}

/* pwritev2(unsigned long fd, const struct iovec *vec, unsigned long vlen, unsigned long pos_l, unsigned long pos_h, rwf_t flags) */
SEC("tp/syscalls/sys_enter_pwritev2")
int handle_pwritev2_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    dbg("pwritev2 enter: fd=%d vlen=%lu pos=%ld",
        (int)ctx->args[0], (unsigned long)ctx->args[2], (long)ctx->args[3]);
    return 0;
}

SEC("tp/syscalls/sys_exit_pwritev2")
int handle_pwritev2_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("pwritev2 exit: ret=%ld", ctx->ret);
    return 0;
}

/* sendfile64(int out_fd, int in_fd, loff_t *offset, size_t count) */
SEC("tp/syscalls/sys_enter_sendfile64")
int handle_sendfile64_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    dbg("sendfile64 enter: out_fd=%d in_fd=%d count=%lu",
        (int)ctx->args[0], (int)ctx->args[1], (unsigned long)ctx->args[3]);
    return 0;
}

SEC("tp/syscalls/sys_exit_sendfile64")
int handle_sendfile64_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("sendfile64 exit: ret=%ld", ctx->ret);
    return 0;
}

/* splice(int fd_in, loff_t *off_in, int fd_out, loff_t *off_out, size_t len, unsigned int flags) */
SEC("tp/syscalls/sys_enter_splice")
int handle_splice_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    dbg("splice enter: fd_in=%d fd_out=%d len=%lu",
        (int)ctx->args[0], (int)ctx->args[2], (unsigned long)ctx->args[4]);
    return 0;
}

SEC("tp/syscalls/sys_exit_splice")
int handle_splice_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("splice exit: ret=%ld", ctx->ret);
    return 0;
}

/* copy_file_range(int fd_in, loff_t *off_in, int fd_out, loff_t *off_out, size_t len, unsigned int flags) */
SEC("tp/syscalls/sys_enter_copy_file_range")
int handle_copy_file_range_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    dbg("copy_file_range enter: fd_in=%d fd_out=%d len=%lu",
        (int)ctx->args[0], (int)ctx->args[2], (unsigned long)ctx->args[4]);
    return 0;
}

SEC("tp/syscalls/sys_exit_copy_file_range")
int handle_copy_file_range_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("copy_file_range exit: ret=%ld", ctx->ret);
    return 0;
}

/* ===========================================================================
 * UPDATE — fayl o'lchamini o'zgartirish
 * ========================================================================= */

/* truncate(const char *path, long length) */
SEC("tp/syscalls/sys_enter_truncate")
int handle_truncate_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    read_user_str(path, ctx->args[0]);
    dbg("truncate enter: path=%s length=%ld",
        path, (long)ctx->args[1]);
    return 0;
}

SEC("tp/syscalls/sys_exit_truncate")
int handle_truncate_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("truncate exit: ret=%ld", ctx->ret);
    return 0;
}

/* ftruncate(unsigned int fd, off_t length) */
SEC("tp/syscalls/sys_enter_ftruncate")
int handle_ftruncate_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    dbg("ftruncate enter: fd=%d length=%ld",
        (int)ctx->args[0], (long)ctx->args[1]);
    return 0;
}

SEC("tp/syscalls/sys_exit_ftruncate")
int handle_ftruncate_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("ftruncate exit: ret=%ld", ctx->ret);
    return 0;
}

/* fallocate(int fd, int mode, loff_t offset, loff_t len) */
SEC("tp/syscalls/sys_enter_fallocate")
int handle_fallocate_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    dbg("fallocate enter: fd=%d offset=%ld len=%ld",
        (int)ctx->args[0], (long)ctx->args[2], (long)ctx->args[3]);
    return 0;
}

SEC("tp/syscalls/sys_exit_fallocate")
int handle_fallocate_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("fallocate exit: ret=%ld", ctx->ret);
    return 0;
}

/* ===========================================================================
 * UPDATE — nomini o'zgartirish / ko'chirish (FILE_IO dagi TargetFilePath shu yerda)
 * ========================================================================= */

/* rename(const char *oldname, const char *newname) */
SEC("tp/syscalls/sys_enter_rename")
int handle_rename_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char old[DBG_PATH_LEN];
    char new[DBG_PATH_LEN];
    read_user_str(old, ctx->args[0]);
    read_user_str(new, ctx->args[1]);
    dbg("rename enter: old=%s new=%s",
        old, new);
    return 0;
}

SEC("tp/syscalls/sys_exit_rename")
int handle_rename_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("rename exit: ret=%ld", ctx->ret);
    return 0;
}

/* renameat(int olddfd, const char *oldname, int newdfd, const char *newname) */
SEC("tp/syscalls/sys_enter_renameat")
int handle_renameat_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char old[DBG_PATH_LEN];
    char new[DBG_PATH_LEN];
    read_user_str(old, ctx->args[1]);
    read_user_str(new, ctx->args[3]);
    dbg("renameat enter: old=%s new=%s",
        old, new);
    return 0;
}

SEC("tp/syscalls/sys_exit_renameat")
int handle_renameat_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("renameat exit: ret=%ld", ctx->ret);
    return 0;
}

/* renameat2(int olddfd, const char *oldname, int newdfd, const char *newname, unsigned int flags) */
SEC("tp/syscalls/sys_enter_renameat2")
int handle_renameat2_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char old[DBG_PATH_LEN];
    char new[DBG_PATH_LEN];
    read_user_str(old, ctx->args[1]);
    read_user_str(new, ctx->args[3]);
    dbg("renameat2 enter: old=%s new=%s flags=0x%lx",
        old, new, (unsigned long)ctx->args[4]);
    return 0;
}

SEC("tp/syscalls/sys_exit_renameat2")
int handle_renameat2_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("renameat2 exit: ret=%ld", ctx->ret);
    return 0;
}

/* ===========================================================================
 * UPDATE — atributlar: ruxsatlar (chmod)
 * ========================================================================= */

/* chmod(const char *filename, umode_t mode) */
SEC("tp/syscalls/sys_enter_chmod")
int handle_chmod_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    read_user_str(path, ctx->args[0]);
    dbg("chmod enter: path=%s mode=0x%lx",
        path, (unsigned long)ctx->args[1]);
    return 0;
}

SEC("tp/syscalls/sys_exit_chmod")
int handle_chmod_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("chmod exit: ret=%ld", ctx->ret);
    return 0;
}

/* fchmod(unsigned int fd, umode_t mode) */
SEC("tp/syscalls/sys_enter_fchmod")
int handle_fchmod_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    dbg("fchmod enter: fd=%d mode=0x%lx",
        (int)ctx->args[0], (unsigned long)ctx->args[1]);
    return 0;
}

SEC("tp/syscalls/sys_exit_fchmod")
int handle_fchmod_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("fchmod exit: ret=%ld", ctx->ret);
    return 0;
}

/* fchmodat(int dfd, const char *filename, umode_t mode) */
SEC("tp/syscalls/sys_enter_fchmodat")
int handle_fchmodat_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    read_user_str(path, ctx->args[1]);
    dbg("fchmodat enter: dfd=%d path=%s mode=0x%lx",
        (int)ctx->args[0], path, (unsigned long)ctx->args[2]);
    return 0;
}

SEC("tp/syscalls/sys_exit_fchmodat")
int handle_fchmodat_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("fchmodat exit: ret=%ld", ctx->ret);
    return 0;
}

/* fchmodat2(int dfd, const char *filename, umode_t mode, unsigned int flags) */
SEC("tp/syscalls/sys_enter_fchmodat2")
int handle_fchmodat2_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    read_user_str(path, ctx->args[1]);
    dbg("fchmodat2 enter: path=%s mode=0x%lx flags=0x%lx",
        path, (unsigned long)ctx->args[2], (unsigned long)ctx->args[3]);
    return 0;
}

SEC("tp/syscalls/sys_exit_fchmodat2")
int handle_fchmodat2_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("fchmodat2 exit: ret=%ld", ctx->ret);
    return 0;
}

/* ===========================================================================
 * UPDATE — atributlar: egasi (chown)
 * ========================================================================= */

/* chown(const char *filename, uid_t user, gid_t group) */
SEC("tp/syscalls/sys_enter_chown")
int handle_chown_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    read_user_str(path, ctx->args[0]);
    dbg("chown enter: path=%s uid=%u gid=%u",
        path, (unsigned int)ctx->args[1], (unsigned int)ctx->args[2]);
    return 0;
}

SEC("tp/syscalls/sys_exit_chown")
int handle_chown_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("chown exit: ret=%ld", ctx->ret);
    return 0;
}

/* fchown(unsigned int fd, uid_t user, gid_t group) */
SEC("tp/syscalls/sys_enter_fchown")
int handle_fchown_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    dbg("fchown enter: fd=%d uid=%u gid=%u",
        (int)ctx->args[0], (unsigned int)ctx->args[1], (unsigned int)ctx->args[2]);
    return 0;
}

SEC("tp/syscalls/sys_exit_fchown")
int handle_fchown_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("fchown exit: ret=%ld", ctx->ret);
    return 0;
}

/* lchown(const char *filename, uid_t user, gid_t group) */
SEC("tp/syscalls/sys_enter_lchown")
int handle_lchown_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    read_user_str(path, ctx->args[0]);
    dbg("lchown enter: path=%s uid=%u gid=%u",
        path, (unsigned int)ctx->args[1], (unsigned int)ctx->args[2]);
    return 0;
}

SEC("tp/syscalls/sys_exit_lchown")
int handle_lchown_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("lchown exit: ret=%ld", ctx->ret);
    return 0;
}

/* fchownat(int dfd, const char *filename, uid_t user, gid_t group, int flag) */
SEC("tp/syscalls/sys_enter_fchownat")
int handle_fchownat_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    read_user_str(path, ctx->args[1]);
    dbg("fchownat enter: path=%s uid=%u gid=%u",
        path, (unsigned int)ctx->args[2], (unsigned int)ctx->args[3]);
    return 0;
}

SEC("tp/syscalls/sys_exit_fchownat")
int handle_fchownat_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("fchownat exit: ret=%ld", ctx->ret);
    return 0;
}

/* ===========================================================================
 * UPDATE — atributlar: vaqt belgilari
 * ========================================================================= */

/* utime(char *filename, struct utimbuf *times) */
SEC("tp/syscalls/sys_enter_utime")
int handle_utime_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    read_user_str(path, ctx->args[0]);
    dbg("utime enter: path=%s",
        path);
    return 0;
}

SEC("tp/syscalls/sys_exit_utime")
int handle_utime_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("utime exit: ret=%ld", ctx->ret);
    return 0;
}

/* utimes(char *filename, struct __kernel_old_timeval *utimes) */
SEC("tp/syscalls/sys_enter_utimes")
int handle_utimes_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    read_user_str(path, ctx->args[0]);
    dbg("utimes enter: path=%s",
        path);
    return 0;
}

SEC("tp/syscalls/sys_exit_utimes")
int handle_utimes_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("utimes exit: ret=%ld", ctx->ret);
    return 0;
}

/* futimesat(int dfd, const char *filename, struct __kernel_old_timeval *utimes) */
SEC("tp/syscalls/sys_enter_futimesat")
int handle_futimesat_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    read_user_str(path, ctx->args[1]);
    dbg("futimesat enter: dfd=%d path=%s",
        (int)ctx->args[0], path);
    return 0;
}

SEC("tp/syscalls/sys_exit_futimesat")
int handle_futimesat_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("futimesat exit: ret=%ld", ctx->ret);
    return 0;
}

/* utimensat(int dfd, const char *filename, struct __kernel_timespec *utimes, int flags) */
SEC("tp/syscalls/sys_enter_utimensat")
int handle_utimensat_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    read_user_str(path, ctx->args[1]);
    dbg("utimensat enter: dfd=%d path=%s flags=0x%lx",
        (int)ctx->args[0], path, (unsigned long)ctx->args[3]);
    return 0;
}

SEC("tp/syscalls/sys_exit_utimensat")
int handle_utimensat_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("utimensat exit: ret=%ld", ctx->ret);
    return 0;
}

/* ===========================================================================
 * UPDATE — atributlar: kengaytirilgan atributlar (xattr)
 * ========================================================================= */

/* setxattr(const char *pathname, const char *name, const void *value, size_t size, int flags) */
SEC("tp/syscalls/sys_enter_setxattr")
int handle_setxattr_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    char name[DBG_PATH_LEN];
    read_user_str(path, ctx->args[0]);
    read_user_str(name, ctx->args[1]);
    dbg("setxattr enter: path=%s name=%s size=%lu",
        path, name, (unsigned long)ctx->args[3]);
    return 0;
}

SEC("tp/syscalls/sys_exit_setxattr")
int handle_setxattr_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("setxattr exit: ret=%ld", ctx->ret);
    return 0;
}

/* lsetxattr(const char *pathname, const char *name, const void *value, size_t size, int flags) */
SEC("tp/syscalls/sys_enter_lsetxattr")
int handle_lsetxattr_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    char name[DBG_PATH_LEN];
    read_user_str(path, ctx->args[0]);
    read_user_str(name, ctx->args[1]);
    dbg("lsetxattr enter: path=%s name=%s size=%lu",
        path, name, (unsigned long)ctx->args[3]);
    return 0;
}

SEC("tp/syscalls/sys_exit_lsetxattr")
int handle_lsetxattr_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("lsetxattr exit: ret=%ld", ctx->ret);
    return 0;
}

/* fsetxattr(int fd, const char *name, const void *value, size_t size, int flags) */
SEC("tp/syscalls/sys_enter_fsetxattr")
int handle_fsetxattr_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char name[DBG_PATH_LEN];
    read_user_str(name, ctx->args[1]);
    dbg("fsetxattr enter: fd=%d name=%s size=%lu",
        (int)ctx->args[0], name, (unsigned long)ctx->args[3]);
    return 0;
}

SEC("tp/syscalls/sys_exit_fsetxattr")
int handle_fsetxattr_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("fsetxattr exit: ret=%ld", ctx->ret);
    return 0;
}

/* setxattrat(int dfd, const char *pathname, unsigned int at_flags, const char *name, const struct xattr_args *uargs, size_t usize) */
SEC("tp/syscalls/sys_enter_setxattrat")
int handle_setxattrat_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    char name[DBG_PATH_LEN];
    read_user_str(path, ctx->args[1]);
    read_user_str(name, ctx->args[3]);
    dbg("setxattrat enter: dfd=%d path=%s name=%s",
        (int)ctx->args[0], path, name);
    return 0;
}

SEC("tp/syscalls/sys_exit_setxattrat")
int handle_setxattrat_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("setxattrat exit: ret=%ld", ctx->ret);
    return 0;
}

/* removexattr(const char *pathname, const char *name) */
SEC("tp/syscalls/sys_enter_removexattr")
int handle_removexattr_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    char name[DBG_PATH_LEN];
    read_user_str(path, ctx->args[0]);
    read_user_str(name, ctx->args[1]);
    dbg("removexattr enter: path=%s name=%s",
        path, name);
    return 0;
}

SEC("tp/syscalls/sys_exit_removexattr")
int handle_removexattr_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("removexattr exit: ret=%ld", ctx->ret);
    return 0;
}

/* lremovexattr(const char *pathname, const char *name) */
SEC("tp/syscalls/sys_enter_lremovexattr")
int handle_lremovexattr_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    char name[DBG_PATH_LEN];
    read_user_str(path, ctx->args[0]);
    read_user_str(name, ctx->args[1]);
    dbg("lremovexattr enter: path=%s name=%s",
        path, name);
    return 0;
}

SEC("tp/syscalls/sys_exit_lremovexattr")
int handle_lremovexattr_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("lremovexattr exit: ret=%ld", ctx->ret);
    return 0;
}

/* fremovexattr(int fd, const char *name) */
SEC("tp/syscalls/sys_enter_fremovexattr")
int handle_fremovexattr_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char name[DBG_PATH_LEN];
    read_user_str(name, ctx->args[1]);
    dbg("fremovexattr enter: fd=%d name=%s",
        (int)ctx->args[0], name);
    return 0;
}

SEC("tp/syscalls/sys_exit_fremovexattr")
int handle_fremovexattr_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("fremovexattr exit: ret=%ld", ctx->ret);
    return 0;
}

/* removexattrat(int dfd, const char *pathname, unsigned int at_flags, const char *name) */
SEC("tp/syscalls/sys_enter_removexattrat")
int handle_removexattrat_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    char name[DBG_PATH_LEN];
    read_user_str(path, ctx->args[1]);
    read_user_str(name, ctx->args[3]);
    dbg("removexattrat enter: dfd=%d path=%s name=%s",
        (int)ctx->args[0], path, name);
    return 0;
}

SEC("tp/syscalls/sys_exit_removexattrat")
int handle_removexattrat_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("removexattrat exit: ret=%ld", ctx->ret);
    return 0;
}

/* ===========================================================================
 * DELETE — fayl/papka o'chirish
 * ========================================================================= */

/* unlink(const char *pathname) */
SEC("tp/syscalls/sys_enter_unlink")
int handle_unlink_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    read_user_str(path, ctx->args[0]);
    dbg("unlink enter: path=%s",
        path);
    return 0;
}

SEC("tp/syscalls/sys_exit_unlink")
int handle_unlink_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("unlink exit: ret=%ld", ctx->ret);
    return 0;
}

/* unlinkat(int dfd, const char *pathname, int flag) */
SEC("tp/syscalls/sys_enter_unlinkat")
int handle_unlinkat_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    read_user_str(path, ctx->args[1]);
    dbg("unlinkat enter: dfd=%d path=%s flags=0x%lx",
        (int)ctx->args[0], path, (unsigned long)ctx->args[2]);
    return 0;
}

SEC("tp/syscalls/sys_exit_unlinkat")
int handle_unlinkat_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("unlinkat exit: ret=%ld", ctx->ret);
    return 0;
}

/* rmdir(const char *pathname) */
SEC("tp/syscalls/sys_enter_rmdir")
int handle_rmdir_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    char path[DBG_PATH_LEN];
    read_user_str(path, ctx->args[0]);
    dbg("rmdir enter: path=%s",
        path);
    return 0;
}

SEC("tp/syscalls/sys_exit_rmdir")
int handle_rmdir_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("rmdir exit: ret=%ld", ctx->ret);
    return 0;
}

/* ===========================================================================
 * Yordamchi — fd yopilishi (keyinchalik fd -> fayl yo'li jadvalini tozalash uchun)
 * ========================================================================= */

/* close(unsigned int fd) */
SEC("tp/syscalls/sys_enter_close")
int handle_close_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    dbg("close enter: fd=%d",
        (int)ctx->args[0]);
    return 0;
}

SEC("tp/syscalls/sys_exit_close")
int handle_close_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    dbg("close exit: ret=%ld", ctx->ret);
    return 0;
}
