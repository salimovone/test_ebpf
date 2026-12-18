/*
 * file.c — EVENT_FILE_OPEN handleri.
 */
#include "handlers.h"

#include <stdio.h>

/* Op nomlari: FileTracepoint (SYS_EXIT_*) qiymati bo'yicha indeks */
static const char *const FILE_OP_NAMES[] = {
    [SYS_EXIT_OPEN] = "OPEN",
    [SYS_EXIT_OPENAT] = "OPENAT",
    [SYS_EXIT_OPENAT2] = "OPENAT2",
    [SYS_EXIT_CREAT] = "CREAT",
    [SYS_EXIT_MKNOD] = "MKNOD",
    [SYS_EXIT_MKNODAT] = "MKNODAT",
    [SYS_EXIT_MKDIR] = "MKDIR",
    [SYS_EXIT_MKDIRAT] = "MKDIRAT",
    [SYS_EXIT_LINK] = "LINK",
    [SYS_EXIT_LINKAT] = "LINKAT",
    [SYS_EXIT_SYMLINK] = "SYMLINK",
    [SYS_EXIT_SYMLINKAT] = "SYMLINKAT",
    [SYS_EXIT_READ] = "READ",
    [SYS_EXIT_PREAD64] = "PREAD64",
    [SYS_EXIT_READV] = "READV",
    [SYS_EXIT_PREADV] = "PREADV",
    [SYS_EXIT_PREADV2] = "PREADV2",
    [SYS_EXIT_WRITE] = "WRITE",
    [SYS_EXIT_PWRITE64] = "PWRITE64",
    [SYS_EXIT_WRITEV] = "WRITEV",
    [SYS_EXIT_PWRITEV] = "PWRITEV",
    [SYS_EXIT_PWRITEV2] = "PWRITEV2",
    [SYS_EXIT_SENDFILE64] = "SENDFILE64",
    [SYS_EXIT_SPLICE] = "SPLICE",
    [SYS_EXIT_COPY_FILE_RANGE] = "COPY_FILE_RANGE",
    [SYS_EXIT_TRUNCATE] = "TRUNCATE",
    [SYS_EXIT_FTRUNCATE] = "FTRUNCATE",
    [SYS_EXIT_FALLOCATE] = "FALLOCATE",
    [SYS_EXIT_RENAME] = "RENAME",
    [SYS_EXIT_RENAMEAT] = "RENAMEAT",
    [SYS_EXIT_RENAMEAT2] = "RENAMEAT2",
    [SYS_EXIT_CHMOD] = "CHMOD",
    [SYS_EXIT_FCHMOD] = "FCHMOD",
    [SYS_EXIT_FCHMODAT] = "FCHMODAT",
    [SYS_EXIT_FCHMODAT2] = "FCHMODAT2",
    [SYS_EXIT_CHOWN] = "CHOWN",
    [SYS_EXIT_FCHWON] = "FCHWON",
    [SYS_EXIT_LCHOWN] = "LCHOWN",
    [SYS_EXIT_FCHOWNAT] = "FCHOWNAT",
    [SYS_EXIT_UTIME] = "UTIME",
    [SYS_EXIT_UTIMES] = "UTIMES",
    [SYS_EXIT_FUTIMESAT] = "FUTIMESAT",
    [SYS_EXIT_UTIMENSAT] = "UTIMENSAT",
    [SYS_EXIT_SETXATTR] = "SETXATTR",
    [SYS_EXIT_LSETXATTR] = "LSETXATTR",
    [SYS_EXIT_FSETXATTR] = "FSETXATTR",
    [SYS_EXIT_SETXATTRAT] = "SETXATTRAT",
    [SYS_EXIT_REMOVEXATTR] = "REMOVEXATTR",
    [SYS_EXIT_LREMOVEXATTR] = "LREMOVEXATTR",
    [SYS_EXIT_FREMOVEXATTR] = "FREMOVEXATTR",
    [SYS_EXIT_REMOVEXATTRAT] = "REMOVEXATTRAT",
    [SYS_EXIT_UNLINK] = "UNLINK",
    [SYS_EXIT_UNLINKAT] = "UNLINKAT",
    [SYS_EXIT_RMDIR] = "RMDIR",
    [SYS_EXIT_CLOSE] = "CLOSE",
};

/* EVENT_FILE_IO: barcha fayl syscall'lari shu event bilan keladi */
void on_file_io(const void *data)
{
    const FILE_IO *e = data;

    if (sizeof(*e) + (size_t)e->path_len + e->target_path_len > e->hdr.size) {
        printf("FILE_IO <buzilgan event>\n");
        return;
    }

    const char *name = "FILE_IO";
    if ((size_t)e->op < sizeof(FILE_OP_NAMES) / sizeof(FILE_OP_NAMES[0]) && FILE_OP_NAMES[e->op])
        name = FILE_OP_NAMES[e->op];

    // print_event_prefix(name, &e->hdr, &e->task);
    // printf("fd=%d ret=%lld len=%llu off=%llu flags=0x%x mode=0%o uid=%u gid=%u path=%.*s",
    //        e->fd, (long long)e->ret, (unsigned long long)e->length,
    //        (unsigned long long)e->offset, e->flags, e->mode, e->uid, e->gid,
    //        (int)e->path_len, e->paths);
    // if (e->target_path_len > 0)
    //     printf(" target=%.*s", (int)e->target_path_len, e->paths + e->path_len);
    // printf("\n");
}
