/*
 * file.bpf.c — fayl operatsiyalari (CRUD) uchun syscall tracepoint'lari.
 *
 * Windows'dagi FileIOTraceData ga (FILE_IO) mos keladi.
 *
 * Har bir syscall uchun ikkita hook bor, ikkalasi ham FILE_OP() makrosidan
 * hosil bo'ladi:
 *
 *   sys_enter_<nom> — syscall BOSHLANISHIDA
 *       argumentlar (fd, flags, mode, offset, length) va yo'l(lar) file_op_ctx
 *       ga yig'iladi va tid bo'yicha inflight_ops ga saqlanadi.
 *       Yo'l ikki xil manbadan keladi:
 *         op_path / op_target       — user-space satridan (path, xattr nomi
 * ...) op_fd_path / op_target_fd — fd bo'yicha to'g'ridan-to'g'ri kernel'dan
 *                                     (task->files->fdt->fd[fd] -> dentry
 * zanjiri)
 *
 *   sys_exit_<nom>  — syscall TUGAGANDA
 *       inflight_ops dan ma'lumot olinadi, ret qo'shiladi va FILE_IO eventi
 *       ring buffer'ga yuboriladi. ret >= 0 muvaffaqiyat (fd, baytlar soni
 * ...), ret < 0 xato (-errno, masalan -2 = ENOENT).
 *
 * Event ichidagi yo'llar: [path\0][target_path\0] (path_len, target_path_len
 * '\0' ni o'z ichiga oladi).
 *   target_path — ikkinchi yo'l: rename/link/symlink'da yangi nom,
 *                 sendfile/splice/copy_file_range'da manba fayl,
 *                 *xattr'da atribut nomi.
 *   fd          — fd yoki dfd (bo'lmasa -1).
 *
 * Argumentlar: ctx->args[0], ctx->args[1], ... (prototipdagi tartibda).
 * Aniq maydonlarni ko'rish:
 *     sudo cat /sys/kernel/tracing/events/syscalls/sys_enter_<nom>/format
 *
 * Eslatma (LTS): ba'zi syscall'lar hamma joyda yo'q:
 *   - open, creat, mkdir, rename, unlink ... (eski nomlar) arm64'da yo'q
 *   - fchmodat2 (6.6+), setxattrat / removexattrat (6.13+) eski kernellarda
 * yo'q Loader bunday hook'larni ogohlantirish bilan o'tkazib yuboradi.
 *
 * fd bo'yicha filtr: fd ga tayanadigan hook'larda (read, write, close,
 * ftruncate ...) faqat oddiy fayl (S_ISREG), papka (S_ISDIR) va symlink
 * (S_ISLNK) o'tadi. Pipe, socket, qurilma va anonim inode'lar (eventfd, epoll,
 * timerfd ...) tashlanadi.
 *
 * Cheklov: dirfd ga nisbatan yoki joriy papkaga nisbatan (nisbiy) yo'llar
 * to'liq yo'lga aylantirilmaydi, jadvalga yozilganidek tushadi.
 */
#include "common.bpf.h"

/* Eventga ketadigan bitta yo'lning eng katta uzunligi ('\0' bilan) */
#define EV_PATH_MAX 1024

/* Enter'da yig'iladigan ma'lumot. Kalit — tid. */
struct file_op_ctx {
  FileTracepoint op; /* eventdagi op (SYS_EXIT_*) */
  __s32 fd;
  __u32 flags;
  __u32 mode;
  __u32 uid, gid;
  __u64 offset;
  __u64 length;
  __u32 path_len;            /* '\0' bilan, 0 = yo'q */
  __u32 target_len;          /* '\0' bilan, 0 = yo'q */
  char buf[2 * EV_PATH_MAX]; /* [path\0][target\0] ketma-ket */
};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 4096);
  __type(key, __u32); /* tid */
  __type(value, struct file_op_ctx);
} inflight_ops SEC(".maps");

/* Stack 512 baytdan oshmasligi uchun file_op_ctx ni avval shu yerda yig'amiz */
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct file_op_ctx);
} op_scratch SEC(".maps");

/* Yo'lni dentry zanjiridan teskari tartibda yig'ish uchun vaqtinchalik bufer */
#define PBUF_SZ                                                                \
  2048 /* PBUF_MASK + EV_PATH_MAX (kernel_str o'qishi) shu hajmga sig'ishi     \
          shart */
#define PBUF_MASK                                                              \
  1023 /* yo'l shu yerdan (oxiridan) boshlab chapga qarab yoziladi */
#define PATH_DEPTH 48

struct fd_path_scratch {
  char b[PBUF_SZ];
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct fd_path_scratch);
} fd_path_scratch SEC(".maps");

#define FMODE_S_IFMT 0170000
#define FMODE_S_IFREG 0100000
#define FMODE_S_IFDIR 0040000
#define FMODE_S_IFLNK 0120000

static __always_inline __u32 cur_pid(void) {
  return (__u32)(bpf_get_current_pid_tgid() >> 32);
}

static __always_inline struct file_op_ctx *op_begin(FileTracepoint op) {
  __u32 zero = 0;
  struct file_op_ctx *c = bpf_map_lookup_elem(&op_scratch, &zero);
  if (!c)
    return (struct file_op_ctx *)0;

  c->op = op;
  c->fd = -1;
  c->flags = 0;
  c->mode = 0;
  c->uid = 0;
  c->gid = 0;
  c->offset = 0;
  c->length = 0;
  c->path_len = 0;
  c->target_len = 0;
  return c;
}

/* Birinchi yo'l: user-space satridan */
static __always_inline void op_path(struct file_op_ctx *c,
                                    unsigned long user_ptr) {
  if (!user_ptr)
    return;
  long n = bpf_probe_read_user_str(c->buf, EV_PATH_MAX, (const void *)user_ptr);
  c->path_len = n > 0 ? (__u32)n : 0;
}

/* Ikkinchi yo'l: user-space satridan (birinchi yo'l'dan keyin chaqiriladi) */
static __always_inline void op_target(struct file_op_ctx *c,
                                      unsigned long user_ptr) {
  if (!user_ptr)
    return;
  __u32 off = c->path_len;
  if (off > EV_PATH_MAX)
    off = EV_PATH_MAX;
  long n = bpf_probe_read_user_str(c->buf + off, EV_PATH_MAX,
                                   (const void *)user_ptr);
  c->target_len = n > 0 ? (__u32)n : 0;
}

/* Dentry zanjirini yurish holati */
struct walk_state {
  struct dentry *dentry;
  struct mount *mnt;
  __u32 pos; /* ps->b ichida yo'l boshlanadigan joy (o'ngdan chapga yoziladi) */
};

/* bpf_loop callback: bitta dentry (yo'lning bitta komponenti). 0 = davom, 1 =
 * to'xta */
static long walk_step(__u32 idx, void *data) {
  struct walk_state *w = data;

  __u32 zero = 0;
  struct fd_path_scratch *ps = bpf_map_lookup_elem(&fd_path_scratch, &zero);
  if (!ps)
    return 1;

  struct dentry *dentry = w->dentry;
  struct dentry *parent = BPF_CORE_READ(dentry, d_parent);
  if (dentry == parent) {
    /* fayl tizimining ildizi: mount nuqtasi bo'ylab yuqoriga ko'tarilamiz */
    struct mount *mnt = w->mnt;
    struct mount *mparent = BPF_CORE_READ(mnt, mnt_parent);
    if (!mnt || mnt == mparent)
      return 1;
    w->dentry = BPF_CORE_READ(mnt, mnt_mountpoint);
    w->mnt = mparent;
    return 0;
  }

  __u32 len = BPF_CORE_READ(dentry, d_name.len);
  const unsigned char *nm = BPF_CORE_READ(dentry, d_name.name);
  if (len > 255)
    len = 255;

  __u32 pos = w->pos & PBUF_MASK;
  if (pos < len + 1)
    return 1;

  /* barrier_var: clang `& PBUF_MASK` ni "keraksiz" deb o'chirib yubormasligi
     uchun (verifier ofsetning 0..511 ekanini faqat shu maskadan biladi) */
  pos -= len;
  barrier_var(pos);
  bpf_probe_read_kernel(&ps->b[pos & PBUF_MASK], len, nm);
  pos -= 1;
  barrier_var(pos);
  ps->b[pos & PBUF_MASK] = '/';

  w->pos = pos;
  w->dentry = parent;
  return 0;
}

/*
 * fd ni kernel'dan yo'lga aylantiradi: task->files->fdt->fd[fd] -> struct file.
 *   Qaytaradi: > 0 — dst ga yozilgan yo'l uzunligi ('\0' bilan)
 *              0   — fd topilmadi yoki fayl turi mos emas (filtr)
 * dst kamida EV_PATH_MAX bayt bo'lishi kerak.
 */
static __always_inline long fd_resolve(__s32 fd, char *dst) {
  if (fd < 0)
    return 0;

  struct task_struct *task = (struct task_struct *)bpf_get_current_task();
  struct files_struct *files = BPF_CORE_READ(task, files);
  struct fdtable *fdt = BPF_CORE_READ(files, fdt);
  if (!fdt)
    return 0;
  if ((__u32)fd >= BPF_CORE_READ(fdt, max_fds))
    return 0;

  struct file **fda = BPF_CORE_READ(fdt, fd);
  struct file *f = (struct file *)0;
  if (bpf_probe_read_kernel(&f, sizeof(f), fda + fd) < 0 || !f)
    return 0;

  /* Fayl turi filtri */
  __u32 mode = BPF_CORE_READ(f, f_inode, i_mode) & FMODE_S_IFMT;
  if (mode != FMODE_S_IFREG && mode != FMODE_S_IFDIR && mode != FMODE_S_IFLNK)
    return 0;

  struct dentry *dentry = BPF_CORE_READ(f, f_path.dentry);
  struct vfsmount *vfs = BPF_CORE_READ(f, f_path.mnt);

  /* Anonim inode'lar (eventfd, epoll, timerfd ...) S_IFREG ko'rinishida
     bo'ladi. Ularning dentry'si o'zining ota'si va nomi "[...]" bilan
     boshlanadi. */
  if (mode == FMODE_S_IFREG && dentry == BPF_CORE_READ(dentry, d_parent)) {
    const unsigned char *nm = BPF_CORE_READ(dentry, d_name.name);
    unsigned char c0 = 0;
    bpf_probe_read_kernel(&c0, sizeof(c0), nm);
    if (c0 == '[')
      return 0;
  }

  __u32 zero = 0;
  struct fd_path_scratch *ps = bpf_map_lookup_elem(&fd_path_scratch, &zero);
  if (!ps)
    return 0;

  /* struct mount ichidagi `mnt` (vfsmount) dan struct mount ga qaytish */
  struct walk_state w = {
      .dentry = dentry,
      .mnt = (struct mount *)((char *)vfs -
                              bpf_core_field_offset(struct mount, mnt)),
      .pos = PBUF_MASK,
  };
  ps->b[PBUF_MASK] = '\0';

  /* bpf_loop: tsikl tanasi verifier'ga bir marta tekshiriladi (unroll
   * qilinmaydi) */
  bpf_loop(PATH_DEPTH, walk_step, &w, 0);

  __u32 pos = w.pos & PBUF_MASK;
  if (pos == PBUF_MASK) { /* ildiz papkaning o'zi */
    pos -= 1;
    ps->b[pos & PBUF_MASK] = '/';
  }

  return bpf_probe_read_kernel_str(dst, EV_PATH_MAX, &ps->b[pos & PBUF_MASK]);
}

/* Joriy tid ning to'liq bo'lmagan yozuvini o'chiradi (hook eventsiz tugaydi) */
static __always_inline void op_drop(void) {
  __u32 tid = (__u32)bpf_get_current_pid_tgid();
  bpf_map_delete_elem(&inflight_ops, &tid);
}

/* fd ni yozadi va birinchi yo'lni kernel'dan oladi.
   false — fayl turi mos emas: hook eventsiz tugashi kerak. */
static __always_inline bool op_fd_path(struct file_op_ctx *c,
                                       unsigned long fd) {
  c->fd = (__s32)fd;
  long n = fd_resolve(c->fd, c->buf);
  if (n <= 0)
    return false;
  c->path_len = (__u32)n;
  return true;
}

/* Ikkinchi yo'lni fd bo'yicha oladi (birinchi yo'l'dan keyin). Mos kelmasa —
 * bo'sh qoladi. */
static __always_inline void op_target_fd(struct file_op_ctx *c,
                                         unsigned long fd) {
  __u32 off = c->path_len;
  if (off > EV_PATH_MAX)
    off = EV_PATH_MAX;
  long n = fd_resolve((__s32)fd, c->buf + off);
  c->target_len = n > 0 ? (__u32)n : 0;
}

static __always_inline void op_save(struct file_op_ctx *c) {
  __u32 tid = (__u32)bpf_get_current_pid_tgid();
  bpf_map_update_elem(&inflight_ops, &tid, c, BPF_ANY);
}

static __always_inline void op_emit(FileTracepoint op, long ret) {
  __u32 tid = (__u32)bpf_get_current_pid_tgid();

  struct file_op_ctx *c = bpf_map_lookup_elem(&inflight_ops, &tid);
  if (!c)
    return;

  /* Boshqa syscall'ning eskirgan yozuvi (masalan, exit'ga yetmagan) bo'lsa —
   * tashlaymiz */
  if (c->op != op) {
    bpf_map_delete_elem(&inflight_ops, &tid);
    return;
  }

  /* Verifier uchun yuqori chegaralar */
  __u32 plen = c->path_len;
  __u32 tlen = c->target_len;
  if (plen > EV_PATH_MAX)
    plen = EV_PATH_MAX;
  if (tlen > EV_PATH_MAX)
    tlen = EV_PATH_MAX;
  __u32 total = plen + tlen;

  FILE_IO *evt;
  if (total == 0) {
    evt = bpf_ringbuf_reserve(&events, sizeof(FILE_IO), 0);
    if (!evt)
      goto out;
  } else if (total <= 64) {
    evt = bpf_ringbuf_reserve(&events, sizeof(FILE_IO) + 64, 0);
    if (!evt)
      goto out;
    bpf_probe_read_kernel(evt->paths, total, c->buf);
  } else if (total <= 128) {
    evt = bpf_ringbuf_reserve(&events, sizeof(FILE_IO) + 128, 0);
    if (!evt)
      goto out;
    bpf_probe_read_kernel(evt->paths, total, c->buf);
  } else if (total <= 256) {
    evt = bpf_ringbuf_reserve(&events, sizeof(FILE_IO) + 256, 0);
    if (!evt)
      goto out;
    bpf_probe_read_kernel(evt->paths, total, c->buf);
  } else if (total <= 512) {
    evt = bpf_ringbuf_reserve(&events, sizeof(FILE_IO) + 512, 0);
    if (!evt)
      goto out;
    bpf_probe_read_kernel(evt->paths, total, c->buf);
  } else if (total <= 1024) {
    evt = bpf_ringbuf_reserve(&events, sizeof(FILE_IO) + 1024, 0);
    if (!evt)
      goto out;
    bpf_probe_read_kernel(evt->paths, total, c->buf);
  } else {
    evt = bpf_ringbuf_reserve(&events, sizeof(FILE_IO) + 2 * EV_PATH_MAX, 0);
    if (!evt)
      goto out;
    bpf_probe_read_kernel(evt->paths, total, c->buf);
  }

  fill_hdr(&evt->hdr, EVENT_FILE_IO, sizeof(FILE_IO) + total);
  fill_current_task_info(&evt->task);

  /* Ring buffer xotirasi tozalanmagan: hamma maydonni yozamiz */
  evt->op = c->op;
  evt->ret = ret;
  evt->fd = c->fd;
  evt->flags = c->flags;
  evt->mode = c->mode;
  evt->uid = c->uid;
  evt->gid = c->gid;
  evt->offset = c->offset;
  evt->length = c->length;
  evt->path_len = plen;
  evt->target_path_len = tlen;

  bpf_ringbuf_submit(evt, 0);
out:
  bpf_map_delete_elem(&inflight_ops, &tid);
}

/*
 * FILE_OP(nom, OP, ...) — sys_enter_<nom> va sys_exit_<nom> hook'larini hosil
 * qiladi.
 * `...` — enter'da bajariladigan buyruqlar; ularda `c` (file_op_ctx*) va `ctx`
 * bor.
 */
#define FILE_OP(NAME, OP, ...)                                                 \
  SEC("tp/syscalls/sys_enter_" #NAME)                                          \
  int handle_##NAME##_enter(struct trace_event_raw_sys_enter *ctx) {           \
    struct file_op_ctx *c = op_begin(OP);                                      \
    if (!c)                                                                    \
      return 0;                                                                \
    __VA_ARGS__                                                                \
    op_save(c);                                                                \
    return 0;                                                                  \
  }                                                                            \
  SEC("tp/syscalls/sys_exit_" #NAME)                                           \
  int handle_##NAME##_exit(struct trace_event_raw_sys_exit *ctx) {             \
    op_emit(OP, ctx->ret);                                                     \
    return 0;                                                                  \
  }

/* stdin/stdout/stderr shovqinini tashlab ketish (read/write oilasi uchun) */
#define SKIP_STD_FD(v)                                                         \
  if ((__s32)(v) <= 2) {                                                       \
    op_drop();                                                                 \
    return 0;                                                                  \
  }

/* ===========================================================================
 * CREATE — fayl / papka / havola yaratish
 * ========================================================================= */
/* open(const char *filename, int flags, umode_t mode) */
FILE_OP(open, SYS_EXIT_OPEN, op_path(c, ctx->args[0]);
        c->flags = (__u32)ctx->args[1]; c->mode = (__u32)ctx->args[2];)
/* openat(int dfd, const char *filename, int flags, umode_t mode) */
FILE_OP(openat, SYS_EXIT_OPENAT, c->fd = (__s32)ctx->args[0];
        op_path(c, ctx->args[1]); c->flags = (__u32)ctx->args[2];
        c->mode = (__u32)ctx->args[3];)
/* openat2(int dfd, const char *filename, struct open_how *how, size_t usize) */
FILE_OP(
    openat2, SYS_EXIT_OPENAT2, c->fd = (__s32)ctx->args[0];
    op_path(c, ctx->args[1]); struct open_how how = {};
    if (bpf_probe_read_user(&how, sizeof(how), (const void *)ctx->args[2]) ==
        0) {
      c->flags = (__u32)how.flags;
      c->mode = (__u32)how.mode;
    })

/* creat(const char *pathname, umode_t mode) */
FILE_OP(creat, SYS_EXIT_CREAT, op_path(c, ctx->args[0]);
        c->mode = (__u32)ctx->args[1]; c->flags = 0x241;
        /* O_WRONLY | O_CREAT | O_TRUNC */)
/* mknod(const char *filename, umode_t mode, unsigned dev) */
FILE_OP(mknod, SYS_EXIT_MKNOD, op_path(c, ctx->args[0]);
        c->mode = (__u32)ctx->args[1];)
/* mknodat(int dfd, const char *filename, umode_t mode, unsigned dev) */
FILE_OP(mknodat, SYS_EXIT_MKNODAT, c->fd = (__s32)ctx->args[0];
        op_path(c, ctx->args[1]); c->mode = (__u32)ctx->args[2];)
/* mkdir(const char *pathname, umode_t mode) */
FILE_OP(mkdir, SYS_EXIT_MKDIR, op_path(c, ctx->args[0]);
        c->mode = (__u32)ctx->args[1];)
/* mkdirat(int dfd, const char *pathname, umode_t mode) */
FILE_OP(mkdirat, SYS_EXIT_MKDIRAT, c->fd = (__s32)ctx->args[0];
        op_path(c, ctx->args[1]); c->mode = (__u32)ctx->args[2];)
/* link(const char *oldname, const char *newname) */
FILE_OP(link, SYS_EXIT_LINK, op_path(c, ctx->args[0]);
        op_target(c, ctx->args[1]);)
/* linkat(int olddfd, const char *oldname, int newdfd, const char *newname, int
 * flags) */
FILE_OP(linkat, SYS_EXIT_LINKAT, c->fd = (__s32)ctx->args[0];
        op_path(c, ctx->args[1]); op_target(c, ctx->args[3]);
        c->flags = (__u32)ctx->args[4];)
/* symlink(const char *oldname, const char *newname) */
FILE_OP(symlink, SYS_EXIT_SYMLINK, op_path(c, ctx->args[0]);
        op_target(c, ctx->args[1]);)
/* symlinkat(const char *oldname, int newdfd, const char *newname) */
FILE_OP(symlinkat, SYS_EXIT_SYMLINKAT, c->fd = (__s32)ctx->args[1];
        op_path(c, ctx->args[0]); op_target(c, ctx->args[2]);)

/* ===========================================================================
 * READ — fayldan o'qish (length: bayt soni; readv/preadv'da iovec soni)
 * ========================================================================= */
/* read(unsigned int fd, char *buf, size_t count) */
FILE_OP(
    read, SYS_EXIT_READ,
    SKIP_STD_FD(ctx->args[0]) if (!op_fd_path(c, ctx->args[0])) {
      op_drop();
      return 0;
    } c->length = (__u64)ctx->args[2];)
/* pread64(unsigned int fd, char *buf, size_t count, loff_t pos) */
FILE_OP(
    pread64, SYS_EXIT_PREAD64,
    SKIP_STD_FD(ctx->args[0]) if (!op_fd_path(c, ctx->args[0])) {
      op_drop();
      return 0;
    } c->length = (__u64)ctx->args[2];
    c->offset = (__u64)ctx->args[3];)
/* readv(unsigned long fd, const struct iovec *vec, unsigned long vlen) */
FILE_OP(
    readv, SYS_EXIT_READV,
    SKIP_STD_FD(ctx->args[0]) if (!op_fd_path(c, ctx->args[0])) {
      op_drop();
      return 0;
    } c->length = (__u64)ctx->args[2];)
/* preadv(unsigned long fd, const struct iovec *vec, unsigned long vlen,
 * unsigned long pos_l, unsigned long pos_h) */
FILE_OP(
    preadv, SYS_EXIT_PREADV,
    SKIP_STD_FD(ctx->args[0]) if (!op_fd_path(c, ctx->args[0])) {
      op_drop();
      return 0;
    } c->length = (__u64)ctx->args[2];
    c->offset = (__u64)ctx->args[3];)
/* preadv2(unsigned long fd, const struct iovec *vec, unsigned long vlen,
 * unsigned long pos_l, unsigned long pos_h, rwf_t flags) */
FILE_OP(
    preadv2, SYS_EXIT_PREADV2,
    SKIP_STD_FD(ctx->args[0]) if (!op_fd_path(c, ctx->args[0])) {
      op_drop();
      return 0;
    } c->length = (__u64)ctx->args[2];
    c->offset = (__u64)ctx->args[3]; c->flags = (__u32)ctx->args[5];)

/* ===========================================================================
 * UPDATE — faylga yozish va nusxalash
 * ========================================================================= */
/* write(unsigned int fd, const char *buf, size_t count) */
FILE_OP(
    write, SYS_EXIT_WRITE,
    SKIP_STD_FD(ctx->args[0]) if (!op_fd_path(c, ctx->args[0])) {
      op_drop();
      return 0;
    } c->length = (__u64)ctx->args[2];)
/* pwrite64(unsigned int fd, const char *buf, size_t count, loff_t pos) */
FILE_OP(
    pwrite64, SYS_EXIT_PWRITE64,
    SKIP_STD_FD(ctx->args[0]) if (!op_fd_path(c, ctx->args[0])) {
      op_drop();
      return 0;
    } c->length = (__u64)ctx->args[2];
    c->offset = (__u64)ctx->args[3];)
/* writev(unsigned long fd, const struct iovec *vec, unsigned long vlen) */
FILE_OP(
    writev, SYS_EXIT_WRITEV,
    SKIP_STD_FD(ctx->args[0]) if (!op_fd_path(c, ctx->args[0])) {
      op_drop();
      return 0;
    } c->length = (__u64)ctx->args[2];)
/* pwritev(unsigned long fd, const struct iovec *vec, unsigned long vlen,
 * unsigned long pos_l, unsigned long pos_h) */
FILE_OP(
    pwritev, SYS_EXIT_PWRITEV,
    SKIP_STD_FD(ctx->args[0]) if (!op_fd_path(c, ctx->args[0])) {
      op_drop();
      return 0;
    } c->length = (__u64)ctx->args[2];
    c->offset = (__u64)ctx->args[3];)
/* pwritev2(unsigned long fd, const struct iovec *vec, unsigned long vlen,
 * unsigned long pos_l, unsigned long pos_h, rwf_t flags) */
FILE_OP(
    pwritev2, SYS_EXIT_PWRITEV2,
    SKIP_STD_FD(ctx->args[0]) if (!op_fd_path(c, ctx->args[0])) {
      op_drop();
      return 0;
    } c->length = (__u64)ctx->args[2];
    c->offset = (__u64)ctx->args[3]; c->flags = (__u32)ctx->args[5];)
/* sendfile64(int out_fd, int in_fd, loff_t *offset, size_t count) */
FILE_OP(
    sendfile64, SYS_EXIT_SENDFILE64,
    if (!op_fd_path(c, ctx->args[0])) {
      op_drop();
      return 0;
    } op_target_fd(c, ctx->args[1]);
    c->length = (__u64)ctx->args[3];)
/* splice(int fd_in, loff_t *off_in, int fd_out, loff_t *off_out, size_t len,
 * unsigned int flags) */
FILE_OP(
    splice, SYS_EXIT_SPLICE,
    if (!op_fd_path(c, ctx->args[2])) {
      op_drop();
      return 0;
    } op_target_fd(c, ctx->args[0]);
    c->length = (__u64)ctx->args[4]; c->flags = (__u32)ctx->args[5];)
/* copy_file_range(int fd_in, loff_t *off_in, int fd_out, loff_t *off_out,
 * size_t len, unsigned int flags) */
FILE_OP(
    copy_file_range, SYS_EXIT_COPY_FILE_RANGE,
    if (!op_fd_path(c, ctx->args[2])) {
      op_drop();
      return 0;
    } op_target_fd(c, ctx->args[0]);
    c->length = (__u64)ctx->args[4]; c->flags = (__u32)ctx->args[5];)

/* ===========================================================================
 * UPDATE — fayl o'lchamini o'zgartirish
 * ========================================================================= */
/* truncate(const char *path, long length) */
FILE_OP(truncate, SYS_EXIT_TRUNCATE, op_path(c, ctx->args[0]);
        c->length = (__u64)ctx->args[1];)
/* ftruncate(unsigned int fd, off_t length) */
FILE_OP(
    ftruncate, SYS_EXIT_FTRUNCATE, if (!op_fd_path(c, ctx->args[0])) {
      op_drop();
      return 0;
    } c->length = (__u64)ctx->args[1];)
/* fallocate(int fd, int mode, loff_t offset, loff_t len) */
FILE_OP(
    fallocate, SYS_EXIT_FALLOCATE,
    if (!op_fd_path(c, ctx->args[0])) {
      op_drop();
      return 0;
    } c->mode = (__u32)ctx->args[1];
    c->offset = (__u64)ctx->args[2]; c->length = (__u64)ctx->args[3];)

/* ===========================================================================
 * UPDATE — nomini o'zgartirish
 * ========================================================================= */
/* rename(const char *oldname, const char *newname) */
FILE_OP(rename, SYS_EXIT_RENAME, op_path(c, ctx->args[0]);
        op_target(c, ctx->args[1]);)
/* renameat(int olddfd, const char *oldname, int newdfd, const char *newname) */
FILE_OP(renameat, SYS_EXIT_RENAMEAT, c->fd = (__s32)ctx->args[0];
        op_path(c, ctx->args[1]); op_target(c, ctx->args[3]);)
/* renameat2(int olddfd, const char *oldname, int newdfd, const char *newname,
 * unsigned int flags) */
FILE_OP(renameat2, SYS_EXIT_RENAMEAT2, c->fd = (__s32)ctx->args[0];
        op_path(c, ctx->args[1]); op_target(c, ctx->args[3]);
        c->flags = (__u32)ctx->args[4];)

/* ===========================================================================
 * UPDATE — ruxsat, egalik, vaqt
 * ========================================================================= */
/* chmod(const char *filename, umode_t mode) */
FILE_OP(chmod, SYS_EXIT_CHMOD, op_path(c, ctx->args[0]);
        c->mode = (__u32)ctx->args[1];)
/* fchmod(unsigned int fd, umode_t mode) */
FILE_OP(
    fchmod, SYS_EXIT_FCHMOD, if (!op_fd_path(c, ctx->args[0])) {
      op_drop();
      return 0;
    } c->mode = (__u32)ctx->args[1];)
/* fchmodat(int dfd, const char *filename, umode_t mode) */
FILE_OP(fchmodat, SYS_EXIT_FCHMODAT, c->fd = (__s32)ctx->args[0];
        op_path(c, ctx->args[1]); c->mode = (__u32)ctx->args[2];)
/* fchmodat2(int dfd, const char *filename, umode_t mode, unsigned int flags) */
FILE_OP(fchmodat2, SYS_EXIT_FCHMODAT2, c->fd = (__s32)ctx->args[0];
        op_path(c, ctx->args[1]); c->mode = (__u32)ctx->args[2];
        c->flags = (__u32)ctx->args[3];)
/* chown(const char *filename, uid_t user, gid_t group) */
FILE_OP(chown, SYS_EXIT_CHOWN, op_path(c, ctx->args[0]);
        c->uid = (__u32)ctx->args[1]; c->gid = (__u32)ctx->args[2];)
/* fchown(unsigned int fd, uid_t user, gid_t group) */
FILE_OP(
    fchown, SYS_EXIT_FCHWON,
    if (!op_fd_path(c, ctx->args[0])) {
      op_drop();
      return 0;
    } c->uid = (__u32)ctx->args[1];
    c->gid = (__u32)ctx->args[2];)
/* lchown(const char *filename, uid_t user, gid_t group) */
FILE_OP(lchown, SYS_EXIT_LCHOWN, op_path(c, ctx->args[0]);
        c->uid = (__u32)ctx->args[1]; c->gid = (__u32)ctx->args[2];)
/* fchownat(int dfd, const char *filename, uid_t user, gid_t group, int flag) */
FILE_OP(fchownat, SYS_EXIT_FCHOWNAT, c->fd = (__s32)ctx->args[0];
        op_path(c, ctx->args[1]); c->uid = (__u32)ctx->args[2];
        c->gid = (__u32)ctx->args[3]; c->flags = (__u32)ctx->args[4];)
/* utime(char *filename, struct utimbuf *times) */
FILE_OP(utime, SYS_EXIT_UTIME, op_path(c, ctx->args[0]);)
/* utimes(char *filename, struct __kernel_old_timeval *utimes) */
FILE_OP(utimes, SYS_EXIT_UTIMES, op_path(c, ctx->args[0]);)
/* futimesat(int dfd, const char *filename, struct __kernel_old_timeval *utimes)
 */
FILE_OP(futimesat, SYS_EXIT_FUTIMESAT, c->fd = (__s32)ctx->args[0];
        op_path(c, ctx->args[1]);)
/* utimensat(int dfd, const char *filename, struct __kernel_timespec *utimes,
 * int flags) */
FILE_OP(utimensat, SYS_EXIT_UTIMENSAT, c->fd = (__s32)ctx->args[0];
        op_path(c, ctx->args[1]); c->flags = (__u32)ctx->args[3];)

/* ===========================================================================
 * UPDATE — kengaytirilgan atributlar (target_path = atribut nomi)
 * ========================================================================= */
/* setxattr(const char *pathname, const char *name, const void *value, size_t
 * size, int flags) */
FILE_OP(setxattr, SYS_EXIT_SETXATTR, op_path(c, ctx->args[0]);
        op_target(c, ctx->args[1]); c->length = (__u64)ctx->args[3];
        c->flags = (__u32)ctx->args[4];)
/* lsetxattr(const char *pathname, const char *name, const void *value, size_t
 * size, int flags) */
FILE_OP(lsetxattr, SYS_EXIT_LSETXATTR, op_path(c, ctx->args[0]);
        op_target(c, ctx->args[1]); c->length = (__u64)ctx->args[3];
        c->flags = (__u32)ctx->args[4];)
/* fsetxattr(int fd, const char *name, const void *value, size_t size, int
 * flags) */
FILE_OP(
    fsetxattr, SYS_EXIT_FSETXATTR,
    if (!op_fd_path(c, ctx->args[0])) {
      op_drop();
      return 0;
    } op_target(c, ctx->args[1]);
    c->length = (__u64)ctx->args[3]; c->flags = (__u32)ctx->args[4];)
/* setxattrat(int dfd, const char *pathname, unsigned int at_flags, const char
 * *name, const struct xattr_args *uargs, size_t usize) */
FILE_OP(setxattrat, SYS_EXIT_SETXATTRAT, c->fd = (__s32)ctx->args[0];
        op_path(c, ctx->args[1]); op_target(c, ctx->args[3]);
        c->flags = (__u32)ctx->args[2]; c->length = (__u64)ctx->args[5];)
/* removexattr(const char *pathname, const char *name) */
FILE_OP(removexattr, SYS_EXIT_REMOVEXATTR, op_path(c, ctx->args[0]);
        op_target(c, ctx->args[1]);)
/* lremovexattr(const char *pathname, const char *name) */
FILE_OP(lremovexattr, SYS_EXIT_LREMOVEXATTR, op_path(c, ctx->args[0]);
        op_target(c, ctx->args[1]);)
/* fremovexattr(int fd, const char *name) */
FILE_OP(
    fremovexattr, SYS_EXIT_FREMOVEXATTR, if (!op_fd_path(c, ctx->args[0])) {
      op_drop();
      return 0;
    } op_target(c, ctx->args[1]);)
/* removexattrat(int dfd, const char *pathname, unsigned int at_flags, const
 * char *name) */
FILE_OP(removexattrat, SYS_EXIT_REMOVEXATTRAT, c->fd = (__s32)ctx->args[0];
        op_path(c, ctx->args[1]); op_target(c, ctx->args[3]);
        c->flags = (__u32)ctx->args[2];)

/* ===========================================================================
 * DELETE — o'chirish
 * ========================================================================= */
/* unlink(const char *pathname) */
FILE_OP(unlink, SYS_EXIT_UNLINK, op_path(c, ctx->args[0]);)
/* unlinkat(int dfd, const char *pathname, int flag) */
FILE_OP(unlinkat, SYS_EXIT_UNLINKAT, c->fd = (__s32)ctx->args[0];
        op_path(c, ctx->args[1]); c->flags = (__u32)ctx->args[2];)
/* rmdir(const char *pathname) */
FILE_OP(rmdir, SYS_EXIT_RMDIR, op_path(c, ctx->args[0]);)

/* ===========================================================================
 * close — yo'l kernel'dan close'dan OLDIN (enter'da) olinadi
 * ========================================================================= */

/* close(unsigned int fd) */
FILE_OP(
    close, SYS_EXIT_CLOSE, if (!op_fd_path(c, ctx->args[0])) {
      op_drop();
      return 0;
    })
