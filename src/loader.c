/*
 * loader.c — eBPF modullarni yuklash.
 *
 * Har bir modul uchun qadamlar:
 *   1) open   — .bpf.o faylni o'qish
 *   2) load   — kernelga yuklash (kernel "verifier" kodni tekshiradi)
 *   3) attach — dasturlarni tracepoint'larga ulash
 *   4) ring buffer: faqat BIRINCHI modul `events` map'ini yaratadi; keyingilar
 *      uni qayta ishlatadi (load'dan oldin bpf_map__reuse_fd), shunda hamma
 *      modul bitta ring buffer'ga yozadi va user-space uni bir marta o'qiydi
 */
#include "loader.h"
#include "events.h" /* struct tracer_config */

#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <unistd.h>
#include <fcntl.h>

/*
 * Yuklanadigan modullar ro'yxati. Yangi bpf/xxx.bpf.c qo'shsangiz,
 * uni shu yerga ham, CMakeLists.txt dagi BPF_MODULES ga ham yozing.
 */
static const char *const MODULES[] = {
    "process.bpf.o",
    "thread.bpf.o",
    "file.bpf.o",
};
#define MODULE_COUNT (sizeof(MODULES) / sizeof(MODULES[0]))

/* .bpf.o fayllar dastur (exe) bilan bitta papkada turadi. O'sha papkani topamiz. */
static int get_exe_dir(char *buf, size_t size)
{
    ssize_t len = readlink("/proc/self/exe", buf, size - 1);
    if (len <= 0) {
        perror("readlink /proc/self/exe");
        return -1;
    }
    buf[len] = '\0';

    char *last_slash = strrchr(buf, '/');
    if (!last_slash)
        return -1;
    *last_slash = '\0';
    return 0;
}

/*
 * Kernelning trace buferini (dbg() / bpf_printk loglari) tozalaydi.
 * Shunda trace_pipe da oldingi ishga tushirishdan qolgan eski loglar chiqmaydi.
 * Bu `sudo sh -c ': > /sys/kernel/tracing/trace'` bilan bir xil:
 * `trace` faylini O_TRUNC bilan ochish buferni bo'shatadi.
 */
static void clear_trace_buffer(void)
{
    /* tracefs odatda shu yerda; eski tizimlarda debugfs ichida bo'ladi */
    static const char *const paths[] = {
        "/sys/kernel/tracing/trace",
        "/sys/kernel/debug/tracing/trace",
    };

    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        int fd = open(paths[i], O_WRONLY | O_TRUNC);
        if (fd >= 0) {
            close(fd);
            printf("[ok] eski trace loglari tozalandi\n");
            return;
        }
    }
    fprintf(stderr, "[ogohlantirish] trace buferini tozalab bo'lmadi (root kerak?)\n");
}

/* Bitta modulni yuklab, ulab, umumiy ring buffer'ga bog'laydi */
static int load_module(struct tracer *t, const char *dir, const char *name,
                       ring_buffer_sample_fn on_event, __u32 target_pid)
{
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/%s", dir, name);

    /* 1) open */
    struct bpf_object *obj = bpf_object__open_file(path, NULL);
    if (!obj) {
        fprintf(stderr, "[xato] %s ni ochib bo'lmadi\n", path);
        return -1;
    }
    t->objs[t->obj_count++] = obj; /* tracer_close() keyin yopishi uchun */

    /* 1.5) umumiy ring buffer: birinchi modul `events` ni o'zi yaratadi,
           keyingilar shu map'ni (fd orqali) qayta ishlatadi. Bu load'dan
           OLDIN qilinadi; map turi va hajmi mos bo'lishi shart (common.bpf.h). */
    struct bpf_map *map = bpf_object__find_map_by_name(obj, "events");
    if (!map) {
        fprintf(stderr, "[xato] %s ichida 'events' map yo'q\n", name);
        return -1;
    }
    if (t->events_fd >= 0 && bpf_map__reuse_fd(map, t->events_fd) < 0) {
        fprintf(stderr, "[xato] %s: umumiy 'events' ring buffer'ga ulab bo'lmadi\n", name);
        return -1;
    }

    /* 2) load */
    if (bpf_object__load(obj) != 0) {
        fprintf(stderr, "[xato] %s ni kernelga yuklab bo'lmadi (root kerak?)\n", name);
        return -1;
    }

    /* 2.5) sozlamalarni `cfg_map` map'ga yozamiz (attach'dan OLDIN, toki
           birinchi event kelganda eBPF to'g'ri target_pid ni ko'rsin) */
    struct bpf_map *cfg_map = bpf_object__find_map_by_name(obj, "cfg_map");
    if (cfg_map) {
        __u32 key = 0;
        struct tracer_config cfg = { .target_pid = target_pid };
        if (bpf_map__update_elem(cfg_map, &key, sizeof(key), &cfg, sizeof(cfg), BPF_ANY) != 0) {
            fprintf(stderr, "[xato] %s: cfg_map ga yozib bo'lmadi\n", name);
            return -1;
        }
    }

    /* 3) attach — moduldagi har bir SEC(...) dasturini ulaymiz.
       Ba'zi tracepoint'lar hamma kernelda yo'q (masalan fchmodat2 faqat 6.6+,
       open/creat arm64'da yo'q). Bunday hook'ni o'tkazib yuborib, davom etamiz;
       faqat birontasi ham ulanmasa — xato. */
    struct bpf_program *prog;
    int attached = 0, skipped = 0;
    bpf_object__for_each_program(prog, obj) {
        if (!bpf_program__attach(prog)) {
            fprintf(stderr, "[ogohlantirish] %s: '%s' ulanmadi (bu kernelda yo'q?), o'tkazib yuborildi\n",
                    name, bpf_program__section_name(prog));
            skipped++;
            continue;
        }
        attached++;
        /* Eslatma: bpf_link'ni saqlamaymiz — obyekt yopilganda avtomatik uziladi */
    }
    if (attached == 0) {
        fprintf(stderr, "[xato] %s: birorta ham dastur ulanmadi\n", name);
        return -1;
    }

    /* 4) ring buffer: o'quvchi faqat birinchi modulda yaratiladi */
    if (t->events_fd < 0) {
        int fd = bpf_map__fd(map);
        t->rb = ring_buffer__new(fd, on_event, NULL, NULL);
        if (!t->rb) {
            fprintf(stderr, "[xato] ring buffer yaratib bo'lmadi\n");
            return -1;
        }
        t->events_fd = fd;
    }

    printf("[ok] %s yuklandi (%d ta hook ulandi, %d ta o'tkazib yuborildi)\n",
           name, attached, skipped);
    return 0;
}

int tracer_open(struct tracer *t, ring_buffer_sample_fn on_event, __u32 target_pid)
{
    memset(t, 0, sizeof(*t));
    t->events_fd = -1;

    /* Yangi hook'lar ulanishidan OLDIN eski loglarni o'chiramiz */
    clear_trace_buffer();

    char dir[PATH_MAX];
    if (get_exe_dir(dir, sizeof(dir)) != 0)
        return -1;

    for (size_t i = 0; i < MODULE_COUNT; i++) {
        if (load_module(t, dir, MODULES[i], on_event, target_pid) != 0) {
            tracer_close(t);
            return -1;
        }
    }
    return 0;
}

int tracer_poll(struct tracer *t, int timeout_ms)
{
    return ring_buffer__poll(t->rb, timeout_ms);
}

void tracer_close(struct tracer *t)
{
    ring_buffer__free(t->rb); /* NULL bo'lsa ham xavfsiz */
    for (int i = 0; i < t->obj_count; i++)
        bpf_object__close(t->objs[i]);
    memset(t, 0, sizeof(*t));
}
