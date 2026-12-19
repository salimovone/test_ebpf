/*
 * loader.h — eBPF modullarni yuklash, kernelga ulash va eventlarni o'qish.
 */
#ifndef LOADER_H
#define LOADER_H

#include <bpf/libbpf.h>

#define MAX_MODULES 16

struct tracer {
    struct bpf_object  *objs[MAX_MODULES]; /* yuklangan modullar (.bpf.o) */
    int                 obj_count;
    struct ring_buffer *rb;                /* hamma modullar uchun BITTA umumiy ring buffer */
    int                 events_fd;         /* o'sha ring buffer map'ining fd'si (-1 = hali yo'q) */
};

/* Barcha modullarni yuklaydi. Har bir event uchun `on_event` chaqiriladi.
   target_pid — faqat shu process va uning farzandlari kuzatiladi
   (hozircha faqat file.bpf.c da ishlatiladi; 0 = hech kim).
   Muvaffaqiyatli bo'lsa 0, xato bo'lsa manfiy son qaytaradi. */
int tracer_open(struct tracer *t, ring_buffer_sample_fn on_event, __u32 target_pid);

/* Yangi eventlarni kutadi (ko'pi bilan timeout_ms) va ularni qayta ishlaydi */
int tracer_poll(struct tracer *t, int timeout_ms);

/* Hammasini kerneldan uzib, xotirani bo'shatadi */
void tracer_close(struct tracer *t);

#endif /* LOADER_H */
