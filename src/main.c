/*
 * main.c — dasturning kirish nuqtasi.
 *
 * Bu yerda faqat umumiy oqim turadi:
 *   1) Ctrl+C ni ushlashni sozlash
 *   2) eBPF modullarni yuklash          (loader.c)
 *   3) eventlarni kutish va o'qish      (loader.c -> dispatcher.c -> handlers/)
 *   4) chiqishda hammasini tozalash
 *
 * Ishga tushirish (root huquqi kerak):
 *     sudo ./build/tracer <PID>
 * PID — kuzatiladigan process. Uning o'zi va farzandlarining fayl
 * operatsiyalari trace_pipe ga yoziladi:
 *     sudo cat /sys/kernel/tracing/trace_pipe
 */
#include <stdio.h>
#include <signal.h>
#include <errno.h>
#include <unistd.h>
#include <stdlib.h>

#include "loader.h"
#include "dispatcher.h"

static volatile sig_atomic_t keep_running = 1;

static void on_signal(int sig)
{
    (void)sig;
    keep_running = 0;
}

int main(int argc, char **argv)
{
    /* Buyruq qatoridan target PID ni olamiz: ./tracer 1234 */
    __u32 target_pid = 0;
    if (argc >= 2) {
        char *end;
        long v = strtol(argv[1], &end, 10);
        if (*end != '\0' || v <= 0) {
            fprintf(stderr, "Foydalanish: %s <PID>\n", argv[0]);
            return 1;
        }
        target_pid = (__u32)v;
        printf("Kuzatilayotgan PID: %u (va uning farzandlari)\n", target_pid);
    } else {
        fprintf(stderr, "[ogohlantirish] PID berilmadi: fayl loglari yozilmaydi. "
                        "Foydalanish: %s <PID>\n", argv[0]);
    }

    if (geteuid() != 0)
        fprintf(stderr, "[ogohlantirish] eBPF uchun root kerak: sudo bilan ishga tushiring\n");

    struct sigaction sa = { .sa_handler = on_signal };
    sigaction(SIGINT, &sa, NULL);  /* Ctrl+C */
    sigaction(SIGTERM, &sa, NULL); /* kill */

    struct tracer tracer;
    if (tracer_open(&tracer, dispatch_event, target_pid) != 0)
        return 1;

    printf("Kuzatish boshlandi. To'xtatish uchun Ctrl+C bosing.\n");

    while (keep_running) {
        /* 100 ms kutamiz: event bo'lmasa ham keep_running ni tez-tez tekshirish uchun */
        int err = tracer_poll(&tracer, 100);
        if (err == -EINTR)
            break; /* Ctrl+C bosildi */
        if (err < 0) {
            fprintf(stderr, "[xato] ring buffer o'qishda xato: %d\n", err);
            break;
        }
    }

    tracer_close(&tracer);
    printf("\nTugadi.\n");
    return 0;
}
