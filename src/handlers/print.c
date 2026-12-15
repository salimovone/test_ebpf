/*
 * print.c — eventlarni bir xil ko'rinishda ekranga chiqarish.
 *
 * Natija shunday ko'rinadi:
 *   12345.678901 EXEC         pid=1234   tid=1234   ppid=1000   bash          /usr/bin/ls
 */
#include "handlers.h"

#include <stdio.h>

void print_event_prefix(const char *name, const struct event_hdr *hdr,
                        const struct task_info *task)
{
    unsigned long long sec  = hdr->ts_ns / 1000000000ULL;
    unsigned long long usec = (hdr->ts_ns % 1000000000ULL) / 1000ULL;

    printf("%llu.%06llu %-12s pid=%-6u tid=%-6u ppid=%-6u %-16.16s ",
           sec, usec, name, task->pid, task->tid, task->ppid, task->comm);
}

/*
 * path_event ichidagi yo'lni xavfsiz chiqaradi.
 *
 * Satr endi o'zgaruvchan uzunlikda, shuning uchun unga ko'r-ko'rona
 * ishonmaymiz: path_len haqiqatan event ichiga sig'ishini tekshiramiz va
 * "%.*s" bilan ko'pi bilan path_len bayt chiqaramiz ('\0' bo'lmasa ham
 * xotiradan tashqariga chiqib ketmaymiz).
 */
void print_path(const struct path_event *e)
{
    if (sizeof(*e) + e->path_len > e->hdr.size) {
        printf("<buzilgan event>\n");
        return;
    }
    printf("%.*s\n", (int)e->path_len, e->path);
}
