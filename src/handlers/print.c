/*
 * print.c — eventlarni bir xil ko'rinishda ekranga chiqarish.
 *
 * Natija shunday ko'rinadi:
 *   12345.678901 PROCESS_START pid=1234   tid=1234   ppid=1000   bash          /usr/bin/ls
 */
#include "handlers.h"

#include <stdio.h>

void print_event_prefix(const char *name, const struct event_hdr *hdr,
                        const struct task_info *task)
{
    unsigned long long sec  = hdr->ts_ns / 1000000000ULL;
    unsigned long long usec = (hdr->ts_ns % 1000000000ULL) / 1000ULL;

    printf("%llu.%06llu %-13s pid=%-6u tid=%-6u ppid=%-6u %-16.16s ",
           sec, usec, name, task->pid, task->tid, task->ppid, task->comm);
}
