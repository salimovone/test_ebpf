/*
 * thread.c — EVENT_THREAD_START va EVENT_THREAD_EXIT handlerlari.
 */
#include "handlers.h"

#include <stdio.h>

void on_thread_start(const void *data)
{
    const struct task_event *e = data;

    print_event_prefix("THREAD_START", &e->hdr, &e->task);
    printf("\n");
}

void on_thread_exit(const void *data)
{
    const struct task_event *e = data;

    print_event_prefix("THREAD_EXIT", &e->hdr, &e->task);
    printf("code=%d\n", e->exit_code);
}
