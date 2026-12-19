/*
 * thread.c — EVENT_THREAD handleri (thread boshlandi / tugadi).
 */
#include "handlers.h"

#include <stdio.h>

void on_thread(const void *data)
{
    const struct thread_event *e = data;

    if (e->action == LIFECYCLE_START) {
        print_event_prefix("THREAD_START", &e->hdr, &e->task);
        printf("\n");
    } else {
        print_event_prefix("THREAD_STOP", &e->hdr, &e->task);
        printf("code=%d\n", e->exit_code);
    }
}
