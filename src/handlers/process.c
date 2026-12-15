/*
 * process.c — EVENT_PROC_EXEC va EVENT_PROC_EXIT handlerlari.
 */
#include "handlers.h"

#include <stdio.h>

void on_proc_exec(const void *data)
{
    const struct path_event *e = data;

    print_event_prefix("EXEC", &e->hdr, &e->task);
    print_path(e);
}

void on_proc_exit(const void *data)
{
    const struct task_event *e = data;

    print_event_prefix("EXIT", &e->hdr, &e->task);
    printf("code=%d\n", e->exit_code);
}
