/*
 * file.c — EVENT_FILE_OPEN handleri.
 */
#include "handlers.h"

#include <stdio.h>

void on_file_open(const void *data)
{
    const struct path_event *e = data;

    print_event_prefix("FILE_OPEN", &e->hdr, &e->task);
    print_path(e);
}
