/*
 * handlers.h — har bir event turi uchun handler funksiyalar.
 *
 * Dispatcher event o'lchamini tekshirib bo'lgandan keyin chaqiradi,
 * shuning uchun handler ichida `data` ni bemalol kerakli struct'ga
 * aylantirish (cast) mumkin.
 *
 * Hozircha handlerlar eventni ekranga chiqaradi. Keyinchalik shu yerda
 * Windows tracer'dagi kabi to'liq ma'lumot yig'iladi (MD5, command line...).
 */
#ifndef HANDLERS_H
#define HANDLERS_H

#include "events.h"

typedef void (*event_handler_fn)(const void *data);

/* process.c */
void on_proc_exec(const void *data);
void on_proc_exit(const void *data);

/* thread.c */
void on_thread_start(const void *data);
void on_thread_exit(const void *data);

/* file.c */
void on_file_open(const void *data);
void on_file_io(const void *data);

/* print.c — barcha handlerlar uchun umumiy chiqarish */
void print_event_prefix(const char *name, const struct event_hdr *hdr,
                        const struct task_info *task);
void print_path(const struct path_event *e);

#endif /* HANDLERS_H */
