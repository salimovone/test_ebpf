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
void on_process(const void *data);

/* thread.c */
void on_thread(const void *data);

/* file.c */
void on_file_open(const void *data);
void on_file_io(const void *data);

/* print.c — barcha handlerlar uchun umumiy chiqarish */
void print_event_prefix(const char *name, const struct event_hdr *hdr,
                        const struct task_info *task);

#endif /* HANDLERS_H */
