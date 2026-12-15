/*
 * dispatcher.h — ring buffer'dan kelgan eventni kerakli handlerga yo'naltirish.
 */
#ifndef DISPATCHER_H
#define DISPATCHER_H

#include <stddef.h>

/* libbpf har bir yangi event uchun shu funksiyani chaqiradi */
int dispatch_event(void *ctx, void *data, size_t size);

#endif /* DISPATCHER_H */
