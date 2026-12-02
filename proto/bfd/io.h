/*
 *	BIRD -- I/O and event loop
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

#ifndef _BIRD_BFD_IO_H_
#define _BIRD_BFD_IO_H_

#include "nest/bird.h"
#include "lib/lists.h"
#include "lib/resource.h"
#include "lib/event.h"
#include "lib/timer.h"
#include "lib/socket.h"


void ev2_schedule(event *e);

void sk_start(sock *s);
void sk_stop(sock *s);

struct birdloop *birdloop_new(void);
void birdloop_start(struct birdloop *loop);
void birdloop_stop(struct birdloop *loop);
bool birdloop_join(struct birdloop *loop, pool *p, void (*hook)(void *), void *data);
void birdloop_free(struct birdloop *loop);
void birdloop_set_work(struct birdloop *loop, void (*init)(void *), bool (*work)(void *),
		       void (*cleanup)(void *), void *data);
void birdloop_wake(struct birdloop *loop);


#endif /* _BIRD_BFD_IO_H_ */
