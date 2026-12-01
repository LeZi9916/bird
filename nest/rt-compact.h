/*
 * BIRD -- Compact BGP import tables
 *
 * Can be freely distributed and used under the terms of the GNU GPL.
 */

#ifndef _BIRD_RT_COMPACT_H_
#define _BIRD_RT_COMPACT_H_

#include "nest/route.h"

struct rt_compact_route {
  struct rta *attrs;
  struct rte_src *src;
  btime lastmod;
  u32 next;
  byte flags, pflags;
};

struct rt_compact_view {
  net network;
  net_addr address;
  rte route;
};

void rt_compact_setup(rtable *tab, struct channel *c);
void rt_compact_destroy(rtable *tab);
u32 rt_compact_prefix(rtable *tab, const net_addr *addr);
u32 rt_compact_acquire(rtable *tab, const net_addr *addr, bool *new_prefix);
void rt_compact_release(rtable *tab, u32 prefix);
u32 rt_compact_route(rtable *tab, const net_addr *addr);
u32 *rt_compact_find(rtable *tab, u32 prefix, struct rte_src *src);
struct rt_compact_route *rt_compact_entry(rtable *tab, u32 id);
u32 rt_compact_insert(rtable *tab, u32 prefix, u32 *pos, const rte *r);
void rt_compact_remove(rtable *tab, u32 prefix, u32 *pos);
void rt_compact_view(rtable *tab, u32 prefix, u32 id, struct rt_compact_view *view);
void rt_compact_iter_start(rtable *tab, struct rt_compact_iter *it);
void rt_compact_iter_stop(struct rt_compact_iter *it);
bool rt_compact_next(rtable *tab, struct rt_compact_iter *it, u32 *prefix, u32 *id);
void rt_compact_refresh(rtable *tab);
void rt_compact_prune(rtable *tab, bool all);
size_t rt_compact_size(rtable *tab);

#endif
