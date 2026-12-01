/*
 * BIRD -- Paged route indexes
 *
 * Can be freely distributed and used under the terms of the GNU GPL.
 */

#ifndef _BIRD_RT_INDEX_H_
#define _BIRD_RT_INDEX_H_

#include "lib/bitmap.h"

#define RT_PAGE_BITS 7
#define RT_PAGE_SLOTS (1U << RT_PAGE_BITS)

struct rt_page {
  u32 count, free;
  u64 data[];
};

struct rt_pages {
  pool *pool;
  struct rt_page **pages;
  struct hmap full;
  uint size, used, stride, hint;
};

void rt_pages_init(struct rt_pages *s, pool *p, uint stride);
u32 rt_pages_alloc(struct rt_pages *s);
void rt_pages_release(struct rt_pages *s, u32 id);
static inline void *
rt_pages_get(const struct rt_pages *s, u32 id)
{
  ASSERT(id && ((id - 1) >> RT_PAGE_BITS) < s->size);
  struct rt_page *p = s->pages[(id - 1) >> RT_PAGE_BITS];
  return (byte *) p->data + s->stride * ((id - 1) % RT_PAGE_SLOTS);
}
size_t rt_pages_size(const struct rt_pages *s);

struct rt_prefixes *rt_prefixes_lock(struct rtable *t);
void rt_prefixes_unlock(struct rt_prefixes *p);
u32 rt_prefix_find(struct rt_prefixes *p, const net_addr *addr);
u32 rt_prefix_get(struct rt_prefixes *p, const net_addr *addr);
void rt_prefix_lock(struct rt_prefixes *p, u32 id);
void rt_prefix_put(struct rt_prefixes *p, u32 id);
const net_addr *rt_prefix_addr(struct rt_prefixes *p, u32 id);
size_t rt_prefixes_size(const struct rt_prefixes *p);

#endif
