/*
 * BIRD -- Paged route indexes
 *
 * Can be freely distributed and used under the terms of the GNU GPL.
 */

#include "nest/bird.h"
#include "nest/route.h"
#include "nest/rt-index.h"

#define PAGE_BITS 7
#define PAGE_SLOTS (1U << PAGE_BITS)

struct rt_page {
  u32 count, free;
  u64 data[];
};

void
rt_pages_init(struct rt_pages *s, pool *p, uint stride)
{
  ASSERT(stride >= sizeof(u32) && !(stride % sizeof(u32)));
  s->pool = p;
  s->stride = stride;
  s->size = 8;
  s->pages = mb_allocz(p, s->size * sizeof(*s->pages));
  hmap_init(&s->full, p, 16);
}

void
rt_pages_free(struct rt_pages *s)
{
  ASSERT(!s->used);
  hmap_free(&s->full);
  mb_free(s->pages);
}

static inline void *
page_record(struct rt_page *p, uint stride, u32 slot)
{
  return (byte *) p->data + stride * slot;
}

void *
rt_pages_get(const struct rt_pages *s, u32 id)
{
  ASSERT(id && ((id - 1) >> PAGE_BITS) < s->size);
  return page_record(s->pages[(id - 1) >> PAGE_BITS], s->stride, (id - 1) % PAGE_SLOTS);
}

u32
rt_pages_alloc(struct rt_pages *s)
{
  u32 index = hmap_first_zero(&s->full);
  ASSERT_DIE(index < (UINT32_MAX >> PAGE_BITS));

  if (index >= s->size)
  {
    uint size = s->size;
    s->size *= 2;
    s->pages = mb_realloc(s->pages, s->size * sizeof(*s->pages));
    memset(s->pages + size, 0, size * sizeof(*s->pages));
  }

  struct rt_page *p = s->pages[index];
  if (!p)
  {
    p = s->pages[index] = mb_alloc(s->pool, sizeof(*p) + PAGE_SLOTS * s->stride);
    p->count = p->free = 0;
    for (u32 i = 0; i < PAGE_SLOTS; i++)
      *(u32 *) page_record(p, s->stride, i) = i + 1;
    s->used++;
  }

  u32 slot = p->free;
  p->free = *(u32 *) page_record(p, s->stride, slot);
  if (++p->count == PAGE_SLOTS)
    hmap_set(&s->full, index);
  return 1 + (index << PAGE_BITS) + slot;
}

void
rt_pages_release(struct rt_pages *s, u32 id)
{
  u32 index = (id - 1) >> PAGE_BITS;
  struct rt_page *p = s->pages[index];
  if (p->count-- == PAGE_SLOTS)
    hmap_clear(&s->full, index);

  if (!p->count)
  {
    mb_free(p);
    s->pages[index] = NULL;
    s->used--;
    return;
  }

  *(u32 *) rt_pages_get(s, id) = p->free;
  p->free = (id - 1) % PAGE_SLOTS;
}

size_t
rt_pages_size(const struct rt_pages *s)
{
  size_t size = s->used * mb_allocated_size(sizeof(struct rt_page) + PAGE_SLOTS * s->stride);
  size += mb_allocated_size(s->size * sizeof(*s->pages));
  for (uint i = 0; i < ARRAY_SIZE(s->full.size) - 1; i++)
    if (s->full.size[i])
      size += mb_allocated_size(s->full.size[i]);
  return size;
}

struct rt_prefixes {
  struct rtable *table;
  pool *pool;
  struct rt_pages entries;
  u32 *hash;
  uint size, count, users;
};

struct rt_prefix {
  u32 refs;
  net_addr addr[0];
};

static inline struct rt_prefix *
prefix_record(const struct rt_prefixes *p, u32 id)
{
  return rt_pages_get(&p->entries, id);
}

const net_addr *
rt_prefix_addr(struct rt_prefixes *p, u32 id)
{
  return prefix_record(p, id)->addr;
}

static uint
prefix_slot(struct rt_prefixes *p, const net_addr *addr)
{
  uint mask = p->size - 1;
  uint slot = net_hash(addr) & mask;
  while (p->hash[slot] && !net_equal(addr, rt_prefix_addr(p, p->hash[slot])))
    slot = (slot + 1) & mask;
  return slot;
}

static void
prefix_rehash(struct rt_prefixes *p, uint size)
{
  u32 *old = p->hash;
  uint old_size = p->size;
  p->size = size;
  p->hash = mb_allocz(p->pool, size * sizeof(u32));
  for (uint i = 0; i < old_size; i++)
    if (old[i])
      p->hash[prefix_slot(p, rt_prefix_addr(p, old[i]))] = old[i];
  mb_free(old);
}

struct rt_prefixes *
rt_prefixes_lock(struct rtable *t)
{
  struct rt_prefixes *p = t->prefixes;
  if (!p)
  {
    ASSERT(rt_is_ip(t));
    pool *pool = rp_new(t->rp, "Shared route prefixes");
    p = t->prefixes = mb_allocz(pool, sizeof(*p));
    p->table = t;
    p->pool = pool;
    p->size = 256;
    p->hash = mb_allocz(pool, p->size * sizeof(u32));
    rt_pages_init(&p->entries, pool, sizeof(struct rt_prefix) + net_addr_length[t->addr_type]);
  }
  p->users++;
  return p;
}

void
rt_prefixes_unlock(struct rt_prefixes *p)
{
  if (--p->users)
    return;

  ASSERT(!p->count);
  p->table->prefixes = NULL;
  rfree(p->pool);
}

u32
rt_prefix_find(struct rt_prefixes *p, const net_addr *addr)
{
  return p->hash[prefix_slot(p, addr)];
}

void
rt_prefix_lock(struct rt_prefixes *p, u32 id)
{
  prefix_record(p, id)->refs++;
}

u32
rt_prefix_get(struct rt_prefixes *p, const net_addr *addr)
{
  uint slot = prefix_slot(p, addr);
  u32 id = p->hash[slot];
  if (!id)
  {
    id = rt_pages_alloc(&p->entries);
    struct rt_prefix *entry = prefix_record(p, id);
    entry->refs = 0;
    net_copy(entry->addr, addr);
    p->hash[slot] = id;
    if (++p->count > p->size * 3 / 4)
      prefix_rehash(p, p->size * 2);
  }
  rt_prefix_lock(p, id);
  return id;
}

void
rt_prefix_put(struct rt_prefixes *p, u32 id)
{
  struct rt_prefix *entry = prefix_record(p, id);
  ASSERT(entry->refs);
  if (--entry->refs)
    return;

  uint hole = prefix_slot(p, entry->addr);
  uint mask = p->size - 1;
  for (uint slot = (hole + 1) & mask; p->hash[slot]; slot = (slot + 1) & mask)
  {
    uint home = net_hash(rt_prefix_addr(p, p->hash[slot])) & mask;
    if (((slot - home) & mask) > ((hole - home) & mask))
    {
      p->hash[hole] = p->hash[slot];
      hole = slot;
    }
  }

  p->hash[hole] = 0;
  rt_pages_release(&p->entries, id);
  if ((--p->count < p->size / 8) && (p->size > 256))
    prefix_rehash(p, p->size / 2);
}

size_t
rt_prefixes_size(const struct rt_prefixes *p)
{
  return rt_pages_size(&p->entries) + mb_allocated_size(p->size * sizeof(u32));
}
