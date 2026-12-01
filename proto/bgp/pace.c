/*
 *	BIRD -- BGP export pacing
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

#include "nest/bird.h"
#include "nest/cli.h"
#include "nest/protocol.h"
#include "proto/bgp/bgp.h"

#include "nest/rt-index.h"

#define PACE_BITS 10
#define PACE_LEAF_BITS (1U << PACE_BITS)
#define PACE_LEAF_WORDS (PACE_LEAF_BITS / 32)

struct pace_bitmap_leaf {
  u32 occupied;
  u32 bits[PACE_LEAF_WORDS];
};

struct pace_bitmap {
  struct pace_bitmap_leaf **leaf;
  struct bmap occupied;
  slab *slab;
  uint size;
};

struct bgp_pace {
  struct bgp_channel *channel;
  struct rt_prefixes *table;
  struct pace_bitmap announced;
  struct pace_bitmap urgent;
  struct pace_bitmap pending;
  slab *bitmap_slab;
  u32 urgent_from;
  u32 pending_from;
  uint dirty;
  uint queue_bytes;
  uint queue_peak;
  uint pauses;
  node waiter;
  bool blocked;
};

static list STATIC_LIST_INIT(pace_waiters);
static uint pace_total;
static uint pace_peak;

static void
pace_bitmap_init(struct pace_bitmap *b, pool *p, slab *sl)
{
  b->slab = sl;
  b->size = 4;
  b->leaf = mb_allocz(p, b->size * sizeof(*b->leaf));
  bmap_init(&b->occupied, p, 4);
}

static void
pace_bitmap_reset(struct pace_bitmap *b)
{
  for (uint i = 0; i < b->size; i++)
    if (b->leaf[i])
      sl_free(b->leaf[i]);

  b->size = 4;
  b->leaf = mb_realloc(b->leaf, b->size * sizeof(*b->leaf));
  memset(b->leaf, 0, b->size * sizeof(*b->leaf));
  bmap_reset(&b->occupied, 4);
}

static inline bool
pace_bitmap_test(const struct pace_bitmap *b, u32 id)
{
  uint i = id >> PACE_BITS;
  return (i < b->size) && b->leaf[i] && BIT32_TEST(b->leaf[i]->bits, id % PACE_LEAF_BITS);
}

static void
pace_bitmap_set(struct pace_bitmap *b, u32 id)
{
  uint i = id >> PACE_BITS;
  if (i >= b->size)
  {
    uint old_size = b->size;
    while (i >= b->size)
      b->size *= 2;
    b->leaf = mb_realloc(b->leaf, b->size * sizeof(*b->leaf));
    memset(b->leaf + old_size, 0, (b->size - old_size) * sizeof(*b->leaf));
  }

  struct pace_bitmap_leaf *leaf = b->leaf[i];
  if (!leaf)
  {
    leaf = b->leaf[i] = sl_allocz(b->slab);
    bmap_set(&b->occupied, i);
  }
  uint offset = id % PACE_LEAF_BITS;
  BIT32_SET(leaf->bits, offset);
  leaf->occupied |= 1U << (offset / 32);
}

static void
pace_bitmap_clear(struct pace_bitmap *b, u32 id)
{
  uint i = id >> PACE_BITS;
  uint offset = id % PACE_LEAF_BITS;
  struct pace_bitmap_leaf *leaf = b->leaf[i];
  ASSERT(leaf && BIT32_TEST(leaf->bits, offset));
  BIT32_CLR(leaf->bits, offset);
  if (!leaf->bits[offset / 32])
  {
    leaf->occupied &= ~(1U << (offset / 32));
    if (!leaf->occupied)
    {
      bmap_clear(&b->occupied, i);
      b->leaf[i] = NULL;
      sl_free(leaf);
    }
  }
}

/* Return ~0U for end of scan; bit zero is a valid page number. */
static u32
pace_next_page(const struct bmap *b, u32 start)
{
  for (uint i = start / 32; i < b->size / sizeof(u32); i++)
  {
    u32 bits = b->data[i];
    if (i == start / 32)
      bits &= ~0U << (start % 32);
    if (bits)
      return i * 32 + u32_ctz(bits);
  }
  return ~0U;
}

static u32
pace_next(const struct pace_bitmap *b, u32 start)
{
  const uint from = start >> PACE_BITS;
  for (u32 i = pace_next_page(&b->occupied, from); i != ~0U; i = pace_next_page(&b->occupied, i + 1))
  {
    const struct pace_bitmap_leaf *leaf = b->leaf[i];
    uint offset = (i == from) ? (start % PACE_LEAF_BITS) : 0;
    u32 words = leaf->occupied & (~0U << (offset / 32));
    while (words)
    {
      uint word = u32_ctz(words);
      u32 bits = leaf->bits[word];
      if (word == offset / 32)
	bits &= ~0U << (offset % 32);
      if (bits)
	return (i << PACE_BITS) + word * 32 + u32_ctz(bits);
      words &= words - 1;
    }
  }
  return 0;
}

static inline size_t
pace_bitmap_size(const struct pace_bitmap *b)
{
  return mb_allocated_size(b->size * sizeof(*b->leaf)) + mb_allocated_size(b->occupied.size);
}

static void
pace_schedule(struct bgp_pace *p)
{
  struct bgp_channel *c = p->channel;
  struct bgp_proto *bgp = (void *) c->c.proto;

  if (p->dirty && !p->blocked && bgp->conn && (c->c.export_state != ES_DOWN))
    bgp_schedule_packet(bgp->conn, c, PKT_UPDATE);
}

static void
pace_wake(void)
{
  if (pace_total > BGP_PACE_GLOBAL_LOW)
    return;

  struct bgp_pace *p;
  node *n, *next;
  WALK_LIST2_DELSAFE(p, n, next, pace_waiters, waiter)
  {
    if (p->queue_bytes > BGP_PACE_LOW)
      continue;

    rem_node(&p->waiter);
    p->blocked = 0;

    struct channel *c = &p->channel->c;
    c->feed_paused = 0;
    if (c->export_state == ES_FEEDING)
      ev_schedule_work(c->feed_event);
    pace_schedule(p);
  }
}

void
bgp_pace_charge(struct bgp_channel *c, int delta)
{
  struct bgp_pace *p = c->pace;
  ASSERT(p);
  if (delta < 0)
    ASSERT((uint) -delta <= p->queue_bytes && (uint) -delta <= pace_total);

  pace_total += delta;
  p->queue_bytes += delta;
  p->queue_peak = MAX(p->queue_peak, p->queue_bytes);
  pace_peak = MAX(pace_peak, pace_total);

  if (delta < 0 && !EMPTY_LIST(pace_waiters))
    pace_wake();
}

int
bgp_pace_room(struct bgp_channel *c, uint extra)
{
  struct bgp_pace *p = c->pace;
  if (p->blocked)
    return 0;

  if ((p->queue_bytes + extra <= BGP_PACE_HIGH) &&
      (pace_total + extra <= BGP_PACE_GLOBAL_HIGH))
    return 1;

  p->blocked = 1;
  p->pauses++;
  c->c.feed_paused = 1;
  add_tail(&pace_waiters, &p->waiter);
  return 0;
}

static void
pace_defer(struct channel *C, const net_addr *addr, int present)
{
  struct bgp_channel *c = (void *) C;
  struct bgp_pace *p = c->pace;
  struct rt_prefixes *t = p->table;
  u32 id = rt_prefix_find(t, addr);

  if (!id && !present)
    return;

  if (pace_bitmap_test(&p->announced, id))
  {
    if (pace_bitmap_test(&p->urgent, id))
      return;
    pace_bitmap_set(&p->urgent, id);
    p->urgent_from = MIN(p->urgent_from, id);
  }
  else if (pace_bitmap_test(&p->pending, id))
  {
    if (!present)
    {
      pace_bitmap_clear(&p->pending, id);
      p->dirty--;
      rt_prefix_put(t, id);
    }
    return;
  }
  else
  {
    if (!present)
      return;
    if (id)
      rt_prefix_lock(t, id);
    else
      id = rt_prefix_get(t, addr);
    pace_bitmap_set(&p->pending, id);
    p->pending_from = MIN(p->pending_from, id);
  }

  if (!p->dirty++)
    pace_schedule(p);
}

static int
pace_exported(struct channel *C, const rte *r)
{
  struct bgp_channel *c = (void *) C;
  struct bgp_pace *p = c->pace;
  if (r != r->net->routes)
    return 0;

  u32 id = rt_prefix_find(p->table, r->net->n.addr);
  return id && pace_bitmap_test(&p->announced, id) && !pace_bitmap_test(&p->urgent, id);
}

void
bgp_pace_start(struct bgp_channel *c)
{
  struct bgp_pace *p = c->pace = mb_allocz(c->pool, sizeof(*p));
  p->channel = c;
  p->table = rt_prefixes_lock(c->c.table);
  p->bitmap_slab = sl_new(c->pool, sizeof(struct pace_bitmap_leaf));
  pace_bitmap_init(&p->announced, c->pool, p->bitmap_slab);
  pace_bitmap_init(&p->urgent, c->pool, p->bitmap_slab);
  pace_bitmap_init(&p->pending, c->pool, p->bitmap_slab);
  p->urgent_from = p->pending_from = ~0U;
  c->c.exported = pace_exported;
  c->c.defer_export = pace_defer;
}

void
bgp_pace_reset(struct bgp_channel *c)
{
  struct bgp_pace *p = c->pace;
  if (p->blocked)
    rem_node(&p->waiter);

  p->blocked = 0;
  c->c.feed_paused = 0;
  c->c.stats.exp_routes = 0;
  for (u32 id = pace_next(&p->announced, 1); id; id = pace_next(&p->announced, id + 1))
    rt_prefix_put(p->table, id);

  for (u32 id = pace_next(&p->pending, 1); id; id = pace_next(&p->pending, id + 1))
    rt_prefix_put(p->table, id);

  pace_bitmap_reset(&p->announced);
  pace_bitmap_reset(&p->urgent);
  pace_bitmap_reset(&p->pending);
  p->urgent_from = p->pending_from = ~0U;
  p->dirty = 0;
}

void
bgp_pace_stop(struct bgp_channel *c)
{
  struct bgp_pace *p = c->pace;
  bgp_pace_reset(c);
  bgp_free_bucket_table(c);
  bgp_free_prefix_table(c);
  ASSERT(!p->queue_bytes);
  c->pace = NULL;
  c->c.defer_export = NULL;
  c->c.exported = NULL;

  struct pace_bitmap *maps[] = { &p->announced, &p->urgent, &p->pending };
  for (uint i = 0; i < ARRAY_SIZE(maps); i++)
  {
    mb_free(maps[i]->leaf);
    bmap_free(&maps[i]->occupied);
  }
  rfree(p->bitmap_slab);
  rt_prefixes_unlock(p->table);
}

void
bgp_pace_fill(struct bgp_channel *c)
{
  struct bgp_pace *p = c->pace;
  for (uint i = 0; (i < 256) && p->dirty && !p->blocked; i++)
  {
    u32 id = pace_next(&p->urgent, p->urgent_from);
    bool urgent = !!id;

    if (!urgent)
    {
      p->urgent_from = ~0U;
      id = pace_next(&p->pending, p->pending_from);
    }

    ASSERT(id);
    const net_addr *addr = rt_prefix_addr(p->table, id);
    lp_state save;
    lp_save(tmp_linpool, &save);
    rte *rt_free;
    rte *rt = rt_export_paced(&c->c, addr, &rt_free, tmp_linpool);
    int result = bgp_pace_update(c, addr, rt, urgent);
    if (rt_free)
      rte_free(rt_free);
    lp_restore(tmp_linpool, &save);

    if (result < 0)
      return;

    if (urgent)
    {
      pace_bitmap_clear(&p->urgent, id);
      p->urgent_from = id + 1;
    }
    else
    {
      pace_bitmap_clear(&p->pending, id);
      p->pending_from = id + 1;
    }

    if (result)
    {
      pace_bitmap_set(&p->announced, id);
      c->c.stats.exp_updates_accepted++;
      if (!urgent)
	c->c.stats.exp_routes++;
    }
    else
    {
      if (urgent)
      {
	pace_bitmap_clear(&p->announced, id);
	c->c.stats.exp_withdraws_accepted++;
	c->c.stats.exp_routes--;
      }
      rt_prefix_put(p->table, id);
    }

    p->dirty--;
  }
}

int
bgp_pace_pending(struct bgp_channel *c)
{
  return c->pace && c->pace->dirty;
}

int
bgp_pace_retry(struct bgp_channel *c)
{
  pace_schedule(c->pace);
  return !c->pace->blocked;
}

void
bgp_pace_show(struct bgp_channel *c)
{
  struct bgp_pace *p = c->pace;
  cli_msg(-1006, "    Export pacing %s: %u bytes queued, %u peak, %u pending, %u pauses",
	  c->c.name, p->queue_bytes, p->queue_peak, p->dirty, p->pauses);
  struct resmem leaves = rmemsize((resource *) p->bitmap_slab);
  size_t bitmaps = leaves.effective + leaves.overhead + pace_bitmap_size(&p->announced) +
    pace_bitmap_size(&p->urgent) + pace_bitmap_size(&p->pending);
  cli_msg(-1006, "      Shared prefix registry: %lu bytes; channel bitmaps: %lu bytes; total queues: %u bytes, %u peak",
	  (unsigned long) rt_prefixes_size(p->table), (unsigned long) bitmaps, pace_total, pace_peak);
}
