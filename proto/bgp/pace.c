/*
 *	BIRD -- BGP export pacing
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

#include "nest/bird.h"
#include "nest/cli.h"
#include "nest/protocol.h"
#include "proto/bgp/bgp.h"

#define PACE_PAGE_BITS	10
#define PACE_PAGE_SIZE	(1U << PACE_PAGE_BITS)

/* One reference per channel with a pending or previously submitted prefix.
 * Keep the key even if the prefix has disappeared from the routing table.
 */
struct bgp_pace_prefix {
  union {
    net_addr_ip6 addr;
    u32 next_free;
  };
  uint refs;
};

struct bgp_pace_table {
  pool *pool;
  struct bgp_pace_prefix **pages;
  uint page_count;
  uint page_capacity;
  u32 *hash;
  uint hash_size;
  uint count;
  u32 max_id;
  u32 free_id;
  uint channels;
};

struct bgp_pace {
  struct bgp_channel *channel;
  struct bgp_pace_table *table;
  struct bmap announced;
  struct bmap urgent;
  struct bmap pending;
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

static inline struct bgp_pace_prefix *
pace_prefix(struct bgp_pace_table *t, u32 id)
{
  return &t->pages[id >> PACE_PAGE_BITS][id & (PACE_PAGE_SIZE - 1)];
}

static inline const net_addr *
pace_addr(struct bgp_pace_table *t, u32 id)
{
  return (const net_addr *) &pace_prefix(t, id)->addr;
}

static uint
pace_slot(struct bgp_pace_table *t, const net_addr *addr)
{
  uint mask = t->hash_size - 1;
  uint slot = net_hash(addr) & mask;
  while (t->hash[slot] && !net_equal(addr, pace_addr(t, t->hash[slot])))
    slot = (slot + 1) & mask;

  return slot;
}

static void
pace_rehash(struct bgp_pace_table *t)
{
  u32 *old = t->hash;
  uint size = t->hash_size;

  t->hash_size *= 2;
  t->hash = mb_allocz(t->pool, t->hash_size * sizeof(u32));
  for (uint i = 0; i < size; i++)
    if (old[i])
      t->hash[pace_slot(t, pace_addr(t, old[i]))] = old[i];

  mb_free(old);
}

static u32
pace_add_prefix(struct bgp_pace_table *t, const net_addr *addr)
{
  u32 id = t->free_id;
  if (id)
    t->free_id = pace_prefix(t, id)->next_free;
  else
  {
    id = ++t->max_id;
    if ((id >> PACE_PAGE_BITS) >= t->page_count)
    {
      if (t->page_count == t->page_capacity)
      {
	t->page_capacity *= 2;
	t->pages = mb_realloc(t->pages, t->page_capacity * sizeof(*t->pages));
      }

      t->pages[t->page_count++] = mb_allocz(t->pool, PACE_PAGE_SIZE * sizeof(struct bgp_pace_prefix));
    }
  }

  struct bgp_pace_prefix *p = pace_prefix(t, id);
  net_copy((net_addr *) &p->addr, addr);

  if (++t->count > t->hash_size * 3 / 4)
    pace_rehash(t);

  t->hash[pace_slot(t, addr)] = id;
  return id;
}

static void
pace_release_prefix(struct bgp_pace_table *t, u32 id)
{
  struct bgp_pace_prefix *p = pace_prefix(t, id);
  ASSERT(p->refs);
  if (--p->refs)
    return;

  /* Shift the rest of the probe cluster back over the gap. */
  uint hole = pace_slot(t, pace_addr(t, id));
  uint mask = t->hash_size - 1;
  for (uint slot = (hole + 1) & mask; t->hash[slot]; slot = (slot + 1) & mask)
  {
    uint home = net_hash(pace_addr(t, t->hash[slot])) & mask;
    if (((slot - home) & mask) > ((hole - home) & mask))
    {
      t->hash[hole] = t->hash[slot];
      hole = slot;
    }
  }

  t->hash[hole] = 0;
  t->count--;
  p->next_free = t->free_id;
  t->free_id = id;
}

static u32
pace_next(const struct bmap *map, u32 start)
{
  for (uint i = start / 32; i < map->size / sizeof(u32); i++)
  {
    u32 bits = map->data[i];
    if (i == start / 32)
      bits &= ~0U << (start % 32);
    if (bits)
      return i * 32 + __builtin_ctz(bits);
  }

  return 0;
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
  struct bgp_pace_table *t = p->table;
  u32 id = t->hash[pace_slot(t, addr)];

  if (!id)
  {
    if (!present)
      return;
    id = pace_add_prefix(t, addr);
  }

  if (bmap_test(&p->announced, id))
  {
    if (bmap_test(&p->urgent, id))
      return;
    bmap_set(&p->urgent, id);
    p->urgent_from = MIN(p->urgent_from, id);
  }
  else if (bmap_test(&p->pending, id))
  {
    if (!present)
    {
      bmap_clear(&p->pending, id);
      p->dirty--;
      pace_release_prefix(t, id);
    }
    return;
  }
  else
  {
    if (!present)
      return;
    bmap_set(&p->pending, id);
    p->pending_from = MIN(p->pending_from, id);
    pace_prefix(t, id)->refs++;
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

  u32 id = p->table->hash[pace_slot(p->table, r->net->n.addr)];
  return id && bmap_test(&p->announced, id) && !bmap_test(&p->urgent, id);
}

void
bgp_pace_start(struct bgp_channel *c)
{
  struct rtable *rt = c->c.table;
  struct bgp_pace_table *t = rt->bgp_pace;
  if (!t)
  {
    pool *pool = rp_new(rt->rp, "BGP paced prefixes");
    t = rt->bgp_pace = mb_allocz(pool, sizeof(*t));
    t->pool = pool;
    t->hash_size = 256;
    t->hash = mb_allocz(pool, t->hash_size * sizeof(u32));
    t->page_capacity = 8;
    t->pages = mb_alloc(pool, t->page_capacity * sizeof(*t->pages));
  }

  t->channels++;
  struct bgp_pace *p = c->pace = mb_allocz(c->pool, sizeof(*p));
  p->channel = c;
  p->table = t;
  bmap_init(&p->announced, c->pool, 16);
  bmap_init(&p->urgent, c->pool, 16);
  bmap_init(&p->pending, c->pool, 16);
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
    pace_release_prefix(p->table, id);

  for (u32 id = pace_next(&p->pending, 1); id; id = pace_next(&p->pending, id + 1))
    pace_release_prefix(p->table, id);

  bmap_reset(&p->announced, p->announced.size);
  bmap_reset(&p->urgent, p->urgent.size);
  bmap_reset(&p->pending, p->pending.size);
  p->urgent_from = p->pending_from = ~0U;
  p->dirty = 0;
}

void
bgp_pace_stop(struct bgp_channel *c)
{
  struct bgp_pace *p = c->pace;
  struct bgp_pace_table *t = p->table;
  bgp_pace_reset(c);
  bgp_free_bucket_table(c);
  bgp_free_prefix_table(c);
  ASSERT(!p->queue_bytes);
  c->pace = NULL;
  c->c.defer_export = NULL;
  c->c.exported = NULL;

  if (!--t->channels)
  {
    ASSERT(!t->count);
    c->c.table->bgp_pace = NULL;
    rfree(t->pool);
  }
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
    const net_addr *addr = pace_addr(p->table, id);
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
      bmap_clear(&p->urgent, id);
      p->urgent_from = id + 1;
    }
    else
    {
      bmap_clear(&p->pending, id);
      p->pending_from = id + 1;
    }

    if (result)
    {
      bmap_set(&p->announced, id);
      c->c.stats.exp_updates_accepted++;
      if (!urgent)
	c->c.stats.exp_routes++;
    }
    else
    {
      if (urgent)
      {
	bmap_clear(&p->announced, id);
	c->c.stats.exp_withdraws_accepted++;
	c->c.stats.exp_routes--;
      }
      pace_release_prefix(p->table, id);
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
  struct bgp_pace_table *t = p->table;
  uint registry = t->page_count * mb_allocated_size(PACE_PAGE_SIZE * sizeof(struct bgp_pace_prefix)) +
    mb_allocated_size(t->hash_size * sizeof(u32)) + mb_allocated_size(t->page_capacity * sizeof(*t->pages));

  cli_msg(-1006, "    Export pacing %s: %u bytes queued, %u peak, %u pending, %u pauses",
	  c->c.name, p->queue_bytes, p->queue_peak, p->dirty, p->pauses);
  cli_msg(-1006, "      Shared prefix registry: %u bytes; total queues: %u bytes, %u peak",
	  registry, pace_total, pace_peak);
}
