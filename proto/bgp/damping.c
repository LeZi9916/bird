/*
 *	BIRD -- BGP route flap damping (RFC 2439, RFC 7196)
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

#include <math.h>

#include "nest/bird.h"
#include "nest/cli.h"
#include "nest/protocol.h"
#include "lib/heap.h"
#include "proto/bgp/bgp.h"

#define DAMPING_MAX_PENALTY	1000000
#define DAMPING_BATCH		128
#define DAMPING_HEAP_MIN	16

const struct bgp_damping_config bgp_damping_defaults = {
  .half_life = 900,
  .max_suppress = 3600,
  .reuse = 750,
  .suppress = 12000,
  .withdraw_penalty = 1000,
  .change_penalty = 500,
  .limit = 100000,
};

/*
 * Each channel has its own history. Store only the key, not a reference to
 * the route or source. The import table owns the current pre-policy path.
 * A withdrawal, an enhanced refresh or a source GC can remove it at any time.
 */
struct damping_entry {
  node n;				/* Stable order for CLI walks */
  struct damping_entry *next;
  double penalty;			/* Penalty at updated, before timer rounding */
  btime updated;
  btime due;			/* Next reuse or history expiration */
  uint index;			/* Position in the deadline heap */
  bool suppressed;
  u32 path_id;
  net_addr net;
};

struct bgp_damping {
  struct bgp_channel *channel;
  pool *pool;
  slab *slab;
  HASH(struct damping_entry) history;
  list entries, readers;
  BUFFER(struct damping_entry *) heap;
  timer *timer;
  event *work;
  struct damping_entry *rescan;
  btime forget_after;
  uint suppressed;
  u64 suppressions, skipped;
};

struct damping_reader {
  node n;
  struct bgp_damping *d;
  struct damping_entry *position;
  struct damping_reader *next;		/* Next channel of the same query */
};

#define DH_KEY(h)		(&(h)->net), (h)->path_id
#define DH_NEXT(h)		(h)->next
#define DH_EQ(n1,i1,n2,i2)	(((i1) == (i2)) && net_equal(n1, n2))
#define DH_FN(n,i)		u32_hash(net_hash(n) ^ u32_hash(i))
#define DH_PARAMS		/4, *2, 1, 1, 6, 22

HASH_DEFINE_REHASH_FN(DH, struct damping_entry)

#define DH_LESS(x,y)		((x)->due < (y)->due)
#define DH_SWAP(v,i,j,t)	(HEAP_SWAP(v, i, j, t), (v)[i]->index = (i), (v)[j]->index = (j))

/* Time to reach the reuse threshold, negative for penalties below it. */
static btime
damping_delay(const struct bgp_damping_config *cf, double penalty)
{
  return (btime) ceil((cf->half_life S) * log2(penalty / cf->reuse));
}

static double
damping_penalty(const struct bgp_damping_config *cf, const struct damping_entry *h, btime now)
{
  return h->penalty * exp2((double) (h->updated - now) / (cf->half_life S));
}

const char *
bgp_damping_validate(const struct bgp_damping_config *cf)
{
  if (!cf->half_life || !cf->max_suppress ||
      (cf->half_life > 604800) || (cf->max_suppress > 604800))
    return "Damping half life and max suppress time must be 1-604800 seconds";

  if (!cf->reuse || (cf->reuse >= cf->suppress) || (cf->suppress > DAMPING_MAX_PENALTY))
    return "Damping thresholds must satisfy 0 < reuse < suppress <= 1000000";

  if (!cf->withdraw_penalty || (cf->withdraw_penalty > DAMPING_MAX_PENALTY) ||
      (cf->change_penalty > DAMPING_MAX_PENALTY))
    return "Damping withdrawal penalty must be 1-1000000 and change penalty 0-1000000";

  if (damping_delay(cf, cf->suppress) > (cf->max_suppress S))
    return "Damping max suppress time is too short to reach the suppress threshold";

  if (!cf->limit || (cf->limit > (1U << 24)))
    return "Damping history limit must be 1-16777216";

  return NULL;
}

/* One heap slot per history and one timer per channel. Repeated flaps move
 * the same entry instead of leaving obsolete timers in a queue. */
static void
damping_schedule(struct bgp_damping *d, struct damping_entry *h, btime due)
{
  btime old = h->due;
  h->due = due;

  if (!h->index)
  {
    h->index = d->heap.used;
    BUFFER_PUSH(d->heap) = h;
    HEAP_INSERT(d->heap.data, h->index, struct damping_entry *, DH_LESS, DH_SWAP);
  }
  else if (old < h->due)
    HEAP_INCREASE(d->heap.data, (d->heap.used - 1), struct damping_entry *, DH_LESS, DH_SWAP, h->index);
  else if (old > h->due)
    HEAP_DECREASE(d->heap.data, (d->heap.used - 1), struct damping_entry *, DH_LESS, DH_SWAP, h->index);
}

static void
damping_remove(struct bgp_damping *d, struct damping_entry *h)
{
  if (d->rescan == h)
    d->rescan = NODE_NEXT(h);

  struct damping_reader *r;
  WALK_LIST(r, d->readers)
    if (r->position == h)
      r->position = NODE_NEXT(h);

  rem_node(&h->n);
  uint count = d->heap.used - 1;
  HEAP_DELETE(d->heap.data, count, struct damping_entry *, DH_LESS, DH_SWAP, h->index);
  BUFFER_POP(d->heap);
  /* Return space after a burst without resizing on every flap. Heap
   * indices stay valid when the pointer array moves. */
  if ((d->heap.size > DAMPING_HEAP_MIN) && (d->heap.used <= d->heap.size / 4))
  {
    d->heap.size = MAX(d->heap.size / 2, DAMPING_HEAP_MIN);
    d->heap.data = mb_realloc(d->heap.data, BUFFER_SIZE(d->heap));
  }

  HASH_REMOVE2(d->history, DH, d->pool, h);
  sl_free(h);
}

static void
damping_arm(struct bgp_damping *d, btime now)
{
  if (!d->history.count)
    tm_stop(d->timer);
  else if (d->heap.data[1]->due <= now)
  {
    /* Yield between batches without adding a poll timeout to every batch.
     * timers_fire() would run a timer rearmed for now in the same loop. */
    tm_stop(d->timer);
    ev_schedule_work(d->work);
  }
  else
    tm_set(d->timer, d->heap.data[1]->due);
}

static void
damping_set_hold(struct bgp_damping *d, struct damping_entry *h, bool hold)
{
  struct bgp_channel *c = d->channel;
  if (c->c.channel_state != CS_UP)
    return;

  /* An expiry or manual clear can race a switch to monitor mode. Finish
   * releasing any old hold even if the rescan has not reached it yet. */
  if (c->cf->damping.monitor && !d->rescan)
    return;

  struct rte_src *src = rt_find_source(c->c.proto, h->path_id);
  if (src)
    rt_set_import_hold(&c->c, &h->net, src, hold);
}

/* If a new UPDATE beats the timer, it will submit the new path itself.
 * In that case do not briefly reinstall an obsolete path. */
static struct damping_entry *
damping_expire(struct bgp_damping *d, struct damping_entry *h, btime now, bool release)
{
  if (h->suppressed)
  {
    h->suppressed = false;
    d->suppressed--;
    if (release)
      damping_set_hold(d, h, false);

    if (h->due + d->forget_after > now)
    {
      damping_schedule(d, h, h->due + d->forget_after);
      return h;
    }
  }

  damping_remove(d, h);
  return NULL;
}

static void
damping_expire_due(struct bgp_damping *d, btime now)
{
  for (uint i = 0; (i < DAMPING_BATCH) && d->history.count; i++)
  {
    struct damping_entry *h = d->heap.data[1];
    if (h->due > now)
      break;

    damping_expire(d, h, now, true);
  }

  damping_arm(d, now);
}

static void
damping_timeout(timer *t)
{
  damping_expire_due(t->data, current_time());
}

static bool
damping_update(struct channel *C, const net_addr *n, struct rte_src *src,
	       const rta *old, const rta *new)
{
  struct bgp_channel *c = (void *) C;
  const struct bgp_damping_config *cf = &c->cf->damping;
  struct bgp_damping *d = c->damping;
  /* A fresh announcement can only inherit an existing suppression. */
  if (!old && !d->suppressed)
    return false;

  u32 id = src->private_id;
  struct damping_entry *h = HASH_FIND(d->history, DH, n, id);
  btime now = current_time();

  if (h && (h->due <= now))
  {
    h = damping_expire(d, h, now, false);
    damping_arm(d, now);
  }

  /* An announcement after a withdrawal is free. Compare cached BGP
   * attributes only, not locally computed preference or IGP resolution. */
  uint increment = !new ? cf->withdraw_penalty :
    (old && (old->eattrs != new->eattrs)) ? cf->change_penalty : 0;

  if (increment)
  {
    double penalty = increment;
    if (h)
    {
      penalty += damping_penalty(cf, h, now);
      penalty = MIN(penalty, DAMPING_MAX_PENALTY);
    }
    else
    {
      if (d->history.count >= cf->limit)
      {
	d->skipped++;
	return false;
      }

      h = sl_allocz(d->slab);
      net_copy(&h->net, n);
      h->path_id = id;
      add_head(&d->entries, &h->n);
      HASH_INSERT2(d->history, DH, d->pool, h);
    }

    /* Only exponentiate the configured time ratio if it is small enough
     * to actually clip this penalty. */
    btime delay = damping_delay(cf, penalty);
    if (delay > (cf->max_suppress S))
    {
      delay = cf->max_suppress S;
      penalty = cf->reuse * exp2((double) cf->max_suppress / cf->half_life);
    }

    h->penalty = penalty;
    h->updated = now;
    if (!h->suppressed && (penalty >= cf->suppress))
    {
      h->suppressed = true;
      d->suppressed++;
      d->suppressions++;
    }

    damping_schedule(d, h, now + delay + (h->suppressed ? 0 : d->forget_after));
    damping_arm(d, now);
  }

  return h && h->suppressed && !cf->monitor;
}

/* Share one work event between a backlog of elapsed deadlines and a mode
 * change. Give each its own budget so neither can starve the other. */
static void
damping_work(void *data)
{
  struct bgp_damping *d = data;
  btime now = current_time();
  if (d->history.count && (d->heap.data[1]->due <= now))
    damping_expire_due(d, now);

  if (!d->rescan)
    return;

  /* Mode changes preserve history. New arrivals use the new mode already. */
  bool hold = !d->channel->cf->damping.monitor;
  for (uint i = 0; (i < DAMPING_BATCH) && NODE_VALID(d->rescan); i++)
  {
    struct damping_entry *h = d->rescan;
    d->rescan = NODE_NEXT(h);
    if (h->suppressed && (!hold || (h->due > now)))
      damping_set_hold(d, h, hold);
  }

  if (NODE_VALID(d->rescan))
    ev_schedule_work(d->work);
  else
    d->rescan = NULL;
}

bool
bgp_damping_reconfigure(struct bgp_channel *c, const struct bgp_damping_config *cf)
{
  struct bgp_damping_config old = c->cf->damping;
  if (!old.enabled && !cf->enabled)
    return true;

  bool changed = old.monitor != cf->monitor;
  old.monitor = cf->monitor;
  /* The limit controls admission only. Keep existing penalties and holds
   * even if the new limit is below the current number of histories. */
  old.limit = cf->limit;
  if (memcmp(&old, cf, sizeof(old)))
    return false;

  struct bgp_damping *d = c->damping;
  if (changed && d && d->suppressed)
  {
    d->rescan = HEAD(d->entries);
    ev_schedule_work(d->work);
  }

  return true;
}

void
bgp_damping_start(struct bgp_channel *c)
{
  const struct bgp_damping_config *cf = &c->cf->damping;
  pool *p = rp_new(c->pool, "BGP damping");
  struct bgp_damping *d = c->damping = mb_allocz(p, sizeof(*d));
  d->channel = c;
  d->pool = p;
  d->slab = sl_new(p, sizeof(struct damping_entry));
  HASH_INIT(d->history, p, 6);
  init_list(&d->entries);
  init_list(&d->readers);
  BUFFER_INIT(d->heap, p, DAMPING_HEAP_MIN);
  BUFFER_PUSH(d->heap) = NULL;
  d->timer = tm_new_init(p, damping_timeout, d, 0, 0);
  d->work = ev_new_init(p, damping_work, d);

  /* Forget at half the reuse threshold or half the smallest nonzero
   * increment, so that even small configured penalties can accumulate. */
  uint floor = MIN(cf->reuse, cf->withdraw_penalty);
  if (cf->change_penalty)
    floor = MIN(floor, cf->change_penalty);
  d->forget_after = -damping_delay(cf, floor * 0.5);
  c->c.hold_import = damping_update;
}

void
bgp_damping_stop(struct bgp_channel *c)
{
  struct damping_reader *r;
  WALK_LIST(r, c->damping->readers)
    r->d = NULL;

  c->c.hold_import = NULL;
  rfree(c->damping->pool);
  c->damping = NULL;
}

void
bgp_damping_info(struct bgp_channel *c)
{
  const struct bgp_damping_config *cf = &c->cf->damping;
  struct bgp_damping *d = c->damping;
  cli_msg(-1006, "    Route damping:    %s, half life %u s, max suppress time %u s",
	  cf->monitor ? "monitor" : "on", cf->half_life, cf->max_suppress);
  cli_msg(-1006, "      Penalties:      withdraw %u, change %u, suppress %u, reuse %u",
	  cf->withdraw_penalty, cf->change_penalty, cf->suppress, cf->reuse);
  cli_msg(-1006, "      History:        %u/%u paths, %u %s, %lu suppressions, %lu skipped",
	  d->history.count, cf->limit, d->suppressed,
	  cf->monitor ? "would suppress" : "suppressed", d->suppressions, d->skipped);
}

/* A query can span multiple CLI writes and both unicast channels. Readers
 * are linked to the history so expiry and session resets can advance or
 * invalidate them without pinning the channel or any routes. */
struct damping_query {
  struct damping_reader *reader;
  net_addr prefix;
  uint matched;
  bool clear;
};

static void
damping_apply(cli *cli, struct damping_query *q, struct bgp_damping *d, struct damping_entry *h)
{
  q->matched++;
  if (q->clear)
  {
    if (h->suppressed)
    {
      d->suppressed--;
      damping_set_hold(d, h, false);
    }
    damping_remove(d, h);
    damping_arm(d, current_time());
    return;
  }

  const struct bgp_damping_config *cf = &d->channel->cf->damping;
  btime now = current_time();
  uint penalty = (uint) (damping_penalty(cf, h, now) + 0.5);
  const char *state = !h->suppressed ? "history" :
    cf->monitor ? "would suppress" : "suppressed";
  cli_printf(cli, -1029, "%s %N path %u penalty %u %s, %s in %t s",
	     d->channel->c.name, &h->net, h->path_id, penalty, state,
	     h->suppressed ? "reuse" : "expires", MAX(h->due - now, 0));
}

static void
damping_unlink(struct damping_query *q)
{
  struct damping_reader *r = q->reader;
  if (r->d)
    rem_node(&r->n);
  q->reader = r->next;
}

static void
damping_cleanup(cli *cli)
{
  struct damping_query *q = cli->rover;
  while (q->reader)
    damping_unlink(q);
  cli->cont = cli->cleanup = NULL;
  cli->rover = NULL;
}

static void
damping_continue(cli *cli)
{
  struct damping_query *q = cli->rover;
  uint budget = 64;
  while (q->reader)
  {
    struct damping_reader *r = q->reader;
    if (!r->d)
    {
      cli_printf(cli, 8004, "Stopped due to BGP session reset");
      damping_cleanup(cli);
      return;
    }

    while (NODE_VALID(r->position))
    {
      if (!budget--)
	return;

      struct damping_entry *h = r->position;
      r->position = NODE_NEXT(h);
      if (!q->prefix.type || net_equal(&q->prefix, &h->net))
	damping_apply(cli, q, r->d, h);
    }
    damping_unlink(q);
  }

  if (q->clear)
    cli_printf(cli, 26, "Cleared %u damping record%s", q->matched, q->matched == 1 ? "" : "s");
  else
  {
    if (!q->matched)
      cli_printf(cli, -1029, "No damping history");
    cli_printf(cli, 0, "");
  }
  damping_cleanup(cli);
}

void
bgp_damping_cmd(struct proto *P, const net_addr *n, u64 path_id, bool clear)
{
  if (clear && cli_access_restricted())
    return;

  bool exact = path_id <= UINT32_MAX;
  if (exact && !n->type)
    cf_error("A path ID requires a prefix");

  struct bgp_proto *p = (void *) P;
  struct bgp_channel *c;
  struct damping_query *q = cfg_allocz(sizeof(*q));
  q->prefix = *n;
  q->clear = clear;
  bool active = false;

  BGP_WALK_CHANNELS(p, c)
  {
    struct bgp_damping *d = c->damping;
    if (!d || (n->type && (n->type != c->c.net_type)))
      continue;

    active = true;
    if (n->type && (exact || !c->add_path_rx))
    {
      struct damping_entry *h = HASH_FIND(d->history, DH, n, exact ? (u32) path_id : 0);
      if (h)
	damping_apply(this_cli, q, d, h);
      continue;
    }

    struct damping_reader *r = cfg_allocz(sizeof(*r));
    r->d = d;
    r->position = HEAD(d->entries);
    r->next = q->reader;
    q->reader = r;
    add_tail(&d->readers, &r->n);
  }

  if (!active)
  {
    cli_msg(8005, "No active damping channel for %s", P->name);
    return;
  }

  this_cli->rover = q;
  this_cli->cont = damping_continue;
  this_cli->cleanup = damping_cleanup;
}
