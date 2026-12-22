/*
 * BIRD -- Compact BGP import tables
 *
 * Can be freely distributed and used under the terms of the GNU GPL.
 */

#include "nest/bird.h"
#include "nest/route.h"
#include "nest/protocol.h"
#include "nest/rt-index.h"
#include "nest/rt-compact.h"

#define HEAD_PAGE_BITS 7
#define HEAD_PAGE_SIZE (1U << HEAD_PAGE_BITS)

struct rt_compact_heads {
  uint count;
  u32 head[HEAD_PAGE_SIZE];
};

struct rt_compact {
  struct channel *owner;
  rtable *master;
  struct rt_prefixes *prefixes;
  struct rt_pages routes;
  struct rt_compact_heads **heads;
  uint size, used;
  list readers;
};

static inline u32 *
compact_head(rtable *tab, u32 prefix)
{
  struct rt_compact *s = tab->compact;
  uint index = prefix >> HEAD_PAGE_BITS;
  struct rt_compact_heads *page = index < s->size ? s->heads[index] : NULL;
  return page ? &page->head[prefix % HEAD_PAGE_SIZE] : NULL;
}

struct rt_compact_route *
rt_compact_entry(rtable *tab, u32 id)
{
  return rt_pages_get(&tab->compact->routes, id);
}

void
rt_compact_setup(rtable *tab, struct channel *c)
{
  struct rt_compact *s = tab->compact = mb_allocz(tab->rp, sizeof(*s));
  s->owner = c;
  s->master = c->table;
  rt_lock_table(s->master);
  s->prefixes = rt_prefixes_lock(s->master);
  s->size = 8;
  s->heads = mb_allocz(tab->rp, s->size * sizeof(*s->heads));
  rt_pages_init(&s->routes, tab->rp, sizeof(struct rt_compact_route));
  init_list(&s->readers);
}

void
rt_compact_destroy(rtable *tab)
{
  struct rt_compact *s = tab->compact;
  ASSERT(!tab->rt_count && EMPTY_LIST(s->readers));
  rt_prefixes_unlock(s->prefixes);
  rt_unlock_table(s->master);
}

u32
rt_compact_prefix(rtable *tab, const net_addr *addr)
{
  u32 prefix = rt_prefix_find(tab->compact->prefixes, addr);
  u32 *head = prefix ? compact_head(tab, prefix) : NULL;
  return head && *head ? prefix : 0;
}

/* Reserve a reference only if this channel has no routes for the key yet.
 * The caller transfers it to the new head or releases it on rejection. */
u32
rt_compact_acquire(rtable *tab, const net_addr *addr, bool *new_prefix)
{
  struct rt_prefixes *prefixes = tab->compact->prefixes;
  u32 prefix = rt_prefix_get(prefixes, addr);
  const u32 *head = compact_head(tab, prefix);
  *new_prefix = !head || !*head;
  if (!*new_prefix)
    rt_prefix_put(prefixes, prefix);
  return prefix;
}

void
rt_compact_release(rtable *tab, u32 prefix)
{
  rt_prefix_put(tab->compact->prefixes, prefix);
}

u32
rt_compact_route(rtable *tab, const net_addr *addr)
{
  net_addr key;
  net_copy(&key, addr);

  do
  {
    u32 prefix = rt_compact_prefix(tab, &key);
    if (prefix)
      return prefix;
    if (!key.pxlen)
      return 0;

    key.pxlen--;
    if (key.type == NET_IP4)
      ip4_clrbit(&((net_addr_ip4 *) &key)->prefix, key.pxlen);
    else
      ip6_clrbit(&((net_addr_ip6 *) &key)->prefix, key.pxlen);
  }
  while (1);
}

u32 *
rt_compact_find(rtable *tab, u32 prefix, struct rte_src *src)
{
  u32 *pos = prefix ? compact_head(tab, prefix) : NULL;
  for (; pos && *pos; pos = &rt_compact_entry(tab, *pos)->next)
    if (rt_compact_entry(tab, *pos)->src == src)
      break;
  return pos;
}

u32
rt_compact_insert(rtable *tab, u32 prefix, u32 *pos, const rte *r)
{
  struct rt_compact *s = tab->compact;
  if (!pos)
  {
    uint index = prefix >> HEAD_PAGE_BITS;
    if (index >= s->size)
    {
      uint old_size = s->size;
      while (index >= s->size)
	s->size *= 2;
      s->heads = mb_realloc(s->heads, s->size * sizeof(*s->heads));
      memset(s->heads + old_size, 0, (s->size - old_size) * sizeof(*s->heads));
    }

    if (!s->heads[index])
    {
      s->heads[index] = mb_allocz(tab->rp, sizeof(**s->heads));
      s->used++;
    }
    s->heads[index]->count++;
    pos = compact_head(tab, prefix);
    ASSERT(!*pos);
    tab->fib.entries++;
  }

  u32 id = rt_pages_alloc(&s->routes);
  *pos = id;
  *rt_compact_entry(tab, id) = (struct rt_compact_route) {
    .attrs = rta_clone(r->attrs), .src = r->src, .lastmod = current_time(),
    .flags = r->flags & ~REF_COW, .pflags = r->pflags,
  };
  rt_lock_source(r->src);
  tab->rt_count++;
  return id;
}

void
rt_compact_remove(rtable *tab, u32 prefix, u32 *pos)
{
  struct rt_compact *s = tab->compact;
  u32 id = *pos;
  struct rt_compact_route *r = rt_compact_entry(tab, id);
  struct rt_compact_iter *it;

  WALK_LIST(it, s->readers)
    if (it->route == id)
    {
      it->route = r->next;
      if (!it->route)
	it->prefix++;
    }

  *pos = r->next;
  rt_unlock_source(r->src);
  rta_free(r->attrs);
  rt_pages_release(&s->routes, id);
  tab->rt_count--;

  if (!*compact_head(tab, prefix))
  {
    uint index = prefix >> HEAD_PAGE_BITS;
    struct rt_compact_heads *page = s->heads[index];
    if (!--page->count)
    {
      mb_free(page);
      s->heads[index] = NULL;
      s->used--;
    }
    tab->fib.entries--;
    rt_prefix_put(s->prefixes, prefix);
  }
}

void
rt_compact_view(rtable *tab, u32 prefix, u32 id, struct rt_compact_view *view)
{
  STATIC_ASSERT(sizeof(net) == OFFSETOF(net, n.addr));
  struct rt_compact_route *r = rt_compact_entry(tab, id);
  net *n = &view->network;
  *n = (net) { .routes = &view->route };
  net_copy(n->n.addr, rt_prefix_addr(tab->compact->prefixes, prefix));
  view->route = (rte) {
    .net = n, .src = r->src, .sender = tab->compact->owner,
    .attrs = r->attrs, .id = id, .flags = r->flags | REF_COW,
    .pflags = r->pflags, .lastmod = r->lastmod,
  };
}

void
rt_compact_iter_start(rtable *tab, struct rt_compact_iter *it)
{
  *it = (struct rt_compact_iter) { .prefix = 1 };
  add_tail(&tab->compact->readers, &it->n);
}

void
rt_compact_iter_stop(struct rt_compact_iter *it)
{
  rem_node(&it->n);
}

bool
rt_compact_next(rtable *tab, struct rt_compact_iter *it, u32 *prefix, u32 *id)
{
  struct rt_compact *s = tab->compact;
  while (!it->route)
  {
    uint index = it->prefix >> HEAD_PAGE_BITS;
    if (index >= s->size)
      return false;

    struct rt_compact_heads *page = s->heads[index];
    if (!page)
    {
      it->prefix = (index + 1) << HEAD_PAGE_BITS;
      continue;
    }

    it->route = page->head[it->prefix % HEAD_PAGE_SIZE];
    if (!it->route)
      it->prefix++;
  }

  *prefix = it->prefix;
  *id = it->route;
  it->route = rt_compact_entry(tab, *id)->next;
  if (!it->route)
    it->prefix++;

  return true;
}

void
rt_compact_refresh(rtable *tab)
{
  struct rt_compact_iter it;
  u32 prefix, id;
  rt_compact_iter_start(tab, &it);
  while (rt_compact_next(tab, &it, &prefix, &id))
    rt_compact_entry(tab, id)->flags |= REF_STALE;
  rt_compact_iter_stop(&it);
}

void
rt_compact_prune(rtable *tab, bool all)
{
  struct rt_compact_iter it;
  u32 prefix, id;
  rt_compact_iter_start(tab, &it);
  while (rt_compact_next(tab, &it, &prefix, &id))
  {
    struct rt_compact_route *r = rt_compact_entry(tab, id);
    if (all || (r->flags & (REF_STALE | REF_DISCARD)))
    {
      if (!EMPTY_LIST(tab->channels))
      {
	struct rt_compact_view view;
	rt_compact_view(tab, prefix, id, &view);
	view.network.routes = NULL;
	rt_prune_import_notify(tab, &view.route, all);
      }
      rt_compact_remove(tab, prefix, rt_compact_find(tab, prefix, r->src));
    }
  }
  rt_compact_iter_stop(&it);
}

size_t
rt_compact_size(rtable *tab)
{
  struct rt_compact *s = tab->compact;
  return rt_pages_size(&s->routes) + mb_allocated_size(s->size * sizeof(*s->heads)) +
    s->used * mb_allocated_size(sizeof(**s->heads));
}
