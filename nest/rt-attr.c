/*
 *	BIRD -- Route Attribute Cache
 *
 *	(c) 1998--2000 Martin Mares <mj@ucw.cz>
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

/**
 * DOC: Route attribute cache
 *
 * Each route entry carries a set of route attributes. Several of them
 * vary from route to route, but most attributes are usually common
 * for a large number of routes. To conserve memory, we've decided to
 * store only the varying ones directly in the &rte and hold the rest
 * in a special structure called &rta which is shared among all the
 * &rte's with these attributes.
 *
 * Each &rta contains all the static attributes of the route (i.e.,
 * those which are always present) as structure members and a list of
 * dynamic attributes represented by a linked list of &ea_list
 * structures, each of them consisting of an array of &eattr's containing
 * the individual attributes. An attribute can be specified more than once
 * in the &ea_list chain and in such case the first occurrence overrides
 * the others. This semantics is used especially when someone (for example
 * a filter) wishes to alter values of several dynamic attributes, but
 * it wants to preserve the original attribute lists maintained by
 * another module.
 *
 * Each &eattr contains an attribute identifier (split to protocol ID and
 * per-protocol attribute ID), protocol dependent flags, a type code (consisting
 * of several bit fields describing attribute characteristics) and either an
 * embedded 32-bit value or a pointer to a &adata structure holding attribute
 * contents.
 *
 * There exist two variants of &rta's -- cached and un-cached ones. Un-cached
 * &rta's can have arbitrarily complex structure of &ea_list's and they
 * can be modified by any module in the route processing chain. Cached
 * &rta's have their attribute lists normalized (that means at most one
 * &ea_list is present and its values are sorted in order to speed up
 * searching), they are stored in a hash table to make fast lookup possible
 * and they are provided with a use count to allow sharing.
 *
 * Routing tables always contain only cached &rta's.
 */

#include <errno.h>
#include "nest/bird.h"
#include "nest/route.h"
#include "nest/protocol.h"
#include "nest/iface.h"
#include "nest/cli.h"
#include "nest/attrs.h"
#include "lib/alloca.h"
#include "lib/hash.h"
#include "lib/idm.h"
#include "lib/resource.h"
#include "lib/string.h"

#ifdef CONFIG_BGP
#include "proto/bgp/bgp.h"
#endif

#include <stddef.h>

const adata null_adata;		/* adata of length 0 */

const char * const rta_src_names[RTS_MAX] = {
  [RTS_STATIC]		= "static",
  [RTS_INHERIT]		= "inherit",
  [RTS_DEVICE]		= "device",
  [RTS_STATIC_DEVICE]	= "static-device",
  [RTS_REDIRECT]	= "redirect",
  [RTS_RIP]		= "RIP",
  [RTS_OSPF]		= "OSPF",
  [RTS_OSPF_IA]		= "OSPF-IA",
  [RTS_OSPF_EXT1]	= "OSPF-E1",
  [RTS_OSPF_EXT2]	= "OSPF-E2",
  [RTS_BGP]		= "BGP",
  [RTS_PIPE]		= "pipe",
  [RTS_BABEL]		= "Babel",
  [RTS_RPKI]		= "RPKI",
  [RTS_PERF]		= "Perf",
  [RTS_L3VPN]		= "L3VPN",
  [RTS_AGGREGATED]	= "aggregated",
  [RTS_BRIDGE]		= "bridge",
  [RTS_EVPN]		= "EVPN",
};

const char * rta_dest_names[RTD_MAX] = {
  [RTD_NONE]		= "",
  [RTD_UNICAST]		= "unicast",
  [RTD_BLACKHOLE]	= "blackhole",
  [RTD_UNREACHABLE]	= "unreachable",
  [RTD_PROHIBIT]	= "prohibited",
};

pool *rta_pool;

static slab *rta_slab_[4];
static slab *nexthop_slab_[4];
static slab *rte_src_slab;

static struct idm src_ids;
#define SRC_ID_INIT_SIZE 4

/* rte source hash */

#define RSH_KEY(n)		n->proto, n->private_id
#define RSH_NEXT(n)		n->next
#define RSH_EQ(p1,n1,p2,n2)	p1 == p2 && n1 == n2
#define RSH_FN(p,n)		p->hash_key ^ u64_hash(n)

#define RSH_REHASH		rte_src_rehash
#define RSH_PARAMS		/2, *2, 1, 1, 8, 20
#define RSH_INIT_ORDER		6

static HASH(struct rte_src) src_hash;

static void
rte_src_init(void)
{
  rte_src_slab = sl_new(rta_pool, sizeof(struct rte_src));

  idm_init(&src_ids, rta_pool, SRC_ID_INIT_SIZE);

  HASH_INIT(src_hash, rta_pool, RSH_INIT_ORDER);
}


HASH_DEFINE_REHASH_FN(RSH, struct rte_src)

struct rte_src *
rt_find_source(struct proto *p, u64 id)
{
  return HASH_FIND(src_hash, RSH, p, id);
}

struct rte_src *
rt_get_source(struct proto *p, u64 id)
{
  struct rte_src *src = rt_find_source(p, id);

  if (src)
    return src;

  src = sl_allocz(rte_src_slab);
  src->proto = p;
  src->private_id = id;
  src->global_id = idm_alloc(&src_ids);
  src->uc = 0;

  HASH_INSERT2(src_hash, RSH, rta_pool, src);

  return src;
}

void
rt_prune_sources(void)
{
  HASH_WALK_FILTER(src_hash, next, src, sp)
  {
    if (src->uc == 0)
    {
      HASH_DO_REMOVE(src_hash, RSH, sp);
      idm_free(&src_ids, src->global_id);
      sl_free(src);
    }
  }
  HASH_WALK_FILTER_END;

  HASH_MAY_RESIZE_DOWN(src_hash, RSH, rta_pool);
}


/*
 *	Multipath Next Hop
 */

static inline u32
nexthop_hash(struct nexthop *x)
{
  u32 h = 0;
  for (; x; x = x->next)
  {
    h ^= ipa_hash(x->gw) ^ (h << 5) ^ (h >> 9);

    for (int i = 0; i < x->labels; i++)
      h ^= x->label[i] ^ (h << 6) ^ (h >> 7);
  }

  return h;
}

static inline int
nexthop_equal_1(struct nexthop *x, struct nexthop *y)
{
  if (!ipa_equal(x->gw, y->gw) || (x->iface != y->iface) ||
      (x->flags != y->flags) || (x->weight != y->weight) ||
      (x->labels != y->labels))
    return 0;

  for (int i = 0; i < x->labels; i++)
    if (x->label[i] != y->label[i])
      return 0;

  return 1;
}

int
nexthop_equal_(struct nexthop *x, struct nexthop *y)
{
  /* Like nexthop_same(), but ignores difference between local labels and labels from hostentry */

  for (; x && y; x = x->next, y = y->next)
    if (!nexthop_equal_1(x, y))
      return 0;

  return x == y;
}

int
nexthop__same(struct nexthop *x, struct nexthop *y)
{
  for (; x && y; x = x->next, y = y->next)
    if (!nexthop_equal_1(x, y) ||
	(x->labels_orig != y->labels_orig))
      return 0;

  return x == y;
}

static int
nexthop_compare_node(const struct nexthop *x, const struct nexthop *y)
{
  int r;

  if (!x)
    return 1;

  if (!y)
    return -1;

  /* Should we also compare flags ? */

  r = ((int) y->weight) - ((int) x->weight);
  if (r)
    return r;

  r = ipa_compare(x->gw, y->gw);
  if (r)
    return r;

  r = ((int) y->labels) - ((int) x->labels);
  if (r)
    return r;

  for (int i = 0; i < y->labels; i++)
  {
    r = ((int) y->label[i]) - ((int) x->label[i]);
    if (r)
      return r;
  }

  return ((int) x->iface->index) - ((int) y->iface->index);
}

static inline struct nexthop *
nexthop_copy_node(const struct nexthop *src, linpool *lp)
{
  struct nexthop *n = lp_alloc(lp, nexthop_size(src));

  memcpy(n, src, nexthop_size(src));
  n->next = NULL;

  return n;
}

/**
 * nexthop_merge - merge nexthop lists
 * @x: list 1
 * @y: list 2
 * @rx: reusability of list @x
 * @ry: reusability of list @y
 * @max: max number of nexthops
 * @lp: linpool for allocating nexthops
 *
 * The nexthop_merge() function takes two nexthop lists @x and @y and merges them,
 * eliminating possible duplicates. The input lists must be sorted and the
 * result is sorted too. The number of nexthops in result is limited by @max.
 * New nodes are allocated from linpool @lp.
 *
 * The arguments @rx and @ry specify whether corresponding input lists may be
 * consumed by the function (i.e. their nodes reused in the resulting list), in
 * that case the caller should not access these lists after that. To eliminate
 * issues with deallocation of these lists, the caller should use some form of
 * bulk deallocation (e.g. stack or linpool) to free these nodes when the
 * resulting list is no longer needed. When reusability is not set, the
 * corresponding lists are not modified nor linked from the resulting list.
 */
struct nexthop *
nexthop_merge(struct nexthop *x, struct nexthop *y, int rx, int ry, int max, linpool *lp)
{
  struct nexthop *root = NULL;
  struct nexthop **n = &root;

  while ((x || y) && max--)
  {
    int cmp = nexthop_compare_node(x, y);

    if (cmp < 0)
    {
      ASSUME(x);
      *n = rx ? x : nexthop_copy_node(x, lp);
      x = x->next;
    }
    else if (cmp > 0)
    {
      ASSUME(y);
      *n = ry ? y : nexthop_copy_node(y, lp);
      y = y->next;
    }
    else
    {
      ASSUME(x && y);
      *n = rx ? x : (ry ? y : nexthop_copy_node(x, lp));
      x = x->next;
      y = y->next;
    }
    n = &((*n)->next);
  }
  *n = NULL;

  return root;
}

void
nexthop_insert(struct nexthop **n, struct nexthop *x)
{
  for (; *n; n = &((*n)->next))
  {
    int cmp = nexthop_compare_node(*n, x);

    if (cmp < 0)
      continue;
    else if (cmp > 0)
      break;
    else
      return;
  }

  x->next = *n;
  *n = x;
}

struct nexthop *
nexthop_sort(struct nexthop *x)
{
  struct nexthop *s = NULL;

  /* Simple insert-sort */
  while (x)
  {
    struct nexthop *n = x;
    x = n->next;
    n->next = NULL;

    nexthop_insert(&s, n);
  }

  return s;
}

int
nexthop_is_sorted(struct nexthop *x)
{
  for (; x && x->next; x = x->next)
    if (nexthop_compare_node(x, x->next) >= 0)
      return 0;

  return 1;
}

static inline slab *
nexthop_slab(struct nexthop *nh)
{
  return nexthop_slab_[MIN(nh->labels, 3)];
}

static struct nexthop *
nexthop_copy(struct nexthop *o)
{
  struct nexthop *first = NULL;
  struct nexthop **last = &first;

  for (; o; o = o->next)
    {
      struct nexthop *n = sl_allocz(nexthop_slab(o));
      n->gw = o->gw;
      n->iface = o->iface;
      n->next = NULL;
      n->flags = o->flags;
      n->weight = o->weight;
      n->labels_orig = o->labels_orig;
      n->labels = o->labels;
      for (int i=0; i<o->labels; i++)
	n->label[i] = o->label[i];

      *last = n;
      last = &(n->next);
    }

  return first;
}

static void
nexthop_free(struct nexthop *o)
{
  struct nexthop *n;

  while (o)
    {
      n = o->next;
      sl_free(o);
      o = n;
    }
}


/*
 *	Extended Attributes
 */

static inline eattr *
ea__find(ea_list *e, unsigned id)
{
  eattr *a;
  int l, r, m;

  while (e)
    {
      if (e->flags & EALF_BISECT)
	{
	  l = 0;
	  r = e->count - 1;
	  while (l <= r)
	    {
	      m = (l+r) / 2;
	      a = &e->attrs[m];
	      if (a->id == id)
		return a;
	      else if (a->id < id)
		l = m+1;
	      else
		r = m-1;
	    }
	}
      else
	for(m=0; m<e->count; m++)
	  if (e->attrs[m].id == id)
	    return &e->attrs[m];
      e = e->next;
    }
  return NULL;
}

/**
 * ea_find - find an extended attribute
 * @e: attribute list to search in
 * @id: attribute ID to search for
 *
 * Given an extended attribute list, ea_find() searches for a first
 * occurrence of an attribute with specified ID, returning either a pointer
 * to its &eattr structure or %NULL if no such attribute exists.
 */
eattr *
ea_find(ea_list *e, unsigned id)
{
  eattr *a = ea__find(e, id & EA_CODE_MASK);

  if (a && a->undef && !(id & EA_ALLOW_UNDEF))
    return NULL;
  return a;
}

/**
 * ea_walk - walk through extended attributes
 * @s: walk state structure
 * @id: start of attribute ID interval
 * @max: length of attribute ID interval
 *
 * Given an extended attribute list, ea_walk() walks through the list looking
 * for first occurrences of attributes with ID in specified interval from @id to
 * (@id + @max - 1), returning pointers to found &eattr structures, storing its
 * walk state in @s for subsequent calls.
 *
 * The function ea_walk() is supposed to be called in a loop, with initially
 * zeroed walk state structure @s with filled the initial extended attribute
 * list, returning one found attribute in each call or %NULL when no other
 * attribute exists. The extended attribute list or the arguments should not be
 * modified between calls. The maximum value of @max is 128.
 */
eattr *
ea_walk(struct ea_walk_state *s, uint id, uint max)
{
  ea_list *e = s->eattrs;
  eattr *a = s->ea;
  eattr *a_max;

  max = id + max;

  if (a)
    goto step;

  for (; e; e = e->next)
  {
    if (e->flags & EALF_BISECT)
    {
      int l, r, m;

      l = 0;
      r = e->count - 1;
      while (l < r)
      {
	m = (l+r) / 2;
	if (e->attrs[m].id < id)
	  l = m + 1;
	else
	  r = m;
      }
      a = e->attrs + l;
    }
    else
      a = e->attrs;

  step:
    a_max = e->attrs + e->count;
    for (; a < a_max; a++)
      if ((a->id >= id) && (a->id < max))
      {
	int n = a->id - id;

	if (BIT32_TEST(s->visited, n))
	  continue;

	BIT32_SET(s->visited, n);

	if (a->undef)
	  continue;

	s->eattrs = e;
	s->ea = a;
	return a;
      }
      else if (e->flags & EALF_BISECT)
	break;
  }

  return NULL;
}

/**
 * ea_get_int - fetch an integer attribute
 * @e: attribute list
 * @id: attribute ID
 * @def: default value
 *
 * This function is a shortcut for retrieving a value of an integer attribute
 * by calling ea_find() to find the attribute, extracting its value or returning
 * a provided default if no such attribute is present.
 */
uintptr_t
ea_get_int(ea_list *e, unsigned id, uintptr_t def)
{
  eattr *a = ea_find(e, id);
  if (!a)
    return def;
  return a->u.data;
}

static inline void
ea_do_sort(ea_list *e)
{
  unsigned n = e->count;
  eattr *a = e->attrs;
  eattr *b = alloca(n * sizeof(eattr));
  unsigned s, ss;

  /* We need to use a stable sorting algorithm, hence mergesort */
  do
    {
      s = ss = 0;
      while (s < n)
	{
	  eattr *p, *q, *lo, *hi;
	  p = b;
	  ss = s;
	  *p++ = a[s++];
	  while (s < n && p[-1].id <= a[s].id)
	    *p++ = a[s++];
	  if (s < n)
	    {
	      q = p;
	      *p++ = a[s++];
	      while (s < n && p[-1].id <= a[s].id)
		*p++ = a[s++];
	      lo = b;
	      hi = q;
	      s = ss;
	      while (lo < q && hi < p)
		if (lo->id <= hi->id)
		  a[s++] = *lo++;
		else
		  a[s++] = *hi++;
	      while (lo < q)
		a[s++] = *lo++;
	      while (hi < p)
		a[s++] = *hi++;
	    }
	}
    }
  while (ss);
}

/**
 * In place discard duplicates and undefs in sorted ea_list. We use stable sort
 * for this reason.
 **/
static inline void
ea_do_prune(ea_list *e)
{
  eattr *s, *d, *l, *s0;
  int i = 0;

  s = d = e->attrs;	    /* Beginning of the list. @s is source, @d is destination. */
  l = e->attrs + e->count;  /* End of the list */

  /* Walk from begin to end. */
  while (s < l)
    {
      s0 = s++;
      /* Find a consecutive block of the same attribute */
      while (s < l && s->id == s[-1].id)
	s++;

      /* Now s0 is the most recent version, s[-1] the oldest one */
      /* Drop undefs */
      if (s0->undef)
	continue;

      /* Copy the newest version to destination */
      *d = *s0;

      /* Preserve info whether it originated locally */
      d->originated = s[-1].originated;

      /* Not fresh any more, we prefer surstroemming */
      d->fresh = 0;

      /* Next destination */
      d++;
      i++;
    }

  e->count = i;
}

/**
 * ea_sort - sort an attribute list
 * @e: list to be sorted
 *
 * This function takes a &ea_list chain and sorts the attributes
 * within each of its entries.
 *
 * If an attribute occurs multiple times in a single &ea_list,
 * ea_sort() leaves only the first (the only significant) occurrence.
 */
void
ea_sort(ea_list *e)
{
  while (e)
    {
      if (!(e->flags & EALF_SORTED))
	{
	  ea_do_sort(e);
	  ea_do_prune(e);
	  e->flags |= EALF_SORTED;
	}
      if (e->count > 5)
	e->flags |= EALF_BISECT;
      e = e->next;
    }
}

/**
 * ea_scan - estimate attribute list size
 * @e: attribute list
 *
 * This function calculates an upper bound of the size of
 * a given &ea_list after merging with ea_merge().
 */
unsigned
ea_scan(ea_list *e)
{
  unsigned cnt = 0;

  while (e)
    {
      cnt += e->count;
      e = e->next;
    }
  return sizeof(ea_list) + sizeof(eattr)*cnt;
}

/**
 * ea_merge - merge segments of an attribute list
 * @e: attribute list
 * @t: buffer to store the result to
 *
 * This function takes a possibly multi-segment attribute list
 * and merges all of its segments to one.
 *
 * The primary use of this function is for &ea_list normalization:
 * first call ea_scan() to determine how much memory will the result
 * take, then allocate a buffer (usually using alloca()), merge the
 * segments with ea_merge() and finally sort and prune the result
 * by calling ea_sort().
 */
void
ea_merge(ea_list *e, ea_list *t)
{
  eattr *d = t->attrs;

  t->flags = 0;
  t->count = 0;
  t->next = NULL;
  while (e)
    {
      memcpy(d, e->attrs, sizeof(eattr)*e->count);
      t->count += e->count;
      d += e->count;
      e = e->next;
    }
}

/**
 * ea_same - compare two &ea_list's
 * @x: attribute list
 * @y: attribute list
 *
 * ea_same() compares two normalized attribute lists @x and @y and returns
 * 1 if they contain the same attributes, 0 otherwise.
 */
static inline bool
ea_attr_same(const eattr *a, const eattr *b)
{
  return a->id == b->id &&
    a->flags == b->flags &&
    a->type == b->type &&
    a->originated == b->originated &&
    a->fresh == b->fresh &&
    a->undef == b->undef &&
    ((a->type & EAF_EMBEDDED) ? a->u.data == b->u.data :
     (a->u.ptr == b->u.ptr || adata_same(a->u.ptr, b->u.ptr)));
}

struct ea_effective_iter {
  const eattr *next, *end, *base, *base_end;
};

static inline struct ea_effective_iter
ea_effective_begin(ea_list *list)
{
  struct ea_effective_iter it = { .next = list->attrs, .end = list->attrs + list->count };
  if (list->flags & EALF_DELTA)
  {
    it.base = list->next->attrs;
    it.base_end = it.base + list->next->count;
  }
  return it;
}

static inline const eattr *
ea_effective_next(struct ea_effective_iter *it)
{
  while (it->next != it->end)
  {
    const eattr *a = it->next;
    if ((it->base != it->base_end) && (it->base->id < a->id))
      return it->base++;
    it->next++;
    if ((it->base != it->base_end) && (it->base->id == a->id))
      it->base++;
    if (!a->undef)
      return a;
  }
  return (it->base != it->base_end) ? it->base++ : NULL;
}

int
ea_same(ea_list *x, ea_list *y)
{
  if (x == y)
    return 1;
  if (!x || !y)
    return 0;

  if (!((x->flags | y->flags) & EALF_DELTA))
  {
    ASSERT(!x->next && !y->next);
    if (x->count != y->count)
      return 0;
    for (uint i = 0; i < x->count; i++)
      if (!ea_attr_same(x->attrs + i, y->attrs + i))
	return 0;
    return 1;
  }

  struct ea_effective_iter a = ea_effective_begin(x), b = ea_effective_begin(y);
  while (1)
  {
    const eattr *left = ea_effective_next(&a), *right = ea_effective_next(&b);
    if (!left || !right)
      return left == right;
    if (!ea_attr_same(left, right))
      return 0;
  }
}

/* Attribute lists and small attribute payloads mostly have a few common
 * sizes. Slabs avoid a separate resource header for every cached object. */
#define EA_SLAB_STEP 16
#define EA_SLAB_MAX 512
static slab *ea_slabs[EA_SLAB_MAX / EA_SLAB_STEP];

static inline uint
ea_slab_size(uint size)
{
  return (size <= EA_SLAB_MAX) ? BIRD_ALIGN(size, EA_SLAB_STEP) : 0;
}

static inline size_t
ea_allocation_size(uint size)
{
  return ea_slab_size(size) ?: mb_allocated_size(size);
}

static void *
ea_allocate(uint size)
{
  uint rounded = ea_slab_size(size);
  if (!rounded)
    return mb_alloc(rta_pool, size);

  slab **s = ea_slabs + rounded / EA_SLAB_STEP - 1;
  if (!*s)
    *s = sl_new(rta_pool, rounded);
  return sl_alloc(*s);
}

static inline void
ea_release(void *data, uint slab_size)
{
  if (slab_size)
    sl_free(data);
  else
    mb_free(data);
}

#ifdef CONFIG_BGP

/* The normalized list owns one reference to each shared value it uses. */
struct ea_shared_data {
  struct ea_shared_data *next;
  uint refs;
  uint hash;
  uint id;
  adata value;
};

#define ESH_KEY(n)		n->id, n->hash, &n->value
#define ESH_NEXT(n)		n->next
#define ESH_EQ(i1,h1,a1,i2,h2,a2) ((i1) == (i2) && (h1) == (h2) && adata_same((a1), (a2)))
#define ESH_FN(id,hash,ad)	(hash)
#define ESH_REHASH		ea_shared_rehash
#define ESH_PARAMS		/4, *2, 1, 1, 6, 22

static HASH(struct ea_shared_data) ea_shared_hash;
HASH_DEFINE_REHASH_FN(ESH, struct ea_shared_data)

static inline int
ea_share_value(const eattr *a)
{
  switch (a->id)
  {
  case EA_CODE(PROTOCOL_BGP, BA_COMMUNITY):
    return a->type == EAF_TYPE_INT_SET;
  case EA_CODE(PROTOCOL_BGP, BA_LARGE_COMMUNITY):
    return a->type == EAF_TYPE_LC_SET;
  case EA_CODE(PROTOCOL_BGP, BA_AS_PATH):
    return a->type == EAF_TYPE_AS_PATH;
  case EA_CODE(PROTOCOL_BGP, BA_EXT_COMMUNITY):
    return a->type == EAF_TYPE_EC_SET;
  case EA_CODE(PROTOCOL_BGP, BA_NEXT_HOP):
    return (a->type == EAF_TYPE_IP_ADDRESS) &&
      ((a->u.ptr->length == sizeof(ip_addr)) || (a->u.ptr->length == 2 * sizeof(ip_addr)));
  default:
    return 0;
  }
}

static const adata *
ea_shared_get(uint id, const adata *ad)
{
  uint hash = mem_hash(ad->data, ad->length) ^ u32_hash(id);
  struct ea_shared_data *s = HASH_FIND(ea_shared_hash, ESH, id, hash, ad);

  if (!s)
  {
    s = ea_allocate(sizeof(*s) + ad->length);
    s->refs = 0;
    s->id = id;
    s->hash = hash;
    s->value.length = ad->length;
    memcpy(s->value.data, ad->data, ad->length);
    HASH_INSERT2(ea_shared_hash, ESH, rta_pool, s);
  }

  s->refs++;
  return &s->value;
}

static void
ea_shared_put(const adata *ad)
{
  struct ea_shared_data *s = SKIP_BACK(struct ea_shared_data, value, (adata *) ad);
  if (--s->refs)
    return;

  HASH_REMOVE2(ea_shared_hash, ESH, rta_pool, s);
  ea_release(s, ea_slab_size(sizeof(*s) + ad->length));
}

#endif

struct ea_cached {
  struct ea_cached *next;
  uint refs, hash;
  ea_list list;
};

#define EAC_KEY(n)		(n)->hash, &(n)->list
#define EAC_NEXT(n)		(n)->next
#define EAC_EQ(h1,a1,h2,a2)	((h1) == (h2) && ea_same((a1), (a2)))
#define EAC_FN(hash,ea)		(hash)
#define EAC_REHASH		ea_cached_rehash
#define EAC_PARAMS		/4, *2, 1, 1, 6, 22

static HASH(struct ea_cached) ea_cached_hash;
HASH_DEFINE_REHASH_FN(EAC, struct ea_cached)

static inline struct ea_cached *
ea_cached_entry(ea_list *list)
{
  ASSERT(list->flags & EALF_CACHED);
  return SKIP_BACK(struct ea_cached, list, list);
}

static uint
ea_storage_size(const ea_list *list)
{
  uint size = sizeof(struct ea_cached) + sizeof(eattr) * list->count;
  for (uint i = 0; i < list->count; i++)
  {
    const eattr *a = &list->attrs[i];
    if ((a->type & EAF_EMBEDDED) || a->undef)
      continue;
#ifdef CONFIG_BGP
    if (ea_share_value(a))
      continue;
#endif
    size += BIRD_ALIGN(sizeof(struct adata) + a->u.ptr->length, EA_DATA_ALIGN);
  }
  return size;
}

#ifdef CONFIG_BGP

static uint
ea_make_delta(ea_list *full, ea_list *base, eattr *delta)
{
  uint j = 0, k = 0, count = 0;
  while ((j < full->count) || (k < base->count))
  {
    const eattr *a = j < full->count ? full->attrs + j : NULL;
    const eattr *b = k < base->count ? base->attrs + k : NULL;
    if (a && b && (a->id == b->id))
    {
      j++;
      k++;
      if (ea_attr_same(a, b))
	continue;
    }
    else if (a && (!b || (a->id < b->id)))
      j++;
    else
    {
      a = NULL;
      k++;
    }

    uint id = (a ?: b)->id;
    if ((id != EA_CODE(PROTOCOL_BGP, BA_LOCAL_PREF)) &&
	(id != EA_CODE(PROTOCOL_BGP, BA_LARGE_COMMUNITY)))
      return 0;

    delta[count++] = a ? *a : (eattr) {
      .id = id, .type = EAF_TYPE_INT, .undef = 1, .originated = b->originated,
    };
  }
  return count;
}

#endif

static ea_list *
ea_list_copy(ea_list *o, uint hash, ea_list *base UNUSED)
{
  if (!o)
    return NULL;

  struct ea_cached *cached = HASH_FIND(ea_cached_hash, EAC, hash, o);
  if (cached)
  {
    cached->refs++;
    return &cached->list;
  }

  uint size = ea_storage_size(o);
#ifdef CONFIG_BGP
  struct {
    ea_list list;
    eattr deltas[2];
  } delta;
  if (base && (base->flags & EALF_CACHED))
  {
    if (base->flags & EALF_DELTA)
      base = base->next;

    delta.list = (ea_list) { .next = base, .flags = EALF_SORTED | EALF_DELTA,
			     .bgp_community_flags = base->bgp_community_flags,
			     .count = ea_make_delta(o, base, delta.deltas) };
    if (delta.list.count && (ea_allocation_size(ea_storage_size(&delta.list)) < ea_allocation_size(size)))
    {
      o = &delta.list;
      size = ea_storage_size(o);
      ea_cached_entry(base)->refs++;
    }
  }
#endif

  cached = ea_allocate(size);
  cached->refs = 1;
  cached->hash = hash;
  ea_list *n = &cached->list;
  uint header = sizeof(ea_list) + sizeof(eattr) * o->count;
  memcpy(n, o, header);
  n->flags |= EALF_CACHED;
  n->cache_size = ea_slab_size(size);
  if (!(n->flags & EALF_DELTA))
    n->bgp_community_flags = 0;

  byte *data = ((byte *) n) + header;
  for (uint i = 0; i < n->count; i++)
  {
    eattr *a = n->attrs + i;
    if ((a->type & EAF_EMBEDDED) || a->undef)
      continue;

#ifdef CONFIG_BGP
    if ((a->id == EA_CODE(PROTOCOL_BGP, BA_COMMUNITY)) && (a->type == EAF_TYPE_INT_SET))
      n->bgp_community_flags = bgp_community_flags(a->u.ptr);

    if (ea_share_value(a))
    {
      a->u.ptr = ea_shared_get(a->id, a->u.ptr);
      continue;
    }
#endif
    uint len = sizeof(struct adata) + a->u.ptr->length;
    memcpy(data, a->u.ptr, len);
    a->u.ptr = (struct adata *) data;
    data += BIRD_ALIGN(len, EA_DATA_ALIGN);
  }
  ASSERT(data == ((byte *) cached) + size);
  HASH_INSERT2(ea_cached_hash, EAC, rta_pool, cached);
  return n;
}

static void
ea_free(ea_list *list)
{
  if (!list)
    return;

  struct ea_cached *cached = ea_cached_entry(list);
  if (--cached->refs)
    return;

  HASH_REMOVE2(ea_cached_hash, EAC, rta_pool, cached);
#ifdef CONFIG_BGP
  for (uint i = 0; i < list->count; i++)
    if (!list->attrs[i].undef && ea_share_value(&list->attrs[i]))
      ea_shared_put(list->attrs[i].u.ptr);
#endif
  if (list->flags & EALF_DELTA)
    ea_free(list->next);
  ea_release(cached, list->cache_size);
}

static int
get_generic_attr(const eattr *a, byte **buf, int buflen)
{
  byte *end = (*buf) + buflen;

  switch (a->id)
  {
  case EA_GEN_IGP_METRIC:
    *buf += bsprintf(*buf, "igp_metric");
    return GA_NAME;

  case EA_MPLS_LABEL:
    *buf += bsprintf(*buf, "mpls_label");
    return GA_NAME;

  case EA_MPLS_POLICY:
    *buf += bsprintf(*buf, "mpls_policy");
    return GA_NAME;

  case EA_MPLS_CLASS:
    *buf += bsprintf(*buf, "mpls_class");
    return GA_NAME;

  case EA_ASPA_PROVIDERS:
    *buf += bsprintf(*buf, "aspa_providers");
    *(*buf)++ = ':';
    *(*buf)++ = ' ';
    *buf += int_set_format(a->u.ptr, ISF_NUMBERS, -1, *buf, end - *buf);
    return GA_FULL;

  case EA_EVPN_ESI:
    if (a->u.ptr->length == 10)
      *buf += bsprintf(*buf, "evpn_esi: %10b", a->u.ptr->data);
    else
      *buf += bsprintf(*buf, "evpn_esi: <invalid>");
    return GA_FULL;

  default:
    return GA_UNKNOWN;
  }
}

void
ea_format_bitfield(const struct eattr *a, byte *buf, int bufsize, const char **names, int min, int max)
{
  byte *bound = buf + bufsize - 32;
  u32 data = a->u.data;
  int i;

  for (i = min; i < max; i++)
    if ((data & (1u << i)) && names[i])
    {
      if (buf > bound)
      {
	strcpy(buf, " ...");
	return;
      }

      buf += bsprintf(buf, " %s", names[i]);
      data &= ~(1u << i);
    }

  if (data)
    bsprintf(buf, " %08x", data);

  return;
}

static inline void
opaque_format(const struct adata *ad, byte *buf, uint size)
{
  byte *bound = buf + size - 10;
  uint i;

  for(i = 0; i < ad->length; i++)
    {
      if (buf > bound)
	{
	  strcpy(buf, " ...");
	  return;
	}
      if (i)
	*buf++ = ' ';

      buf += bsprintf(buf, "%02x", ad->data[i]);
    }

  *buf = 0;
  return;
}

static inline void
ea_show_int_set(struct cli *c, const struct adata *ad, int way, byte *pos, byte *buf, byte *end)
{
  int i = int_set_format(ad, way, 0, pos, end - pos);
  cli_printf(c, -1012, "\t%s", buf);
  while (i)
    {
      i = int_set_format(ad, way, i, buf, end - buf - 1);
      cli_printf(c, -1012, "\t\t%s", buf);
    }
}

static inline void
ea_show_ec_set(struct cli *c, const struct adata *ad, byte *pos, byte *buf, byte *end)
{
  int i = ec_set_format(ad, 0, pos, end - pos);
  cli_printf(c, -1012, "\t%s", buf);
  while (i)
    {
      i = ec_set_format(ad, i, buf, end - buf - 1);
      cli_printf(c, -1012, "\t\t%s", buf);
    }
}

static inline void
ea_show_lc_set(struct cli *c, const struct adata *ad, byte *pos, byte *buf, byte *end)
{
  int i = lc_set_format(ad, 0, pos, end - pos);
  cli_printf(c, -1012, "\t%s", buf);
  while (i)
    {
      i = lc_set_format(ad, i, buf, end - buf - 1);
      cli_printf(c, -1012, "\t\t%s", buf);
    }
}

/**
 * ea_show - print an &eattr to CLI
 * @c: destination CLI
 * @e: attribute to be printed
 *
 * This function takes an extended attribute represented by its &eattr
 * structure and prints it to the CLI according to the type information.
 *
 * If the protocol defining the attribute provides its own
 * get_attr() hook, it's consulted first.
 */
void
ea_show(struct cli *c, const eattr *e)
{
  struct protocol *p;
  int status = GA_UNKNOWN;
  const struct adata *ad = (e->type & EAF_EMBEDDED) ? NULL : e->u.ptr;
  byte buf[CLI_MSG_SIZE];
  byte *pos = buf, *end = buf + sizeof(buf);

  if (EA_IS_CUSTOM(e->id))
    {
      const char *name = ea_custom_name(e->id);
      if (name)
        {
	  pos += bsprintf(pos, "%s", name);
	  status = GA_NAME;
	}
      else
	pos += bsprintf(pos, "%02x.", EA_PROTO(e->id));
    }
  else if (p = class_to_protocol[EA_PROTO(e->id)])
    {
      pos += bsprintf(pos, "%s.", p->name);
      if (p->get_attr)
	status = p->get_attr(e, pos, end - pos);
      pos += strlen(pos);
    }
  else if (EA_PROTO(e->id))
    pos += bsprintf(pos, "%02x.", EA_PROTO(e->id));
  else
    status = get_generic_attr(e, &pos, end - pos);

  if (status < GA_NAME)
    pos += bsprintf(pos, "%02x", EA_ID(e->id));
  if (status < GA_FULL)
    {
      *pos++ = ':';
      *pos++ = ' ';

      if (e->undef)
	bsprintf(pos, "undefined");
      else
      switch (e->type & EAF_TYPE_MASK)
	{
	case EAF_TYPE_INT:
	  bsprintf(pos, "%u", e->u.data);
	  break;
	case EAF_TYPE_OPAQUE:
	  opaque_format(ad, pos, end - pos);
	  break;
	case EAF_TYPE_IP_ADDRESS:
	  bsprintf(pos, "%I", *(ip_addr *) ad->data);
	  break;
	case EAF_TYPE_MAC_ADDRESS:
	  bsprintf(pos, "%6b", ad->data);
	  break;
	case EAF_TYPE_ROUTER_ID:
	  bsprintf(pos, "%R", e->u.data);
	  break;
	case EAF_TYPE_AS_PATH:
	  as_path_format(ad, pos, end - pos);
	  break;
	case EAF_TYPE_BITFIELD:
	  bsprintf(pos, "%08x", e->u.data);
	  break;
	case EAF_TYPE_INT_SET:
	  ea_show_int_set(c, ad, ISF_COMMUNITY_LIST, pos, buf, end);
	  return;
	case EAF_TYPE_EC_SET:
	  ea_show_ec_set(c, ad, pos, buf, end);
	  return;
	case EAF_TYPE_LC_SET:
	  ea_show_lc_set(c, ad, pos, buf, end);
	  return;
	case EAF_TYPE_STRING:
	  bsnprintf(pos, end - pos, "%s", (const char *) ad->data);
	  break;
	default:
	  bsprintf(pos, "<type %02x>", e->type);
	}
    }

  if (status != GA_HIDDEN)
    cli_printf(c, -1012, "\t%s", buf);
}

/**
 * ea_dump - dump an extended attribute
 * @e: attribute to be dumped
 *
 * ea_dump() dumps contents of the extended attribute given to
 * the debug output.
 */
void
ea_dump(struct dump_request *dreq, ea_list *e)
{
  int i;

  if (!e)
    {
      RDUMP("NONE");
      return;
    }
  while (e)
    {
      RDUMP("[%c%c%c]",
	    (e->flags & EALF_SORTED) ? 'S' : 's',
	    (e->flags & EALF_BISECT) ? 'B' : 'b',
	    (e->flags & EALF_CACHED) ? 'C' : 'c');
      for(i=0; i<e->count; i++)
	{
	  eattr *a = &e->attrs[i];
	  RDUMP(" %02x:%02x.%02x", EA_PROTO(a->id), EA_ID(a->id), a->flags);
	  RDUMP("=%c", "?iO?I?P???S?????" [a->type & EAF_TYPE_MASK]);
	  if (a->originated)
	    RDUMP("o");
	  if (a->type & EAF_EMBEDDED)
	    RDUMP(":%08x", a->u.data);
	  else
	    {
	      int j, len = a->u.ptr->length;
	      RDUMP("[%d]:", len);
	      for(j=0; j<len; j++)
		RDUMP("%02x", a->u.ptr->data[j]);
	    }
	}
      if (e = e->next)
	RDUMP(" | ");
    }
}

/**
 * ea_hash - calculate an &ea_list hash key
 * @e: attribute list
 *
 * ea_hash() takes an extended attribute list and calculated a hopefully
 * uniformly distributed hash value from its contents.
 */
inline uint
ea_hash(ea_list *e)
{
  if (e && (e->flags & EALF_CACHED))
    return ea_cached_entry(e)->hash;

  const u64 mul = 0x68576150f3d6847;
  u64 h = 0xafcef24eda8b29;
  int i;

  if (e)			/* Assuming chain of length 1 */
    {
      for(i=0; i<e->count; i++)
	{
	  struct eattr *a = &e->attrs[i];
	  h ^= a->id; h *= mul;
	  if (a->type & EAF_EMBEDDED)
	    h ^= a->u.data;
	  else
	    {
	      const struct adata *d = a->u.ptr;
	      h ^= mem_hash(d->data, d->length);
	    }
	  h *= mul;
	}
    }
  return (h >> 32) ^ (h & 0xffffffff);
}

/**
 * ea_append - concatenate &ea_list's
 * @to: destination list (can be %NULL)
 * @what: list to be appended (can be %NULL)
 *
 * This function appends the &ea_list @what at the end of
 * &ea_list @to and returns a pointer to the resulting list.
 */
ea_list *
ea_append(ea_list *to, ea_list *what)
{
  ea_list *res;

  if (!to)
    return what;
  res = to;
  while (to->next)
    to = to->next;
  to->next = what;
  return res;
}

/*
 *	rta's
 */

static uint rta_cache_count;
static uint rta_cache_size = 32;
static uint rta_cache_limit;
static uint rta_cache_mask;
static rta **rta_hash_table;
static u64 rta_cache_generation;

static void
rta_alloc_hash(void)
{
  rta_hash_table = mb_allocz(rta_pool, sizeof(rta *) * rta_cache_size);
  if (rta_cache_size < (1U << 22))
    rta_cache_limit = rta_cache_size * 2;
  else
    rta_cache_limit = ~0;
  rta_cache_mask = rta_cache_size - 1;
}

static inline uint
rta_hash(rta *a, uint ea_key)
{
  u64 h;
  mem_hash_init(&h);
#define MIX(f) mem_hash_mix(&h, &(a->f), sizeof(a->f));
#define BMIX(f) mem_hash_mix_num(&h, a->f);
  MIX(hostentry);
  MIX(from);
  MIX(igp_metric);
  BMIX(source);
  BMIX(scope);
  BMIX(dest);
  MIX(pref);
#undef MIX

  return mem_hash_value(&h) ^ nexthop_hash(&(a->nh)) ^ ea_key;
}

static inline int
rta_same(rta *x, rta *y)
{
  return (x->source == y->source &&
	  x->scope == y->scope &&
	  x->dest == y->dest &&
	  x->pref == y->pref &&
	  x->igp_metric == y->igp_metric &&
	  ipa_equal(x->from, y->from) &&
	  x->hostentry == y->hostentry &&
	  nexthop_same(&(x->nh), &(y->nh)) &&
	  ea_same(x->eattrs, y->eattrs));
}

static inline slab *
rta_slab(rta *a)
{
  return rta_slab_[a->nh.labels > 2 ? 3 : a->nh.labels];
}

static rta *
rta_copy(rta *o, uint ea_key, ea_list *base)
{
  rta *r = sl_alloc(rta_slab(o));

  memcpy(r, o, rta_size(o));
  r->uc = 1;
  r->nh.next = nexthop_copy(o->nh.next);
  r->eattrs = ea_list_copy(o->eattrs, ea_key, base);
  return r;
}

static inline void
rta_insert(rta *r)
{
  uint h = r->hash_key & rta_cache_mask;
  r->next = rta_hash_table[h];
  rta_hash_table[h] = r;
}

static void
rta_rehash(uint size)
{
  uint ohs = rta_cache_size;
  uint h;
  rta *r, *n;
  rta **oht = rta_hash_table;

  rta_cache_size = size;
  rta_cache_generation++;
  DBG("Rehashing rta cache from %d to %d entries.\n", ohs, rta_cache_size);
  rta_alloc_hash();
  for(h=0; h<ohs; h++)
    for(r=oht[h]; r; r=n)
      {
	n = r->next;
	rta_insert(r);
      }
  mb_free(oht);
}

/**
 * rta_lookup - look up a &rta in attribute cache
 * @o: a un-cached &rta
 *
 * rta_lookup() gets an un-cached &rta structure and returns its cached
 * counterpart. It starts with examining the attribute cache to see whether
 * there exists a matching entry. If such an entry exists, it's returned and
 * its use count is incremented, else a new entry is created with use count
 * set to 1.
 *
 * The extended attribute lists attached to the &rta are automatically
 * converted to the normalized form.
 */
rta *
rta_lookup_base(rta *o, ea_list *base)
{
  rta *r;
  uint h;

  ASSERT(!o->cached);
  if (o->eattrs)
    ea_normalize(o->eattrs);

  uint ea_key = ea_hash(o->eattrs);
  h = rta_hash(o, ea_key);
  for(r=rta_hash_table[h & rta_cache_mask]; r; r=r->next)
    if (r->hash_key == h && rta_same(r, o))
      return rta_clone(r);

  r = rta_copy(o, ea_key, base);
  r->hash_key = h;
  r->cached = 1;
  rt_lock_hostentry(r->hostentry);
  rta_insert(r);

  if (++rta_cache_count > rta_cache_limit)
    rta_rehash(2 * rta_cache_size);

  return r;
}

rta *
rta_lookup(rta *o)
{
  return rta_lookup_base(o, NULL);
}

void
rta__free(rta *a)
{
  ASSERT(rta_cache_count && a->cached);
  rta_cache_count--;
  rta **pos = &rta_hash_table[a->hash_key & rta_cache_mask];
  while (*pos != a)
    pos = &(*pos)->next;
  *pos = a->next;

  if ((rta_cache_size > 32) && (rta_cache_count < rta_cache_size / 4))
    rta_rehash(rta_cache_size / 2);
  rt_unlock_hostentry(a->hostentry);
  if (a->nh.next)
    nexthop_free(a->nh.next);
  ea_free(a->eattrs);
  a->cached = 0;
  sl_free(a);
}

rta *
rta_do_cow(rta *o, linpool *lp)
{
  rta *r = lp_alloc(lp, RTA_MAX_SIZE);
  memcpy(r, o, rta_size(o));
  for (struct nexthop **nhn = &(r->nh.next), *nho = o->nh.next; nho; nho = nho->next)
    {
      *nhn = lp_alloc(lp, nexthop_size(nho));
      memcpy(*nhn, nho, nexthop_size(nho));
      nhn = &((*nhn)->next);
    }
  r->cached = 0;
  r->uc = 0;
  return r;
}

/**
 * rta_dump - dump route attributes
 * @a: attribute structure to dump
 *
 * This function takes a &rta and dumps its contents to the debug output.
 */
void
rta_dump(struct dump_request *dreq, rta *a)
{
  static char *rts[] = { "", "RTS_STATIC", "RTS_INHERIT", "RTS_DEVICE",
			 "RTS_STAT_DEV", "RTS_REDIR", "RTS_RIP",
			 "RTS_OSPF", "RTS_OSPF_IA", "RTS_OSPF_EXT1",
			 "RTS_OSPF_EXT2", "RTS_BGP", "RTS_PIPE", "RTS_BABEL",
			 "RTS_RPKI", "RTS_PERF", "RTS_AGGREGATED", "RTS_BRIDGE", "RTS_EVPN" };
  static char *rtd[] = { "", " DEV", " HOLE", " UNREACH", " PROHIBIT" };

  RDUMP("pref=%d uc=%d %s %s%s h=%04x",
	a->pref, a->uc, rts[a->source], ip_scope_text(a->scope),
	rtd[a->dest], a->hash_key);
  if (!a->cached)
    RDUMP(" !CACHED");
  RDUMP(" <-%I", a->from);
  if (a->dest == RTD_UNICAST)
    for (struct nexthop *nh = &(a->nh); nh; nh = nh->next)
      {
	if (ipa_nonzero(nh->gw)) RDUMP(" ->%I", nh->gw);
	if (nh->labels) RDUMP(" L %d", nh->label[0]);
	for (int i=1; i<nh->labels; i++)
	  RDUMP("/%d", nh->label[i]);
	RDUMP(" [%s]", nh->iface ? nh->iface->name : "???");
      }
  if (a->eattrs)
    {
      RDUMP(" EA: ");
      ea_dump(dreq, a->eattrs);
    }
}

struct rta_dump_cursor {
  uint bucket;
  u64 generation;
  rta *next;
};

static void
rta_dump_cursor_free(void *data)
{
  struct rta_dump_cursor *cursor = data;
  rta_free(cursor->next);
  mb_free(cursor);
}

static void
rta_dump_cache_step(struct dump_request *dreq)
{
  struct rta_dump_cursor *cursor = dreq->cursor;
  if (!cursor)
  {
    cursor = dreq->cursor = mb_allocz(&root_pool, sizeof(*cursor));
    dreq->free_cursor = rta_dump_cursor_free;
    cursor->generation = rta_cache_generation;
    RDUMP("Route attribute cache (%d entries, rehash at %d):\n", rta_cache_count, rta_cache_limit);
  }

  while (cursor->generation == rta_cache_generation &&
         (cursor->next || cursor->bucket < rta_cache_size))
  {
    if (dump_yield(dreq, current_time_now()))
      return;

    rta *a = cursor->next;
    if (!a)
    {
      a = rta_hash_table[cursor->bucket++];
      if (a)
        cursor->next = rta_clone(a);
      continue;
    }

    RDUMP("%p ", a);
    rta_dump(dreq, a);
    RDUMP("\n");
    cursor->next = a->next ? rta_clone(a->next) : NULL;
    rta_free(a);
  }

  if (cursor->generation != rta_cache_generation)
    dreq->error = ESTALE;
  else
    RDUMP("\n");
  rta_dump_cursor_free(cursor);
  dreq->cursor = NULL;
  dreq->free_cursor = NULL;
}

/**
 * rta_dump_all - dump attribute cache
 *
 * This function dumps the whole contents of route attribute cache
 * to the debug output.
 */
void
rta_dump_all(struct dump_request *dreq)
{
  if (dreq->deadline)
  {
    rta_dump_cache_step(dreq);
    return;
  }

  rta *a;
  uint h;

  RDUMP("Route attribute cache (%d entries, rehash at %d):\n", rta_cache_count, rta_cache_limit);
  for(h=0; h<rta_cache_size; h++)
    for(a=rta_hash_table[h]; a; a=a->next)
      {
	RDUMP("%p ", a);
	rta_dump(dreq, a);
	RDUMP("\n");
      }
  RDUMP("\n");
}

void
rta_show(struct cli *c, rta *a)
{
  cli_printf(c, -1008, "\tType: %s %s", rta_src_names[a->source], ip_scope_text(a->scope));

  ea_list *eal = a->eattrs;
  if (eal && eal->next)
    ea_normalize(eal);
  if (eal)
    for (uint i = 0; i < eal->count; i++)
      ea_show(c, eal->attrs + i);
}

/**
 * rta_init - initialize route attribute cache
 *
 * This function is called during initialization of the routing
 * table module to set up the internals of the attribute cache.
 */
void
rta_init(void)
{
  rta_pool = rp_new(&root_pool, "Attributes");
  memset(ea_slabs, 0, sizeof(ea_slabs));
  HASH_INIT(ea_cached_hash, rta_pool, 6);
#ifdef CONFIG_BGP
  HASH_INIT(ea_shared_hash, rta_pool, 6);
#endif

  rta_slab_[0] = sl_new(rta_pool, sizeof(rta));
  rta_slab_[1] = sl_new(rta_pool, sizeof(rta) + sizeof(u32));
  rta_slab_[2] = sl_new(rta_pool, sizeof(rta) + sizeof(u32)*2);
  rta_slab_[3] = sl_new(rta_pool, sizeof(rta) + sizeof(u32)*MPLS_MAX_LABEL_STACK);

  nexthop_slab_[0] = sl_new(rta_pool, sizeof(struct nexthop));
  nexthop_slab_[1] = sl_new(rta_pool, sizeof(struct nexthop) + sizeof(u32));
  nexthop_slab_[2] = sl_new(rta_pool, sizeof(struct nexthop) + sizeof(u32)*2);
  nexthop_slab_[3] = sl_new(rta_pool, sizeof(struct nexthop) + sizeof(u32)*MPLS_MAX_LABEL_STACK);

  rta_alloc_hash();
  rte_src_init();
}

/*
 *  Documentation for functions declared inline in route.h
 */
#if 0

/**
 * rta_clone - clone route attributes
 * @r: a &rta to be cloned
 *
 * rta_clone() takes a cached &rta and returns its identical cached
 * copy. Currently it works by just returning the original &rta with
 * its use count incremented.
 */
static inline rta *rta_clone(rta *r)
{ DUMMY; }

/**
 * rta_free - free route attributes
 * @r: a &rta to be freed
 *
 * If you stop using a &rta (for example when deleting a route which uses
 * it), you need to call rta_free() to notify the attribute cache the
 * attribute is no longer in use and can be freed if you were the last
 * user (which rta_free() tests by inspecting the use count).
 */
static inline void rta_free(rta *r)
{ DUMMY; }

#endif
