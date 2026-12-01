/*
 *	BIRD -- BGP export pacing tests
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

#include "test/birdtest.h"
#include "test/bt-utils.h"

#include "nest/protocol.h"
#include "nest/rt-compact.h"
#include "nest/rt-index.h"
#include "proto/bgp/bgp.h"

static void
start_channel(struct bgp_channel *c, struct bgp_proto *p, rtable *table, pool *pool)
{
  *c = (struct bgp_channel) {
    .c = { .table = table, .proto = &p->p, .net_type = NET_IP6, .export_state = ES_READY },
    .pool = pool,
  };
  bgp_pace_start(c);
  bgp_init_bucket_table(c);
  bgp_init_prefix_table(c);
}

static int
t_prefix_lifetime(void)
{
  bt_bird_init();
  pool *p = rp_new(&root_pool, "Pacing test");
  struct rtable_config cfg = { .name = "test", .addr_type = NET_IP6, .internal = 1 };
  rtable *table = rt_setup(p, &cfg);
  struct bgp_proto bgp = {};
  struct bgp_channel a, b;
  start_channel(&a, &bgp, table, p);
  start_channel(&b, &bgp, table, p);

  /* Exercise growth and deletion of overlapping keys, including queued
   * announcements which disappear before they can be submitted to TCP. */
  for (uint i = 0; i < 2500; i++)
  {
    net_addr_ip6 addr = NET_ADDR_IP6(ip6_build(0x20010db8, 0, 0, i), 128);
    a.c.defer_export(&a.c, (net_addr *) &addr, 1);
    if (i % 3)
      b.c.defer_export(&b.c, (net_addr *) &addr, 1);
  }

  for (uint i = 0; i < 2500; i += 2)
  {
    net_addr_ip6 addr = NET_ADDR_IP6(ip6_build(0x20010db8, 0, 0, i), 128);
    a.c.defer_export(&a.c, (net_addr *) &addr, 0);
  }

  bgp_pace_stop(&a);
  bt_assert(table->prefixes && bgp_pace_pending(&b));

  /* The live table is empty, so none of these prefixes should be sent. */
  while (bgp_pace_pending(&b))
    bgp_pace_fill(&b);
  bt_assert(b.c.stats.exp_routes == 0);

  bgp_pace_stop(&b);
  bt_assert(!table->prefixes);
  rfree(p);
  bt_bird_cleanup();
  return 1;
}

static int
t_queue_watermarks(void)
{
  bt_bird_init();
  pool *p = rp_new(&root_pool, "Pacing test");
  struct rtable_config cfg = { .name = "test", .addr_type = NET_IP6, .internal = 1 };
  rtable *table = rt_setup(p, &cfg);
  struct bgp_proto bgp = {};
  struct bgp_channel c[5];
  for (uint i = 0; i < ARRAY_SIZE(c); i++)
    start_channel(&c[i], &bgp, table, p);

  bgp_pace_charge(&c[0], 800 * 1024);
  bt_assert(!bgp_pace_room(&c[0], 300 * 1024));
  bt_assert(c[0].c.feed_paused);
  bgp_pace_charge(&c[0], -100 * 1024);
  bt_assert(c[0].c.feed_paused);
  bgp_pace_charge(&c[0], -700 * 1024);
  bt_assert(!c[0].c.feed_paused);

  for (uint i = 0; i < 4; i++)
    bgp_pace_charge(&c[i], 900 * 1024);
  bt_assert(!bgp_pace_room(&c[4], 600 * 1024));
  bt_assert(c[4].c.feed_paused);
  bgp_pace_charge(&c[0], -900 * 1024);
  bt_assert(c[4].c.feed_paused);
  for (uint i = 1; i < 4; i++)
    bgp_pace_charge(&c[i], -900 * 1024);
  bt_assert(!c[4].c.feed_paused);

  for (uint i = 0; i < ARRAY_SIZE(c); i++)
    bgp_pace_stop(&c[i]);
  rfree(p);
  bt_bird_cleanup();
  return 1;
}

static int
t_compact_prepolicy(void)
{
  bt_bird_init();
  pool *p = rp_new(&root_pool, "Compact import test");
  struct rtable_config cfg = { .name = "test", .addr_type = NET_IP4, .internal = 1 };
  rtable *main = rt_setup(p, &cfg);
  struct proto proto = { .pool = p };
  struct channel owner = { .table = main, .proto = &proto };
  rtable *in = rt_setup(p, &cfg);
  owner.in_table = in;
  rt_compact_setup(in, &owner);

  struct rt_prefixes *prefixes = rt_prefixes_lock(main);
  net_addr_ip4 key = NET_ADDR_IP4(ip4_build(192, 0, 2, 0), 24);
  net_addr_ip4 longer = NET_ADDR_IP4(ip4_build(192, 0, 2, 8), 32);
  const net_addr *addr = (const net_addr *) &key;
  u32 shared = rt_prefix_get(prefixes, addr);
  struct rta attrs = { .source = RTS_BGP, .pref = 100 };
  rte sample = { .attrs = rta_lookup(&attrs), .src = rt_get_source(&proto, 3) };

  bool fresh;
  u32 prefix = rt_compact_acquire(in, addr, &fresh);
  bt_assert(fresh && (shared == prefix));
  u32 first = rt_compact_insert(in, prefix, NULL, &sample);
  prefix = rt_compact_acquire(in, addr, &fresh);
  bt_assert(!fresh && (shared == prefix));
  sample.src = rt_get_source(&proto, 9);
  u32 second = rt_compact_insert(in, prefix, rt_compact_find(in, prefix, sample.src), &sample);
  bt_assert(rt_compact_route(in, (const net_addr *) &longer) == prefix);
  bt_assert((in->rt_count == 2) && (in->fib.entries == 1));

  struct rt_compact_iter it;
  struct rt_compact_view view;
  u32 id, got_prefix;
  rt_compact_iter_start(in, &it);
  bt_assert(rt_compact_next(in, &it, &got_prefix, &id) && (id == first));
  rt_compact_view(in, got_prefix, id, &view);
  bt_assert(view.route.src->private_id == 3);
  rt_compact_remove(in, prefix, rt_compact_find(in, prefix, sample.src));
  bt_assert(!rt_compact_next(in, &it, &got_prefix, &id));
  rt_compact_iter_stop(&it);

  rt_compact_refresh(in);
  bt_assert(rt_compact_entry(in, first)->flags & REF_STALE);
  rt_compact_prune(in, false);
  bt_assert(!in->rt_count && !rt_compact_prefix(in, addr));
  bt_assert(rt_prefix_find(prefixes, addr) == shared);
  bt_assert(first != second);
  rt_prefix_put(prefixes, shared);
  bt_assert(!rt_prefix_find(prefixes, addr));

  rta_free(sample.attrs);
  rt_prefixes_unlock(prefixes);
  rfree(in->rp);
  rfree(p);
  bt_bird_cleanup();
  return 1;
}

static int
t_cached_attribute_delta(void)
{
  bt_bird_init();
  pool *p = rp_new(&root_pool, "BGP attribute test");
  linpool *lp = lp_new_default(p);
  struct rta raw = { .source = RTS_BGP, .pref = 100 };
  const uint local_pref = EA_CODE(PROTOCOL_BGP, BA_LOCAL_PREF);
  const uint large = EA_CODE(PROTOCOL_BGP, BA_LARGE_COMMUNITY);

  /* Leave several unchanged attributes on the shared base. */
  for (uint code = 1; code < 5; code++)
    ea_set_attr(&raw.eattrs, lp, EA_CODE(PROTOCOL_BGP, code), 0, EAF_TYPE_INT, code);
  ea_set_attr(&raw.eattrs, lp, local_pref, 0, EAF_TYPE_INT, 100);
  ea_set_attr(&raw.eattrs, lp, large, 0, EAF_TYPE_LC_SET, (uintptr_t) &null_adata);
  rta *base = rta_lookup(&raw);

  struct rta change = raw;
  change.eattrs = base->eattrs;
  ea_set_attr(&change.eattrs, lp, local_pref, 0, EAF_TYPE_INT, 110);
  ea_set_attr(&change.eattrs, lp, large, 0, EAF_TYPE_INT, 0)->undef = 1;
  rta *delta = rta_lookup_base(&change, base->eattrs);
  bt_assert(delta->eattrs->flags & EALF_DELTA);
  bt_assert(!ea_find(delta->eattrs, large));
  bt_assert(ea_get_int(delta->eattrs, local_pref, 0) == 110);

  change.from = ipa_from_ip4(ip4_build(192, 0, 2, 1));
  change.eattrs = delta->eattrs;
  rta *other = rta_lookup(&change);
  bt_assert(other != delta && other->eattrs == delta->eattrs);
  rta_free(base);
  bt_assert(ea_get_int(other->eattrs, EA_CODE(PROTOCOL_BGP, 1), 0) == 1);

  rta_free(other);
  rta_free(delta);
  rfree(p);
  bt_bird_cleanup();
  return 1;
}

int
main(int argc, char **argv)
{
  bt_init(argc, argv);
  bt_test_suite(t_prefix_lifetime, "Shared paced prefix lifetime");
  bt_test_suite(t_queue_watermarks, "Per-channel and process pacing watermarks");
  bt_test_suite(t_compact_prepolicy, "Compact pre-policy paths, refresh and shared IDs");
  bt_test_suite(t_cached_attribute_delta, "Effective cached attributes and delta references");
  return bt_exit_value();
}
