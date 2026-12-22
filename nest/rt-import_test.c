/*
 *	BIRD -- Deferred route import tests
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

#include "test/birdtest.h"
#include "test/bt-utils.h"
#include "nest/protocol.h"
#include "filter/filter.h"

static uint added, changed, withdrawn;

static void
observe_prune(struct proto *p UNUSED, struct channel *c UNUSED, net *n, rte *new, rte *old)
{
  bt_assert(!new && old && (old->id == 1) && (old->flags & REF_HELD));
  bt_assert(old->net == n && !n->routes);
}

static bool
hold_path(struct channel *c UNUSED, const net_addr *n UNUSED, struct rte_src *src UNUSED,
	  const rta *old, const rta *new)
{
  if (!old)
    added++;
  else if (new)
    changed++;
  else
    withdrawn++;

  return new && (new->pref > 100);
}

static void
send_path(struct channel *c, const net_addr *n, struct rte_src *src, uint pref)
{
  rta a = { .source = RTS_BGP, .dest = RTD_BLACKHOLE, .pref = pref };
  rte_update3(c, n, pref ? rte_get_temp(rta_lookup(&a), src) : NULL, src);
}

static int
test_import(bool compact)
{
  added = changed = withdrawn = 0;
  pool *p = rp_new(&root_pool, "Import test");
  struct rtable_config cfg = {
    .name = "test", .addr_type = NET_IP4, .internal = 1, .gc_threshold = ~0U,
  };
  rtable *main = rt_setup(p, &cfg);
  struct proto proto = { .pool = p, .name = "test" };
  struct channel c = {
    .table = main, .proto = &proto, .net_type = NET_IP4,
    .channel_state = CS_UP, .hold_import = hold_path,
  };
  channel_setup_in_table(&c, compact);
  struct rte_src *src = rt_get_source(&proto, 7);
  net_addr_ip4 key = NET_ADDR_IP4(ip4_build(192, 0, 2, 0), 24);
  const net_addr *n = (const net_addr *) &key;

  /* Neither duplicates nor policy reloads are pre-policy changes. */
  send_path(&c, n, src, 0);
  send_path(&c, n, src, 100);
  send_path(&c, n, src, 100);
  bt_assert(main->rt_count == 1);
  send_path(&c, n, src, 101);
  send_path(&c, n, src, 102);
  bt_assert(rt_reload_channel(&c));
  bt_assert(!main->rt_count && (c.in_table->rt_count == 1));
  bt_assert(c.stats.imp_withdraws_ignored == 1); /* Only the initial withdrawal */
  rt_refresh_begin(c.in_table, &c);
  send_path(&c, n, src, 102);
  rt_prune_sync(c.in_table, 0);
  bt_assert(!main->rt_count && (added == 1) && (changed == 2) && !withdrawn);

  rt_set_import_hold(&c, n, src, false);
  bt_assert(main->rt_count == 1);
  bt_assert(net_find(main, n)->routes->attrs->pref == 102);
  rt_set_import_hold(&c, n, src, false);
  bt_assert(c.stats.imp_updates_accepted == 2);

  /* Switch a live path between monitoring and enforcement without new
   * peer updates. Neither a duplicate nor a policy reload can bypass it. */
  uint withdrawals = c.stats.imp_withdraws_received;
  rt_set_import_hold(&c, n, src, true);
  rt_set_import_hold(&c, n, src, true);
  send_path(&c, n, src, 102);
  bt_assert(rt_reload_channel(&c) && !main->rt_count && (c.in_table->rt_count == 1));
  bt_assert(c.stats.imp_withdraws_received == withdrawals + 1);
  rt_set_import_hold(&c, n, src, false);
  bt_assert((main->rt_count == 1) && (net_find(main, n)->routes->attrs->pref == 102));
  bt_assert((added == 1) && (changed == 2) && !withdrawn);

  /* A deferred path is subject to the policy in effect at release. */
  send_path(&c, n, src, 103);
  c.in_filter = FILTER_REJECT;
  rt_set_import_hold(&c, n, src, false);
  bt_assert(!main->rt_count && (c.stats.imp_updates_filtered == 1));
  c.in_filter = FILTER_ACCEPT;
  bt_assert(rt_reload_channel(&c) && (main->rt_count == 1));

  /* The active import limit is checked again when the hold ends. */
  send_path(&c, n, src, 104);
  c.in_limit = (struct channel_limit) { .action = PLA_BLOCK, .state = PLS_BLOCKED };
  rt_set_import_hold(&c, n, src, false);
  bt_assert(!main->rt_count && (c.in_table->rt_count == 1));
  c.in_limit = (struct channel_limit) {};
  bt_assert(rt_reload_channel(&c) && (main->rt_count == 1));

  /* A reload must still enforce policy on an active stale path. Only
   * an UPDATE can confirm it or restore it after rejection. */
  rt_refresh_begin(main, &c);
  rt_refresh_begin(c.in_table, &c);
  bt_assert(rt_reload_channel(&c));
  bt_assert(net_find(main, n)->routes->flags & REF_STALE);
  c.in_filter = FILTER_REJECT;
  bt_assert(rt_reload_channel(&c) && !main->rt_count);
  c.in_filter = FILTER_ACCEPT;
  bt_assert(rt_reload_channel(&c) && !main->rt_count);
  send_path(&c, n, src, 104);
  bt_assert((main->rt_count == 1) && !(net_find(main, n)->routes->flags & REF_STALE));
  rt_prune_sync(c.in_table, 0);
  bt_assert(c.in_table->rt_count == 1);

  /* Do not resurrect a stale or withdrawn path. */
  send_path(&c, n, src, 107);
  rt_refresh_begin(c.in_table, &c);
  rt_set_import_hold(&c, n, src, false);
  bt_assert(!main->rt_count);
  rt_prune_sync(c.in_table, 0);
  rt_set_import_hold(&c, n, src, false);
  bt_assert(!main->rt_count && !c.in_table->rt_count);
  send_path(&c, n, src, 105);
  send_path(&c, n, src, 0);
  send_path(&c, n, src, 0);
  rt_set_import_hold(&c, n, src, false);
  bt_assert(!main->rt_count && !c.in_table->rt_count && (withdrawn == 1));
  bt_assert(!src->uc);

  /* A change in IGP resolution while held must be seen on release. */
  struct hostentry he = { .dest = RTD_UNREACHABLE };
  rta a = { .source = RTS_BGP, .dest = RTD_BLACKHOLE, .pref = 106, .hostentry = &he };
  rte_update3(&c, n, rte_get_temp(rta_lookup(&a), src), src);
  rt_set_import_hold(&c, n, src, false);
  bt_assert(net_find(main, n)->routes->attrs->dest == RTD_UNREACHABLE);
  send_path(&c, n, src, 0);
  bt_assert(!he.uc && !src->uc);

  /* Finish an enhanced refresh in the middle of a multi-batch reload. */
  for (uint i = 0; i < 130; i++)
  {
    net_addr_ip4 addr = NET_ADDR_IP4(ip4_build(198, 51, 100, i), 32);
    send_path(&c, (const net_addr *) &addr, src, 110);
  }
  rt_refresh_begin(c.in_table, &c);
  bt_assert(!rt_reload_channel(&c) && c.reload_active);

  /* Simulate a pre-policy consumer which has seen the first path. */
  uint before_prune = withdrawn;
  struct proto monitor = { .rt_notify = observe_prune };
  struct channel observer = {
    .proto = &monitor, .table = c.in_table, .ra_mode = RA_ANY,
    .channel_state = CS_UP, .export_state = ES_READY,
  };
  bmap_init(&observer.export_map, p, 64);
  bmap_set(&observer.export_map, 1);
  observer.stats.exp_routes = 1;
  add_tail(&c.in_table->channels, &observer.table_node);
  rt_prune_sync(c.in_table, 0);
  bt_assert(!observer.stats.exp_routes && !bmap_test(&observer.export_map, 1));
  bt_assert((observer.stats.exp_withdraws_accepted == 1) && (withdrawn == before_prune));
  rem_node(&observer.table_node);
  bt_assert(!c.reload_next_rte && !c.in_table->rt_count && !src->uc);
  bt_assert(hmap_first_zero(&c.in_table->id_map) == 1);
  bt_assert(rt_reload_channel(&c) && !c.reload_active);

  /* On session reset a peer-down notification covers all paths. */
  send_path(&c, n, src, 111);
  bmap_set(&observer.export_map, 1);
  observer.stats.exp_routes = 1;
  add_tail(&c.in_table->channels, &observer.table_node);
  rt_prune_sync(c.in_table, 1);
  bt_assert(!observer.stats.exp_routes && !bmap_test(&observer.export_map, 1));
  bt_assert((observer.stats.exp_withdraws_accepted == 1) && !src->uc);
  rem_node(&observer.table_node);
  bmap_free(&observer.export_map);

  /* Rejected input never reaches the hook. */
  c.rx_limit = (struct channel_limit) { .action = PLA_BLOCK, .state = PLS_BLOCKED };
  uint before = added;
  send_path(&c, n, src, 100);
  bt_assert((added == before) && !main->rt_count && !c.in_table->rt_count);

  rfree(c.in_table->rp);
  rfree(p);
  rt_prune_sources();
  return 1;
}

static int t_regular(void) { return test_import(false); }
static int t_compact(void) { return test_import(true); }

int
main(int argc, char **argv)
{
  bt_init(argc, argv);
  bt_bird_init();
  bt_test_suite(t_regular, "Deferred imports with a full import table");
  bt_test_suite(t_compact, "Deferred imports with a compact import table");
  bt_bird_cleanup();
  return bt_exit_value();
}
