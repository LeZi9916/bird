/*
 *	BIRD -- BGP route flap damping tests
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

#include "test/birdtest.h"
#include "test/bt-utils.h"
#include "nest/protocol.h"
#include "proto/bgp/bgp.h"

static struct bgp_channel_config config_bgp;
static struct bgp_channel channel;
static struct bgp_proto bgp;
static struct rtable_config table_config;

static void
setup(struct bgp_damping_config cf)
{
  pool *p = rp_new(&root_pool, "Damping test");
  table_config = (struct rtable_config) {
    .name = "master6", .addr_type = NET_IP6, .internal = 1, .gc_threshold = ~0U,
  };
  config_bgp = (struct bgp_channel_config) { .damping = cf };
  bgp.p = (struct proto) { .name = "test", .pool = p };
  channel = (struct bgp_channel) {
    .c = { .table = rt_setup(p, &table_config), .proto = &bgp.p,
	   .net_type = NET_IP6, .channel_state = CS_UP },
    .cf = &config_bgp, .pool = p, .afi = BGP_AF_IPV6,
  };
  channel_setup_in_table(&channel.c, true);
  bgp_damping_start(&channel);
}

static void
cleanup(void)
{
  bgp_damping_stop(&channel);
  bt_assert(!channel.c.hold_import && !timers_count(&main_timeloop));
  rt_prune_sync(channel.c.in_table, 1);
  rt_prune_sync(channel.c.table, 1);
  rfree(channel.c.in_table->rp);
  rfree(channel.pool);
  rt_prune_sources();
}

static void
update(uint key, uint id, uint med, uint pref)
{
  net_addr_ip6 n = NET_ADDR_IP6(ip6_build(0x20010db8, 0, 0, key), 128);
  struct rte_src *src = rt_get_source(&bgp.p, id);
  rte *r = NULL;
  if (med)
  {
    rta a = { .dest = RTD_BLACKHOLE, .source = RTS_BGP, .pref = pref };
    ea_set_attr(&a.eattrs, tmp_linpool, EA_CODE(PROTOCOL_BGP, BA_MULTI_EXIT_DISC),
		0, EAF_TYPE_INT, med);
    r = rte_get_temp(rta_lookup(&a), src);
  }
  rte_update3(&channel.c, (const net_addr *) &n, r, src);
  tmp_flush();
}

static void announce(uint key, uint id, uint med) { update(key, id, med, 100); }
static void withdraw(uint key, uint id) { update(key, id, 0, 0); }

static uint
route_med(uint key, uint id)
{
  net_addr_ip6 n = NET_ADDR_IP6(ip6_build(0x20010db8, 0, 0, key), 128);
  net *nn = net_find(channel.c.table, (const net_addr *) &n);
  rte *r = nn ? rte_find(nn, rt_find_source(&bgp.p, id)) : NULL;
  return r ? ea_get_int(r->attrs->eattrs, EA_CODE(PROTOCOL_BGP, BA_MULTI_EXIT_DISC), 0) : 0;
}

/* Advance the monotonic clock without sleeping. This fixture has no other
 * timers, so we can fire the channel timer without an OS clock refresh. */
static void
advance(btime interval)
{
  main_timeloop.last_time += interval;
  timer *t = timers_first(&main_timeloop);
  if (t && !tm_remains(t))
  {
    tm_stop(t);
    t->hook(t);
  }
}

static struct bgp_damping_config
short_config(void)
{
  struct bgp_damping_config cf = bgp_damping_defaults;
  cf.enabled = true;
  cf.half_life = 10;
  cf.reuse = 500;
  cf.suppress = 2000;
  cf.max_suppress = 30;
  return cf;
}

static int
t_config(void)
{
  struct bgp_damping_config cf = bgp_damping_defaults;
  bt_assert(!cf.enabled && !bgp_damping_validate(&cf));
  cf.max_suppress--;
  bt_assert(bgp_damping_validate(&cf));
  cf = short_config();
  cf.change_penalty = 0;
  bt_assert(!bgp_damping_validate(&cf));
  cf.reuse = cf.suppress;
  bt_assert(bgp_damping_validate(&cf));
  cf = short_config();
  cf.half_life = 0;
  bt_assert(bgp_damping_validate(&cf));
  cf = short_config();
  cf.limit = 0;
  bt_assert(bgp_damping_validate(&cf));
  cf = short_config();
  cf.withdraw_penalty = 0;
  bt_assert(bgp_damping_validate(&cf));
  return 1;
}

static int
t_defaults(void)
{
  struct bgp_damping_config cf = bgp_damping_defaults;
  cf.enabled = true;
  setup(cf);

  /* At a single instant eleven withdrawals stay below the conservative
   * threshold. The twelfth reaches it and the configured penalty cap. */
  announce(1, 0, 1);
  for (uint i = 0; i < 11; i++)
  {
    withdraw(1, 0);
    announce(1, 0, 1);
    bt_assert(route_med(1, 0) == 1);
  }
  withdraw(1, 0);
  announce(1, 0, 2);
  bt_assert(!route_med(1, 0));
  bt_assert(tm_remains(timers_first(&main_timeloop)) == 3600 S);

  announce(2, 0, 3);
  withdraw(2, 0);
  announce(2, 0, 4);
  bt_assert(tm_remains(timers_first(&main_timeloop)) == 1800 S);
  advance(1800 S);			/* 1000 -> 250, forget path 2 */
  bt_assert(tm_remains(timers_first(&main_timeloop)) == 1800 S);
  advance(1800 S - 1);
  bt_assert(!route_med(1, 0) && (route_med(2, 0) == 4));
  advance(1);				/* 12000 -> 750, reuse path 1 */
  bt_assert(route_med(1, 0) == 2);
  advance(1426 S);
  bt_assert(timers_count(&main_timeloop) == 1);
  advance(1 S);
  bt_assert(!timers_count(&main_timeloop));
  cleanup();
  return 1;
}

static int
t_decay(void)
{
  setup(short_config());
  withdraw(1, 3);
  announce(1, 3, 1);
  announce(1, 3, 1);
  update(1, 3, 1, 120);
  bt_assert(!timers_count(&main_timeloop));

  withdraw(1, 3);
  withdraw(1, 3);
  rt_prune_sources();
  announce(1, 3, 2);
  bt_assert(route_med(1, 3) == 2);
  advance(10 S);			/* 1000 -> 500 */
  withdraw(1, 3);
  announce(1, 3, 3);			/* 1500 */
  bt_assert(route_med(1, 3) == 3);
  announce(1, 3, 4);			/* 2000, replacing a usable route */
  bt_assert(!route_med(1, 3));
  bt_assert(tm_remains(timers_first(&main_timeloop)) == 20 S);
  announce(1, 4, 5);
  bt_assert(route_med(1, 4) == 5);
  advance(10 S);
  announce(1, 3, 6);			/* 1500, still suppressed */
  bt_assert(!route_med(1, 3));
  bt_assert(rt_reload_channel(&channel.c) && !route_med(1, 3));
  advance(15 S);
  bt_assert(!route_med(1, 3));
  advance(1 S);
  bt_assert((route_med(1, 3) == 6) && (route_med(1, 4) == 5));
  advance(10 S);
  bt_assert(!timers_count(&main_timeloop));
  cleanup();
  return 1;
}

static int
t_cap(void)
{
  setup(short_config());
  for (uint i = 0; i < 100; i++)
  {
    announce(2, 0, 1);
    withdraw(2, 0);
  }
  announce(2, 0, 2);
  bt_assert(!route_med(2, 0));
  bt_assert(tm_remains(timers_first(&main_timeloop)) == 30 S);
  advance(30 S - 1);
  bt_assert(!route_med(2, 0));
  advance(1);
  bt_assert(route_med(2, 0) == 2);

  /* Reuse retains residual history. A withdrawal during suppression
   * cancels any route to replay but does not erase the penalty. */
  withdraw(2, 0);
  announce(2, 0, 3);
  announce(2, 0, 4);
  bt_assert(!route_med(2, 0));
  withdraw(2, 0);
  rt_prune_sources();
  advance(60 S);
  bt_assert(!route_med(2, 0) && !timers_count(&main_timeloop));
  cleanup();
  return 1;
}

static int
t_limit(void)
{
  struct bgp_damping_config cf = short_config();
  cf.limit = 1;
  cf.change_penalty = 0;
  cf.withdraw_penalty = 2000;
  setup(cf);
  for (uint i = 1; i < 100; i++)
    announce(1, 0, i);
  bt_assert(!timers_count(&main_timeloop));
  withdraw(1, 0);
  announce(1, 0, 1);
  announce(2, 0, 2);
  withdraw(2, 0);
  bt_assert(!channel.c.table->rt_count);
  announce(2, 0, 2);
  bt_assert(!route_med(1, 0) && (route_med(2, 0) == 2));
  advance(60 S);
  withdraw(2, 0);
  announce(2, 0, 2);
  bt_assert(!route_med(2, 0) && (route_med(1, 0) == 1));
  cleanup();
  return 1;
}

static int
t_resize(void)
{
  struct bgp_damping_config cf = short_config();
  cf.withdraw_penalty = cf.suppress;
  cf.limit = 1;
  setup(cf);
  announce(1, 0, 1);
  withdraw(1, 0);
  announce(1, 0, 2);
  advance(5 S);
  cf.limit = 2;
  bt_assert(bgp_damping_reconfigure(&channel, &cf));
  config_bgp.damping = cf;
  announce(2, 0, 1);
  withdraw(2, 0);
  announce(2, 0, 2);
  bt_assert(!channel.c.table->rt_count);

  /* Shrinking must neither evict a hold nor reset its original deadline. */
  cf.limit = 1;
  bt_assert(bgp_damping_reconfigure(&channel, &cf));
  config_bgp.damping = cf;
  announce(3, 0, 1);
  withdraw(3, 0);
  announce(3, 0, 2);
  bt_assert((channel.c.table->rt_count == 1) && (route_med(3, 0) == 2));
  advance(15 S);
  bt_assert((route_med(1, 0) == 2) && !route_med(2, 0));
  advance(5 S);
  bt_assert(route_med(2, 0) == 2);
  advance(10 S);
  bt_assert(!timers_count(&main_timeloop));
  withdraw(3, 0);
  announce(3, 0, 3);
  bt_assert(!route_med(3, 0));
  cleanup();
  return 1;
}

static int
t_monitor(void)
{
  struct bgp_damping_config cf = short_config();
  cf.monitor = true;
  setup(cf);
  for (uint i = 1; i <= 12; i++)
  {
    announce(1, 0, i);
    bt_assert(route_med(1, 0) == i);
  }
  bt_assert(timers_count(&main_timeloop) == 1);
  advance(60 S);
  bt_assert((route_med(1, 0) == 12) && (channel.c.stats.imp_updates_received == 12));
  cleanup();
  return 1;
}

static int
t_reconfigure(void)
{
  struct bgp_damping_config cf = short_config();
  cf.withdraw_penalty = cf.suppress;
  setup(cf);
  for (uint i = 1; i <= 512; i++)
  {
    announce(i, 0, 1);
    withdraw(i, 0);
    announce(i, 0, 2);
  }
  bt_assert(!channel.c.table->rt_count);

  /* A second mode change can overtake an unfinished scan. */
  cf.monitor = true;
  bt_assert(bgp_damping_reconfigure(&channel, &cf));
  config_bgp.damping = cf;
  bt_assert(ev_run_list(&global_work_list));
  bt_assert(channel.c.table->rt_count && (channel.c.table->rt_count < 512));
  cf.monitor = false;
  bt_assert(bgp_damping_reconfigure(&channel, &cf));
  config_bgp.damping = cf;
  for (uint i = 0; i < 8; i++)
    ev_run_list(&global_work_list);
  bt_assert(EMPTY_LIST(global_work_list) && !channel.c.table->rt_count);

  /* Some holds expire and their history is freed before we visit them.
   * The timer and rescan must release each current path exactly once. */
  cf.monitor = true;
  bt_assert(bgp_damping_reconfigure(&channel, &cf));
  config_bgp.damping = cf;
  uint before = channel.c.stats.imp_updates_received;
  advance(40 S);
  for (uint i = 0; i < 8; i++)
  {
    ev_run_list(&global_work_list);
    advance(1 MS);
  }
  bt_assert(EMPTY_LIST(global_work_list) && !timers_count(&main_timeloop));
  bt_assert(channel.c.table->rt_count == 512);
  bt_assert(channel.c.stats.imp_updates_received == before + 512);

  /* A parameter change still requires restart. Teardown must unlink
   * queued work before discarding its history. */
  cf.half_life++;
  bt_assert(!bgp_damping_reconfigure(&channel, &cf));
  cf.half_life--;
  withdraw(1, 0);
  announce(1, 0, 3);
  cf.monitor = false;
  bt_assert(bgp_damping_reconfigure(&channel, &cf));
  config_bgp.damping = cf;
  bt_assert(!EMPTY_LIST(global_work_list));
  cleanup();
  bt_assert(EMPTY_LIST(global_work_list));
  return 1;
}

static int
t_burst(void)
{
  setup(short_config());
  for (uint i = 1; i <= 2048; i++)
    announce(i, 0, 1);
  size_t stable = rmemsize(channel.pool).effective;

  for (uint i = 1; i <= 2048; i++)
  {
    withdraw(i, 0);
    announce(i, 0, 2);
    withdraw(i, 0);
    announce(i, 0, 3);
  }

  bt_assert(!channel.c.table->rt_count && (timers_count(&main_timeloop) == 1));
  bt_assert(rmemsize(channel.pool).effective > stable);
  advance(20 S);
  bt_assert(channel.c.table->rt_count && (channel.c.table->rt_count < 2048));
  bt_assert(!EMPTY_LIST(global_work_list) && !timers_count(&main_timeloop));

  /* A new UPDATE may arrive before its elapsed timer is serviced. */
  for (uint i = 1; i <= 2048; i += 2)
    announce(i, 0, 4);

  /* The rest of this burst should drain without advancing the clock. */
  for (uint i = 0; i < 64; i++)
    ev_run_list(&global_work_list);

  bt_assert(EMPTY_LIST(global_work_list) && (channel.c.table->rt_count == 2048));
  for (uint i = 1; i <= 2048; i++)
    bt_assert(route_med(i, 0) == ((i & 1) ? 4 : 3));

  advance(10 S);
  for (uint i = 0; i < 64; i++)
    ev_run_list(&global_work_list);
  /* Replacements at reuse earned another 500, extending their history
   * by one half-life. */
  bt_assert(EMPTY_LIST(global_work_list) && (timers_count(&main_timeloop) == 1));
  bt_assert(tm_remains(timers_first(&main_timeloop)) == 10 S);
  advance(10 S);
  for (uint i = 0; i < 64; i++)
    ev_run_list(&global_work_list);
  bt_assert(EMPTY_LIST(global_work_list) && !timers_count(&main_timeloop));
  bt_assert(rmemsize(channel.pool).effective == stable);
  cleanup();
  return 1;
}

int
main(int argc, char **argv)
{
  bt_init(argc, argv);
  bt_bird_init();
  config = config_alloc("");		/* Work-list event logging needs a config */
  bt_test_suite(t_config, "Damping configuration and reachable thresholds");
  bt_test_suite(t_defaults, "Default suppression, reuse and history lifetime");
  bt_test_suite(t_decay, "Exponential decay, hysteresis, duplicates and ADD-PATH isolation");
  bt_test_suite(t_cap, "Maximum suppression, residual penalties and withdrawn paths");
  bt_test_suite(t_limit, "History bounds and withdrawal-only damping");
  bt_test_suite(t_resize, "Live history limits preserve holds and reuse deadlines");
  bt_test_suite(t_monitor, "Monitor mode never holds or replays routes");
  bt_test_suite(t_reconfigure, "Changing monitor mode during expiry, rescan and shutdown");
  bt_test_suite(t_burst, "Bounded timer batches and late updates");
  config_free(config);
  bt_bird_cleanup();
  return bt_exit_value();
}
