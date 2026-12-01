/*
 *	BIRD -- BGP export pacing tests
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

#include "test/birdtest.h"
#include "test/bt-utils.h"

#include "nest/protocol.h"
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

int
main(int argc, char **argv)
{
  bt_init(argc, argv);
  bt_test_suite(t_prefix_lifetime, "Shared paced prefix lifetime");
  bt_test_suite(t_queue_watermarks, "Per-channel and process pacing watermarks");
  return bt_exit_value();
}
