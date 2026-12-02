/*
 *	BIRD -- Linux Bridge Interface
 *
 *	(c) 2023--2026 Ondrej Zajicek <santiago@crfreenet.org>
 *	(c) 2023--2026 CZ.NIC z.s.p.o.
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

/**
 * DOC: Bridge
 *
 * The Bridge protocol is responsible for synchronization of BIRD ethernet
 * table with Linux kernel bridge interface (although the code is mostly
 * OS-independent, as Linux-specific parts are in the Netlink code). It is
 * similar to (and based on) the Kernel protocol, but the differences are
 * large enough to treat it as an independent protocol.
 */

/*
 * TODO:
 * - Wait for existence (and active state) of the bridge device
 * - Channel should be R_ANY for BUM routes, but RA_OPTIMAL for others
 */

#undef LOCAL_DEBUG

#include "nest/bird.h"
#include "nest/iface.h"
#include "nest/protocol.h"
#include "nest/route.h"
#include "nest/mpls.h"
#include "nest/cli.h"
#include "conf/conf.h"
#include "filter/filter.h"
#include "filter/data.h"
#include "lib/string.h"
#include "sysdep/unix/krt.h"

#include "bridge.h"

static struct kbr_vlan * kbr_find_vlan(struct kbr_proto *p, uint ifi, uint vid);
static bool kbr_prune_vlans(struct kbr_proto *p, bool remove);
static void kbr_started(struct kbr_proto *p);
static bool kbr_check_iface(struct kbr_proto *p, const struct iface *i);


/*
 *	Bridge entries
 */

static void
kbr_trace(struct kbr_proto *p, const net_addr *n, rte *e, char *msg, bool tunnel)
{
  if (p->p.debug & D_PACKETS)
  {
    struct nexthop *nh = &e->attrs->nh;

    if (!tunnel || ipa_zero(nh->gw))
      log(L_TRACE "%s: %N dev %s: %s",
	  p->p.name, n, nh->iface->name, msg);
    else
      log(L_TRACE "%s: %N dev %s dst %I vni %u: %s",
	  p->p.name, n, nh->iface->name, nh->gw, (uint) nh->label[0], msg);
  }
}

static inline void
kbr_trace_in(struct kbr_proto *p, const net_addr *n, rte *e, char *msg)
{
  if (!e)
    return;

  kbr_trace(p, n, e, msg, true);
}

static void
kbr_trace_out(struct kbr_proto *p, const net_addr *n, rte *new, rte *old, bool tunnel)
{
  if (new)
    kbr_trace(p, n, new, (old ? "updating" : "installing"), tunnel);
  else if (old)
    kbr_trace(p, n, old, "deleting", tunnel);
}

static bool
kbr_match_fdb(const rte *x, const rte *y)
{
  if (x->attrs->dest != RTD_UNICAST)
    return false;

  struct nexthop *xn = &x->attrs->nh, *yn = &y->attrs->nh;
  return (xn->iface == yn->iface) && ipa_equal(xn->gw, yn->gw);
}

/* Find matching route in the BIRD table */
static struct rte *
kbr_find_fdb(struct kbr_proto *p UNUSED, struct channel *c, const net_addr *n, const rte *ref)
{
  net *net = net_find(c->table, n);
  if (!net)
    return NULL;

  /* For BUM routes, find matching entry */
  if (mac_zero(net_mac_addr(n)))
  {
    for (rte *rt = net->routes; rt; rt = rt->next)
      if (rte_is_valid(rt) && kbr_match_fdb(rt, ref))
	return rt;

    return NULL;
  }

  /* For regular routes, just return the best route */
  rte *rt = net->routes;
  return rte_is_valid(rt) ? rt : NULL;
}

/* Export BIRD route through filters */
static struct rte *
kbr_export_fdb(struct kbr_proto *p UNUSED, struct channel *c, rte *rt0, rte **rt_free)
{
  rte *rt = rt0;
  *rt_free = NULL;

  /* Route should be already exported */
  if (!bmap_test(&c->export_map, rt->id))
    return NULL;

  /* We could run krt_preexport() here, but it is already handled by export_map */
  const struct filter *filter = c->out_filter;

  if (filter == FILTER_REJECT)
    return NULL;

  if (filter == FILTER_ACCEPT)
    goto accept;

  if (f_run(filter, &rt, tmp_linpool, FF_SILENT) > F_ACCEPT)
    goto reject;

accept:
  if (rt != rt0)
    *rt_free = rt;
  return rt;

reject:
  if (rt != rt0)
    rte_free(rt);
  return NULL;
}


/*
 * bird async -> ignore
 * bird scan -> review
 * non-bird bridge -> import
 * non-bird tunnel -> ignore
 */

/* Compare if two routes have the same destination */
static bool
kbr_same_dest(const rte *x, const rte *y, bool tunnel)
{
  rta *xa = x->attrs, *ya = y->attrs;

  if (xa->dest != ya->dest)
    return false;

  if (xa->dest != RTD_UNICAST)
    return true;

  if (tunnel)
    return nexthop_equal(&(xa->nh), &(ya->nh));
  else
    /* Bridge fdb entries only contain ifaces */
    return xa->nh.iface == ya->nh.iface;
}

/* Process FDB entry received from the kernel */
void
kbr_got_fdb(struct kbr_proto *p, const net_addr *n, rte *e, int src, bool scan, bool tunnel)
{
  struct channel *c = p->p.main_channel;
  rte *rt_free = NULL;

  /* Non-BIRD routes are just imported, both scan and async */
  if (src != KBR_SRC_BIRD)
  {
    /* Import of tunnel FDBs is not supported */
    if (tunnel)
      goto skip;

    bool announce = e != NULL;
    if (announce)
      e->attrs->pref = c->preference;
    rte_update2(c, n, e, p->p.main_source);
    if (announce && (scan || p->pruning))
    {
      net *network = net_find(c->table, n);
      for (rte *r = network ? network->routes : NULL; r; r = r->next)
        if (r->sender == c)
          bmap_set(&p->learned_seen, r->id);
    }
    return;
  }

  /* BIRD routes are silently ignored in async, that is just echo */
  if (!scan)
    goto skip;

  /* BIRD routes received during scan */
  /* We wait for the initial feed to have correct export state */
  if (!p->ready)
    goto ignore;

  rte *rt0 = kbr_find_fdb(p, c, n, e);

  /* No matching route in BIRD table */
  if (!rt0)
    goto delete;

  rte *new = kbr_export_fdb(p, c, rt0, &rt_free);

  /* Rejected by filters */
  if (!new)
    goto delete;

  /*
   * One BIRD route can represent two kernel FDB entries, bridge entry and tunnel
   * entry (distinguished by tunnel arg). See kbr_rt_notify() for details.
   *
   * In short:
   * MAC is non-zero <-> there should be bridge entry
   * gateway is non-zero <-> there should be tunnel entry
   * (We only check <- direction here)
   */

  if (!tunnel && mac_zero(net_mac_addr(n)))
    goto delete;

  if (tunnel && ipa_zero(new->attrs->nh.gw))
    goto delete;

  /* Route to this destination was already seen. Strange, but it happens... */
  if (bmap_test(&p->seen_map[tunnel], new->id))
    goto aseen;

  /* Mark route as seen */
  bmap_set(&p->seen_map[tunnel], new->id);

  /* Remember the observed destination before a possible replacement. */
  kbr_remember_fdb(p, n, e, tunnel);
  /* TODO: There also may be changes in route eattrs, we ignore that for now */
  if (!bmap_test(&p->sync_map[tunnel], new->id) || !kbr_same_dest(e, new, tunnel))
    goto update;

  goto seen;

seen:
  kbr_trace_in(p, n, e, "seen");
  goto done;

aseen:
  kbr_trace_in(p, n, e, "already seen");
  goto done;

ignore:
  kbr_trace_in(p, n, e, "ignored");
  goto done;

update:
  kbr_trace_in(p, n, new, "updating");
  if (mac_zero(net_mac_addr(n)))
    kbr_update_fdb(p, n, new, e, tunnel);
  else
    kbr_replace_fdb(p, n, new, e, tunnel);
  goto done;

delete:
  kbr_trace_in(p, n, e, "deleting");
  if (mac_zero(net_mac_addr(n)))
    kbr_update_fdb(p, n, NULL, e, tunnel);
  else
    kbr_replace_fdb(p, n, NULL, e, tunnel);
  goto done;

skip:
done:
  if (e)
    rte_free(e);

  if (rt_free)
    rte_free(rt_free);
}

/* Install missing FDB entries during pruning phase */
static void
kbr_prune_fdb(struct kbr_proto *p, struct channel *c, const net_addr *n, rte *e)
{
  rte *rt_free = NULL;
  rte *new = kbr_export_fdb(p, c, e, &rt_free);

  if (!new)
    return;

  if (!mac_zero(net_mac_addr(n)) &&
      !bmap_test(&p->seen_map[0], new->id))
  {
    kbr_trace(p, n, new, "installing", false);
    kbr_replace_fdb(p, n, new, NULL, false);
  }

  if (ipa_nonzero(new->attrs->nh.gw) &&
      !bmap_test(&p->seen_map[1], new->id))
  {
    kbr_trace(p, n, new, "installing", true);
    if (mac_zero(net_mac_addr(n)))
      kbr_update_fdb(p, n, new, NULL, true);
    else
      kbr_replace_fdb(p, n, new, NULL, true);
  }

  if (rt_free)
    rte_free(rt_free);
}

static void
kbr_prune_fdbs(void *data)
{
  struct kbr_proto *p = data;
  struct channel *c = p->p.main_channel;
  struct rtable *t = c->table;
  btime deadline = current_time_now() + 5 MS;
  uint count = 0;

  if (p->pruning_vlans)
    goto vlans;

  FIB_ITERATE_START(&t->fib, &p->prune_iter, net, net)
  {
    const net_addr *n = net->n.addr;
    if (!p->resume_net || !net_equal(n, (net_addr *) &p->prune_key))
    {
      p->prune_routes.route = net->routes;
      p->prune_key = *(const net_addr_eth *) n;
      p->resume_net = true;
      count++;
    }

    while (p->prune_routes.route)
    {
      if (p->pending_writes >= KRT_MAX_PENDING_WRITES || count >= 256 || current_time_now() >= deadline)
      {
        FIB_ITERATE_PUT(&p->prune_iter);
        if (p->pending_writes < KRT_MAX_PENDING_WRITES)
          ev_schedule_work(p->prune_event);
        return;
      }

      rte *r = p->prune_routes.route;
      p->prune_routes.route = r->next;
      count++;
      if ((r->sender == c) && !bmap_test(&p->learned_seen, r->id))
      {
        r->flags |= REF_DISCARD;
        p->discard_learned = true;
      }
      if (p->prune_exports && (mac_zero(net_mac_addr(n)) || r == net->routes) && rte_is_valid(r))
        kbr_prune_fdb(p, c, n, r);
    }
    p->resume_net = false;
    if (count >= 256 || current_time_now() >= deadline)
    {
      FIB_ITERATE_PUT_NEXT(&p->prune_iter, &t->fib);
      ev_schedule_work(p->prune_event);
      return;
    }
  }
  FIB_ITERATE_END;

  FIB_ITERATE_PUT_END(&p->prune_iter);
  rte_reader_stop(&p->prune_routes);
  if (p->discard_learned)
    rt_schedule_prune(t);
  p->vlan_cursor = p->vlans;
  p->pruning_vlans = true;
vlans:
  if (p->prune_exports && !kbr_prune_vlans(p, true))
  {
    ev_schedule_work(p->prune_event);
    return;
  }
  p->pruning_vlans = p->pruning = false;
  if (!p->prune_exports)
    return;

  if (!p->synced)
    TRACE(D_EVENTS, "Synced");
  p->synced = true;
}

static void
kbr_scan(timer *t)
{
  struct kbr_proto *p = t->data;
  if (p->p.proto_state == PS_START)
  {
    if (kbr_check_iface(p, p->bridge_dev))
      kbr_started(p);
    return;
  }
  if (p->scan || p->closing)
    return;
  if (p->pruning || p->pending_writes || !EMPTY_LIST(p->vlan_requests_pending))
  {
    tm_start(t, 100 MS);
    return;
  }

  p->vlan_round++;

  TRACE(D_EVENTS, "Scanning bridge table");
  kbr_do_scan(p);
}

bool
kbr_scan_vlan_ready(struct kbr_proto *p, bool first)
{
  if (first)
  {
    bmap_reset(&p->seen_map[0], 1024);
    bmap_reset(&p->seen_map[1], 1024);
    bmap_reset(&p->learned_seen, 1024);
    p->vlan_cursor = p->vlans;
  }

  return kbr_prune_vlans(p, false);
}

void
kbr_scan_complete(struct kbr_proto *p, bool complete)
{
  if (!complete)
  {
    tm_start(p->scan_timer, 1 S);
    return;
  }

  struct channel *c = p->p.main_channel;
  p->prune_exports = p->ready;
  p->discard_learned = false;

  FIB_ITERATE_INIT(&p->prune_iter, &c->table->fib);
  rte_reader_start(&p->prune_routes);
  p->resume_net = false;
  p->pruning = true;
  ev_schedule_work(p->prune_event);
}

void
kbr_write_progress(struct kbr_proto *p)
{
  if (p->pruning)
    ev_schedule_work(p->prune_event);
}

static void
kbr_rt_notify(struct proto *P, struct channel *c, net *net, rte *new, rte *old)
{
  struct kbr_proto *p = (void *) P;
  const net_addr *n = net->n.addr;

  /* Before first scan we do not touch the routes */
  if (!p->synced)
  {
    if (p->pruning)
      tm_start(p->scan_timer, 1 S);
    return;
  }

  rte *r = (new ?: old);
  rte *new_gw = (new && ipa_nonzero(new->attrs->nh.gw)) ? new : NULL;
  rte *old_gw = (old && ipa_nonzero(old->attrs->nh.gw)) ? old : NULL;

  /* For managed interfaces we ignore FDB entries when VLAN not active */
  /* For now, we assume EVPN FDB entry <-> direct to managed iface */
#ifdef CONFIG_EVPN
  if (p->vlan_filtering && (r->attrs->source == RTS_EVPN))
  {
    struct iface *i = r->attrs->nh.iface;
    struct kbr_vlan *v = kbr_find_vlan(p, i->index, net_vlan_id(n));

    if (!v || !v->active)
    {
      TRACE(D_ROUTES, "%N %s ignored - vlan %u not active on %s",
	    n, (new ? "update" : "withdraw"), net_vlan_id(n), i->name);
      return;
    }
  }
#endif

  /*
   * This code handles peculiarities of Linux bridge behavior, where the bridge
   * device has attached both network interfaces and a tunnel (VXLAN) device.
   * For 'remote' MAC addresses, forwarding entries in the bridge device point
   * to the tunnel device. The tunnel device has another forwarding table with
   * forwarding entries, this time with IP addresses of remote endpoints.
   *
   * BUM frames are propagated by the bridge device to all attached devices, so
   * there is no need to have a bridge forwarding entry, but they must have a
   * tunnel forwarding entry for each destination.
   */

  if (mac_zero(net_mac_addr(n)))
  {
    /* For BUM routes, we have multiple tunnel entries, but no bridge entry */
    kbr_trace_out(p, n, new_gw, old_gw, 1);
    kbr_update_fdb(p, n, new_gw, old_gw, 1);
    return;
  }

  /*
   * or regular routes, we need RA_OPTIMAL, but we are stuck with RA_ANY, so we
   * need to find out new_best / old_best and replay rt_notify_basic()/
   */
  rte *rt_free = NULL;
  rte *new_best = rte_is_valid(net->routes) ? net->routes : NULL;
  rte *old_best = rte_find_old_best(net, new, old);

  if (new_best == old_best)
    return;

  if (new_best)
    new_best = kbr_export_fdb(p, c, new_best, &rt_free);

  new_gw = (new_best && ipa_nonzero(new_best->attrs->nh.gw)) ? new_best : NULL;
  old_gw = (old_best && ipa_nonzero(old_best->attrs->nh.gw)) ? old_best : NULL;

  /* For regular routes, we have one bridge entry, perhaps also one tunnel entry */
  kbr_trace_out(p, n, new_best, old_best, 0);
  kbr_replace_fdb(p, n, new_best, old_best, 0);

  kbr_trace_out(p, n, new_gw, old_gw, 1);
  kbr_replace_fdb(p, n, new_gw, old_gw, 1);

  if (rt_free)
    rte_free(rt_free);
}


static int
kbr_preexport(struct channel *C, rte *e)
{
  struct kbr_proto *p = (void *) C->proto;

  /* Reject our own routes */
  if (e->src->proto == &p->p)
    return -1;

  return 0;
}

static void
kbr_reload_routes(struct channel *C)
{
  struct kbr_proto *p = (void *) C->proto;

  if (p->ready)
    tm_start(p->scan_timer, 0);
}

static void
kbr_feed_end(struct channel *C)
{
  struct kbr_proto *p = (void *) C->proto;

  p->ready = true;
  tm_start(p->scan_timer, 0);
}


static inline u32
kbr_metric(rte *e)
{
  u32 metric = ea_get_int(e->attrs->eattrs, EA_GEN_IGP_METRIC, e->attrs->igp_metric);
  return MIN(metric, IGP_METRIC_UNKNOWN);
}

static int
kbr_rte_better(rte *new, rte *old)
{
  /* This is hack, we should have full BGP-style comparison */
  return kbr_metric(new) < kbr_metric(old);
}


/*
 *	Bridge VLANs
 */

#define VLAN_KEY(v)		v->ifi, v->vid
#define VLAN_NEXT(v)		v->next
#define VLAN_EQ(i1,v1,i2,v2)	i1 == i2 && v1 == v2
#define VLAN_FN(i,v)		hash_value(u32_hash0(v, HASH_PARAM, u32_hash0(i, HASH_PARAM, 0)))

#define VLAN_REHASH		bridge_vlan_rehash
#define VLAN_PARAMS		/8, *2, 2, 2, 4, 16


#define VLAN_VNI_KEY(v)		v->ifi, v->vni
#define VLAN_VNI_NEXT(v)	v->next_vni
#define VLAN_VNI_EQ(i1,v1,i2,v2) i1 == i2 && v1 == v2
#define VLAN_VNI_FN(i,v)	hash_value(u32_hash0(v, HASH_PARAM, u32_hash0(i, HASH_PARAM, 0)))

#define VLAN_VNI_REHASH		bridge_vlan_vni_rehash
#define VLAN_VNI_PARAMS		/8, *2, 2, 2, 4, 16


HASH_DEFINE_REHASH_FN(VLAN, struct kbr_vlan)
HASH_DEFINE_REHASH_FN(VLAN_VNI, struct kbr_vlan)


static struct kbr_vlan *
kbr_find_vlan(struct kbr_proto *p, uint ifi, uint vid)
{
  return HASH_FIND(p->vlan_hash, VLAN, ifi, vid);
}

struct kbr_vlan *
kbr_find_vlan_by_vni(struct kbr_proto *p, uint ifi, uint vni)
{
  if (!p->vlan_vni_hash.data)
    return NULL;

  return HASH_FIND(p->vlan_vni_hash, VLAN_VNI, ifi, vni);
}

static void
kbr_vlan_set_vni(struct kbr_proto *p, struct kbr_vlan *v, uint vni)
{
  if (v->vni_link && (v->vni == vni))
    return;

  if (v->vni_link)
    HASH_REMOVE(p->vlan_vni_hash, VLAN_VNI, v);

  struct kbr_vlan *old = HASH_DELETE(p->vlan_vni_hash, VLAN_VNI, v->ifi, vni);
  if (old)
    old->vni_link = false;

  v->vni = vni;
  v->vni_link = true;

  HASH_INSERT2(p->vlan_vni_hash, VLAN_VNI, p->p.pool, v);
}

static void
kbr_vlan_unset_vni(struct kbr_proto *p, struct kbr_vlan *v)
{
  if (v->vni_link)
    HASH_REMOVE(p->vlan_vni_hash, VLAN_VNI, v);

  v->vni = 0;
  v->vni_link = false;
}

static struct kbr_vlan *
kbr_get_vlan(struct kbr_proto *p, uint ifi, uint vid)
{
  struct kbr_vlan *v = kbr_find_vlan(p, ifi, vid);

  if (v)
    return v;

  v = mb_allocz(p->p.pool, sizeof(struct kbr_vlan));

  v->ifi = ifi;
  v->vid = vid;

  v->next_all = p->vlans;
  p->vlans = v;
  HASH_INSERT2(p->vlan_hash, VLAN, p->p.pool, v);

  return v;
}

static void
kbr_vlan_mark_round(struct kbr_proto *p, struct kbr_vlan *v)
{
  if (v->seen_round != p->vlan_round)
  {
    v->seen_round = p->vlan_round;
    v->mark_vlan = v->mark_tunnel = false;
  }
}

void
kbr_got_vlan(struct kbr_proto *p, struct iface *i, uint vid, uint flags)
{
  struct kbr_vlan *v = kbr_get_vlan(p, i->index, vid);

  kbr_vlan_mark_round(p, v);
  v->flags = flags;
  v->mark_vlan = true;
}

void
kbr_got_vlan_tunnel(struct kbr_proto *p, struct iface *i, uint vid, uint vni, uint flags UNUSED)
{
  struct kbr_vlan *v = kbr_get_vlan(p, i->index, vid);

  kbr_vlan_mark_round(p, v);
  v->mark_tunnel = true;
  kbr_vlan_set_vni(p, v, vni);
}

static inline void
kbr_vlan_changed(struct kbr_proto *p)
{
  if (p->ready)
    tm_start(p->scan_timer, 100 MS);
}

static void
kbr_vlan_req_update(struct kbr_proto *p, uint ifindex, uintptr_t owner, uint vid, uint vni)
{
  struct kbr_vlan *v = kbr_get_vlan(p, ifindex, vid);

  if ((v->owner == owner) && (v->vni_req == vni))
    return;

  v->vni_req = vni;
  v->owner = owner;
  kbr_vlan_changed(p);

  /* Register the interface as VLAN-managed */
  kbr_get_vlan(p, ifindex, 0);
}

static void
kbr_vlan_req_withdraw(struct kbr_proto *p, uint ifindex, uintptr_t owner, uint vid)
{
  struct kbr_vlan *v = kbr_find_vlan(p, ifindex, vid);

  if (!v || (v->owner != owner))
    return;

  v->vni_req = 0;
  v->owner = 0;
  kbr_vlan_changed(p);
}

struct kbr_vlan_request {
  node n;
  uint ifindex, count, pos;
  bool update;
  uintptr_t owner;
  struct kbr_vlan *cursor;
  struct vlan_req_data vlans[];
};

static void
kbr_vlan_requests_step(void *data)
{
  struct kbr_proto *p = data;
  struct kbr_vlan_request *req;
  btime deadline = current_time_now() + 5 MS;
  uint count = 0;
  WALK_LIST_FIRST(req, p->vlan_requests_pending)
  {
    if (count++ == 256 || current_time_now() >= deadline)
    {
      ev_schedule_work(p->vlan_event);
      return;
    }

    if (!req->count && !req->update)
    {
      if (!req->pos)
      {
        req->cursor = p->vlans;
        req->pos = 1;
      }
      if (req->cursor)
      {
        struct kbr_vlan *v = req->cursor;
        req->cursor = v->next_all;
        if (v->owner == req->owner)
          kbr_vlan_req_withdraw(p, v->ifi, v->owner, v->vid);
        continue;
      }
    }
    else if (req->pos < req->count)
    {
      const struct vlan_req_data *v = &req->vlans[req->pos++];
      if (req->update)
        kbr_vlan_req_update(p, req->ifindex, req->owner, v->vid, v->vni);
      else
        kbr_vlan_req_withdraw(p, req->ifindex, req->owner, v->vid);
      continue;
    }

    rem_node(&req->n);
    mb_free(req);
  }
}

static void
kbr_vlan_req_notify(ps_subscriber *sub, void *msg, uint len)
{
  struct kbr_proto *p = sub->data;
  struct vlan_request *req = msg;
  if (p->closing)
    return;
  ASSERT_DIE(len >= sizeof(*req) && req->vlan_count >= 0 &&
             (uint) req->vlan_count <= (len - sizeof(*req)) / sizeof(req->vlans[0]));

  TRACE(D_EVENTS, "VLAN %s received for %d VLANs on %s",
        req->update ? "request" : "withdraw", req->vlan_count, req->iface->name);
  size_t bytes = req->vlan_count * sizeof(req->vlans[0]);
  struct kbr_vlan_request *copy = mb_alloc(p->p.pool, sizeof(*copy) + bytes);
  *copy = (struct kbr_vlan_request) { .ifindex = req->iface->index, .count = req->vlan_count,
                                      .owner = req->owner, .update = req->update };
  memcpy(copy->vlans, req->vlans, bytes);
  add_tail(&p->vlan_requests_pending, &copy->n);
  ev_schedule_work(p->vlan_event);
}

static bool
kbr_prune_vlans(struct kbr_proto *p, bool remove)
{
  btime deadline = current_time_now() + 5 MS;
  for (uint count = 0; p->vlan_cursor; count++)
  {
    if (count == 256 || current_time_now() >= deadline)
      return false;
    struct kbr_vlan *v = p->vlan_cursor;
    p->vlan_cursor = v->next_all;
    kbr_vlan_mark_round(p, v);
    if (!remove)
    {
      v->active = v->owner && v->mark_vlan && v->mark_tunnel && (v->vni_req == v->vni);
      if (v->owner && !v->active)
      {
        struct iface *ifa = if_find_by_index(v->ifi);
        if (ifa)
          kbr_update_vlan(p, ifa, v->vid, true, v->mark_vlan, true, v->mark_tunnel, v->vni_req, v->vni);
      }
    }
    else if (!v->owner && (v->mark_vlan || v->mark_tunnel) && kbr_find_vlan(p, v->ifi, 0))
    {
      struct iface *ifa = if_find_by_index(v->ifi);
      if (ifa)
        kbr_update_vlan(p, ifa, v->vid, false, v->mark_vlan, false, v->mark_tunnel, v->vni_req, v->vni);
    }
    if (!v->mark_tunnel && v->vni_link)
      kbr_vlan_unset_vni(p, v);
  }
  return true;
}

/*
 *	Bridge protocol glue
 */

static int kbr_shutdown(struct proto *P);

static bool
kbr_check_iface(struct kbr_proto *p, const struct iface *i)
{
  ea_list *attrs = i->attrs ? i->attrs->eattrs : NULL;

  /* Should not happen */
  if (!(i->flags & IF_UP))
    return false;

  u32 if_type = ea_get_int(attrs, EA_IFACE_TYPE, IF_TYPE_UNDEF);
  if (if_type != IF_TYPE_BRIDGE)
  {
    log(L_ERR "%s: Interface %s is not a bridge", p->p.name, i->name);
    return false;
  }

  u32 if_vlan_filtering = ea_get_int(attrs, EA_IFACE_BRIDGE_VLAN_FILTERING, U32_UNDEF);
  if (p->vlan_filtering && !if_vlan_filtering)
  {
    log(L_WARN "%s: Mismatch in VLAN filtering", p->p.name, i->name);
    return false;
  }

  return true;
}

static void
kbr_if_notify(struct proto *P, unsigned flags, struct iface *iface)
{
  struct kbr_proto *p = (void *) P;

  if (iface != p->bridge_dev)
    return;

  if ((p->p.proto_state == PS_START) && (flags & IF_CHANGE_UP) && kbr_check_iface(p, iface))
    kbr_started(p);
  else if ((p->p.proto_state == PS_UP) && (flags & IF_CHANGE_DOWN))
    proto_notify_state(&p->p, kbr_shutdown(&p->p));
}

static void
kbr_postconfig(struct proto_config *CF)
{
  struct kbr_config *cf = (void *) CF;

  if (! proto_cf_main_channel(CF))
    cf_error("Channel not specified");

  if (!cf->bridge_dev)
    cf_error("Bridge device not specified");
}

static struct proto *
kbr_init(struct proto_config *CF)
{
  struct proto *P = proto_new(CF);
  // struct kbr_proto *p = (void *) P;
  // struct kbr_config *cf = (void *) CF;

  P->main_channel = proto_add_channel(P, proto_cf_main_channel(CF));

  P->rt_notify = kbr_rt_notify;
  P->if_notify = kbr_if_notify;
  P->preexport = kbr_preexport;
  P->reload_routes = kbr_reload_routes;
  P->feed_end = kbr_feed_end;
  P->rte_better = kbr_rte_better;

  return P;
}

static int
kbr_start(struct proto *P)
{
  struct kbr_proto *p = (void *) P;
  struct kbr_config *cf = (void *) P->cf;

  p->bridge_dev = cf->bridge_dev;
  p->vlan_filtering = cf->vlan_filtering;

  memset(&p->vlan_hash, 0, sizeof(p->vlan_hash));
  p->vlan_sub = NULL;

  p->scan_timer = tm_new_init(p->p.pool, kbr_scan, p, cf->scan_time, 0);
  init_list(&p->vlan_requests_pending);
  p->vlan_event = ev_new_init(p->p.pool, kbr_vlan_requests_step, p);
  p->vlans = p->vlan_cursor = NULL;
  p->pruning_vlans = false;
  p->prune_event = ev_new_init(p->p.pool, kbr_prune_fdbs, p);
  p->closing = false;
  p->flush_retry = false;
  init_list(&p->stop_writes);

  bmap_init(&p->learned_seen, p->p.pool, 1024);
  bmap_init(&p->sync_map[0], p->p.pool, 1024);
  bmap_init(&p->sync_map[1], p->p.pool, 1024);
  bmap_init(&p->seen_map[0], p->p.pool, 1024);
  bmap_init(&p->seen_map[1], p->p.pool, 1024);

  if (p->vlan_filtering)
  {
    HASH_INIT(p->vlan_hash, p->p.pool, 4);
    HASH_INIT(p->vlan_vni_hash, p->p.pool, 4);
  }

  return PS_START;
}

static void
kbr_started(struct kbr_proto *p)
{
  int status = kbr_sys_start(p);
  if (status < 0)
    tm_start(p->scan_timer, 100 MS);
  if (status <= 0)
    return;

  proto_notify_state(&p->p, PS_UP);

  if (p->vlan_filtering)
  {
    p->vlan_sub = ps_subscriber_new(p->p.pool, kbr_vlan_req_notify, p);
    ps_subscribe_topic(p->vlan_sub, &vlan_requests, p->bridge_dev->name);
  }
}

static int
kbr_shutdown(struct proto *P UNUSED)
{
  struct kbr_proto *p = (void *) P;

  if (p->p.proto_state != PS_UP)
    return PS_DOWN;

  tm_stop(p->scan_timer);
  if (p->pruning)
  {
    ev_postpone(p->prune_event);
    if (!p->pruning_vlans)
      rte_reader_stop(&p->prune_routes);
    FIB_ITERATE_UNLINK(&p->prune_iter, &p->p.main_channel->table->fib);
    p->pruning = false;
  }

  p->closing = true;
  ev_postpone(p->vlan_event);
  p->ready = false;
  p->synced = false;

  kbr_sys_begin_shutdown(p);
  return PS_STOP;
}

static int
kbr_reconfigure(struct proto *P, struct proto_config *CF)
{
  struct kbr_proto *p = (void *) P;
  struct kbr_config *cf = (void *) CF;

  if ((p->bridge_dev != cf->bridge_dev) ||
      (p->vlan_filtering != cf->vlan_filtering))
    return 0;

  if (!proto_configure_channel(P, &P->main_channel, proto_cf_main_channel(CF)))
    return 0;

  return 1;
}

static void
kbr_copy_config(struct proto_config *dest UNUSED, struct proto_config *src UNUSED)
{
  /* Just a shallow copy, not many items here */
}

const char * const kbr_src_names[KBR_SRC_MAX] = {
  [KBR_SRC_BIRD]	= "bird",
  [KBR_SRC_LOCAL]	= "local",
  [KBR_SRC_STATIC]	= "static",
  [KBR_SRC_DYNAMIC]	= "dynamic",
};

static int
kbr_get_attr(const eattr *a, byte *buf, int buflen UNUSED)
{
  switch (a->id)
  {
  case EA_KBR_SOURCE:;
    const char *src = (a->u.data < KBR_SRC_MAX) ? kbr_src_names[a->u.data] : "?";
    bsprintf(buf, "source: %s", src);
    return GA_FULL;

  default:
    return GA_UNKNOWN;
  }
}

static void
kbr_get_route_info(rte *rte, byte *buf)
{
  eattr *a = ea_find(rte->attrs->eattrs, EA_KBR_SOURCE);
  char src = (a && a->u.data < KBR_SRC_MAX) ? "BLSD"[a->u.data] : '?';

  bsprintf(buf, " %c (%u)", src, rte->attrs->pref);
}


struct protocol proto_bridge = {
  .name =		"Bridge",
  .template =		"bridge%d",
  .class =		PROTOCOL_BRIDGE,
  .channel_mask =	NB_ETH,
  .proto_size =		sizeof(struct kbr_proto),
  .config_size =	sizeof(struct kbr_config),
  .postconfig =		kbr_postconfig,
  .init =		kbr_init,
  .start =		kbr_start,
  .shutdown =		kbr_shutdown,
  .reconfigure =	kbr_reconfigure,
  .copy_config = 	kbr_copy_config,
  .get_attr =		kbr_get_attr,
  .get_route_info =	kbr_get_route_info,
};

void
bridge_build(void)
{
  proto_build(&proto_bridge);
}
