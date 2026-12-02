/*
 *	BIRD -- Bidirectional Forwarding Detection (BFD)
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

/**
 * DOC: Bidirectional Forwarding Detection
 *
 * The BFD protocol is implemented in three files: |bfd.c| containing the
 * protocol logic and the protocol glue with BIRD core, |packets.c| handling BFD
 * packet processing, RX, TX and protocol sockets. |io.c| then contains generic
 * code for the event loop, threads and event sources (sockets, microsecond
 * timers). This generic code will be merged to the main BIRD I/O code in the
 * future.
 *
 * The BFD implementation uses a separate thread with an internal event loop for
 * handling the protocol logic, which requires high-res and low-latency timing,
 * so it is not affected by the rest of BIRD, which has several low-granularity
 * hooks in the main loop, uses second-based timers and cannot offer good
 * latency. The core of BFD protocol (the code related to BFD sessions,
 * interfaces and packets) runs in the BFD thread, while the rest (the code
 * related to BFD requests, BFD neighbors and the protocol glue) runs in the
 * main thread.
 *
 * BFD sessions are represented by structure &bfd_session that contains a state
 * related to the session and two timers (TX timer for periodic packets and hold
 * timer for session timeout). These sessions are allocated from @session_slab
 * and are accessible by two hash tables, @session_hash_id (by session ID) and
 * @session_hash_ip (by IP addresses of neighbors and associated interfaces).
 * The BFD thread owns these hashes, interfaces, timers, and sockets. The
 * main loop only owns client requests and their most recently published view.
 *
 * BFD requests are the external API for the other protocols. When a protocol
 * wants a BFD session, it calls bfd_request_session(), which creates a
 * structure &bfd_request containing approprite information and an notify hook.
 * This structure is a resource associated with the caller's resource pool. When
 * a BFD protocol is available, a BFD request is submitted to the protocol, an
 * appropriate BFD session is found or created and the request is attached to
 * the session. When a session changes state, all attached requests (and related
 * protocols) are notified. Note that BFD requests do not depend on BFD protocol
 * running. When the BFD protocol is stopped or removed (or not available from
 * beginning), related BFD requests are stored in @bfd_wait_list, where waits
 * for a new protocol.
 *
 * BFD neighbors are just a way to statically configure BFD sessions without
 * requests from other protocol. Structures &bfd_neighbor are part of BFD
 * configuration (like static routes in the static protocol). BFD neighbors are
 * handled by BFD protocol like it is a BFD client -- when a BFD neighbor is
 * ready, the protocol just creates a BFD request like any other protocol.
 *
 * Commands and status snapshots cross the two loops through per-client
 * single-slot mailboxes. The producers queue clients rather than individual
 * updates, so a slow consumer sees the latest command or snapshot.
 *
 * Supported standards:
 * - RFC 5880 - main BFD standard
 * - RFC 5881 - BFD for IP links
 * - RFC 5882 - generic application of BFD
 * - RFC 5883 - BFD for multihop paths
 */

#include "bfd.h"
#include <stdlib.h>


#define HASH_ID_KEY(n)		n->loc_id
#define HASH_ID_NEXT(n)		n->next_id
#define HASH_ID_EQ(a,b)		a == b
#define HASH_ID_FN(k)		k

#define HASH_IP_KEY(n)		n->addr, n->ifindex
#define HASH_IP_NEXT(n)		n->next_ip
#define HASH_IP_EQ(a1,n1,a2,n2)	ipa_equal(a1, a2) && n1 == n2
#define HASH_IP_FN(a,n)		ipa_hash(a) ^ u32_hash(n)

struct bfd_view {
  btime last_state_change, tx_expires, hold_expires;
  u64 failure_count;
  u32 loc_id, rem_id, des_min_tx_int, req_min_rx_int, rem_min_tx_int, rem_min_rx_int;
  u32 tx_csn, rx_csn;
  u8 loc_state, rem_state, loc_diag, rem_diag, detect_mult, rem_detect_mult;
  u8 auth_type, demand_mode, rem_demand_mode, rx_csn_known;
  u8 failure_diag;
};

struct bfd_command {
  pool *options;
  struct bfd_session_config config;
  u64 generation;
  bool remove;
};

struct bfd_sample {
  struct bfd_view view;
  u64 generation;
  bool removed;
};

struct bfd_client {
  node n;
  struct bfd_client *next_hash;
  struct bfd_client *command_next, *sample_next;
  _Atomic(struct bfd_command *) command;
  _Atomic(struct bfd_sample *) sample;
  struct bfd_proto *proto;
  ip_addr addr, local;
  struct iface *iface;
  uint ifindex;
  MEMBER_TYPE(struct iface, name) ifname;
  list requests;
  u64 generation;
  struct bfd_view view;

  /* Used only by the BFD thread. */
  struct bfd_session *worker;
  u64 worker_generation;
};

#define HASH_CLIENT_KEY(n)	n->addr, n->ifindex
#define HASH_CLIENT_NEXT(n)	n->next_hash
#define HASH_CLIENT_EQ(a,i,b,j)	(ipa_equal(a,b) && (i) == (j))
#define HASH_CLIENT_FN(a,i)	(ipa_hash(a) ^ u32_hash(i))

static list STATIC_LIST_INIT(bfd_proto_list);
static list STATIC_LIST_INIT(bfd_wait_list);

const char *bfd_state_names[] = { "AdminDown", "Down", "Init", "Up" };

const char *bfd_diag_names[] = {
  [BFD_DIAG_NOTHING] =		"None",
  [BFD_DIAG_TIMEOUT] =		"Time expired",
  [BFD_DIAG_ECHO_FAILED] =	"Echo failed",
  [BFD_DIAG_NEIGHBOR_DOWN] =	"Neighbor down",
  [BFD_DIAG_FWD_RESET] =	"Fwd plane reset",
  [BFD_DIAG_PATH_DOWN] =	"Path down",
  [BFD_DIAG_C_PATH_DOWN] =	"Concat path down",
  [BFD_DIAG_ADMIN_DOWN] =	"Admin down",
  [BFD_DIAG_RC_PATH_DOWN] =	"Rev concat path down",
};

const char *bfd_auth_names[] = {
  [BFD_AUTH_NONE] =			"None",
  [BFD_AUTH_SIMPLE] =			"Simple",
  [BFD_AUTH_KEYED_MD5] =		"Keyed MD5",
  [BFD_AUTH_METICULOUS_KEYED_MD5] =	"Meticulous keyed MD5",
  [BFD_AUTH_KEYED_SHA1] =		"Keyed SHA1",
  [BFD_AUTH_METICULOUS_KEYED_SHA1] =	"Meticulous keyed SHA1",
};

#define BFD_DIAG_BUFFER_SIZE	16

static inline const char *
bfd_diag_name(u8 id, char buf[BFD_DIAG_BUFFER_SIZE])
{
  return (id < ARRAY_SIZE(bfd_diag_names)) ?
    bfd_diag_names[id] :
    (bsprintf(buf, "Error #%u", (uint) id), buf);
}

static inline const char *
bfd_auth_name(u8 id)
{
  return (id < ARRAY_SIZE(bfd_auth_names)) ?  bfd_auth_names[id] : "?";
}

static void bfd_session_set_min_tx(struct bfd_session *s, u32 val);
static struct bfd_iface *bfd_get_iface(struct bfd_client *c);
static void bfd_free_iface(struct bfd_iface *ifa);
static inline void bfd_notify_kick(struct bfd_proto *p);
static void bfd_publish(struct bfd_session *s, bool force);
static void bfd_queue_command(struct bfd_client *client);


/*
 *	BFD sessions
 */

static inline struct bfd_session_config
bfd_merge_options(const struct bfd_iface_config *cf, const struct bfd_options *opts)
{
  return (struct bfd_session_config) {
    .min_rx_int = opts->min_rx_int ?: cf->min_rx_int,
    .min_tx_int = opts->min_tx_int ?: cf->min_tx_int,
    .idle_tx_int = opts->idle_tx_int ?: cf->idle_tx_int,
    .multiplier = opts->multiplier ?: cf->multiplier,
    .passive = opts->passive_set ? opts->passive : cf->passive,
    .auth_type = opts->auth_type ?: cf->auth_type,
    .passwords = opts->passwords ?: cf->passwords,
  };
}

static void
bfd_session_update_state(struct bfd_session *s, uint state, uint diag)
{
  struct bfd_proto *p = s->ifa->bfd;
  uint old_state = s->loc_state;

  if (state == old_state)
    return;

  BFD_TRACE(D_EVENTS, "Session to %I changed state from %s to %s",
	s->addr, bfd_state_names[old_state], bfd_state_names[state]);

  s->loc_state = state;
  s->loc_diag = diag;
  s->last_state_change = current_time();

  if (state == BFD_STATE_UP)
    bfd_session_set_min_tx(s, s->cf.min_tx_int);

  if (old_state == BFD_STATE_UP)
  {
    bfd_session_set_min_tx(s, s->cf.idle_tx_int);
    if ((state == BFD_STATE_DOWN) && (s->rem_state != BFD_STATE_ADMIN_DOWN))
    {
      s->failure_count++;
      s->failure_diag = diag;
    }
  }
}

static void
bfd_session_update_tx_interval(struct bfd_session *s)
{
  u32 tx_int = MAX(s->des_min_tx_int, s->rem_min_rx_int);
  u32 tx_int_l = tx_int - (tx_int / 4);	 // 75 %
  u32 tx_int_h = tx_int - (tx_int / 10); // 90 %

  s->tx_timer->recurrent = tx_int_l;
  s->tx_timer->randomize = tx_int_h - tx_int_l;

  /* Do not set timer if no previous event */
  if (!s->last_tx)
    return;

  /* Set timer relative to last tx_timer event */
  tm_set(s->tx_timer, s->last_tx + tx_int_l);
}

static void
bfd_session_update_detection_time(struct bfd_session *s, int kick)
{
  btime timeout = (btime) MAX(s->req_min_rx_int, s->rem_min_tx_int) * s->rem_detect_mult;

  if (kick)
    s->last_rx = current_time();

  if (!s->last_rx)
    return;

  tm_set(s->hold_timer, s->last_rx + timeout);
}

static void
bfd_session_control_tx_timer(struct bfd_session *s, int reset)
{
  // if (!s->opened) goto stop;

  if (s->passive && (s->rem_id == 0))
    goto stop;

  if (s->rem_demand_mode &&
      !s->poll_active &&
      (s->loc_state == BFD_STATE_UP) &&
      (s->rem_state == BFD_STATE_UP))
    goto stop;

  if (s->rem_min_rx_int == 0)
    goto stop;

  /* So TX timer should run */
  if (reset || !tm_active(s->tx_timer))
  {
    s->last_tx = 0;
    tm_start(s->tx_timer, 0);
  }

  return;

stop:
  tm_stop(s->tx_timer);
  s->last_tx = 0;
}

static void
bfd_session_request_poll(struct bfd_session *s, u8 request)
{
  /* Not sure about this, but doing poll in this case does not make sense */
  if (s->rem_id == 0)
    return;

  s->poll_scheduled |= request;

  if (s->poll_active)
    return;

  s->poll_active = s->poll_scheduled;
  s->poll_scheduled = 0;

  bfd_session_control_tx_timer(s, 1);
}

static void
bfd_session_terminate_poll(struct bfd_session *s)
{
  u8 poll_done = s->poll_active & ~s->poll_scheduled;

  if (poll_done & BFD_POLL_TX)
    s->des_min_tx_int = s->des_min_tx_new;

  if (poll_done & BFD_POLL_RX)
    s->req_min_rx_int = s->req_min_rx_new;

  s->poll_active = s->poll_scheduled;
  s->poll_scheduled = 0;

  /* Timers are updated by caller - bfd_session_process_ctl() */
}

void
bfd_session_process_ctl(struct bfd_session *s, u8 flags, u32 old_tx_int, u32 old_rx_int)
{
  if (s->poll_active && (flags & BFD_FLAG_FINAL))
    bfd_session_terminate_poll(s);

  if ((s->des_min_tx_int != old_tx_int) || (s->rem_min_rx_int != old_rx_int))
    bfd_session_update_tx_interval(s);

  bfd_session_update_detection_time(s, 1);

  /* Update session state */
  int next_state = 0;
  int diag = BFD_DIAG_NOTHING;

  switch (s->loc_state)
  {
  case BFD_STATE_ADMIN_DOWN:
    return;

  case BFD_STATE_DOWN:
    if (s->rem_state == BFD_STATE_DOWN)		next_state = BFD_STATE_INIT;
    else if (s->rem_state == BFD_STATE_INIT)	next_state = BFD_STATE_UP;
    break;

  case BFD_STATE_INIT:
    if (s->rem_state == BFD_STATE_ADMIN_DOWN)	next_state = BFD_STATE_DOWN, diag = BFD_DIAG_NEIGHBOR_DOWN;
    else if (s->rem_state >= BFD_STATE_INIT)	next_state = BFD_STATE_UP;
    break;

  case BFD_STATE_UP:
    if (s->rem_state <= BFD_STATE_DOWN)		next_state = BFD_STATE_DOWN, diag = BFD_DIAG_NEIGHBOR_DOWN;
    break;
  }

  if (next_state)
    bfd_session_update_state(s, next_state, diag);

  bfd_session_control_tx_timer(s, 0);

  if (flags & BFD_FLAG_POLL)
    bfd_send_ctl(s->ifa->bfd, s, 1);

  bfd_publish(s, next_state != 0);
}

static void
bfd_session_timeout(struct bfd_session *s)
{
  struct bfd_proto *p = s->ifa->bfd;

  BFD_TRACE(D_EVENTS, "Session to %I expired", s->addr);

  s->rem_state = BFD_STATE_DOWN;
  s->rem_id = 0;
  s->rem_min_tx_int = 0;
  s->rem_min_rx_int = 1;
  s->rem_demand_mode = 0;
  s->rem_detect_mult = 0;
  s->rx_csn_known = 0;

  s->poll_active = 0;
  s->poll_scheduled = 0;

  bfd_session_update_state(s, BFD_STATE_DOWN, BFD_DIAG_TIMEOUT);

  bfd_session_control_tx_timer(s, 1);
  bfd_publish(s, true);
}

static void
bfd_session_set_min_tx(struct bfd_session *s, u32 val)
{
  /* Note that des_min_tx_int <= des_min_tx_new */

  if (val == s->des_min_tx_new)
    return;

  s->des_min_tx_new = val;

  /* Postpone timer update if des_min_tx_int increases and the session is up */
  if ((s->loc_state != BFD_STATE_UP) || (val < s->des_min_tx_int))
  {
    s->des_min_tx_int = val;
    bfd_session_update_tx_interval(s);
  }

  bfd_session_request_poll(s, BFD_POLL_TX);
}

static void
bfd_session_set_min_rx(struct bfd_session *s, u32 val)
{
  /* Note that req_min_rx_int >= req_min_rx_new */

  if (val == s->req_min_rx_new)
    return;

  s->req_min_rx_new = val;

  /* Postpone timer update if req_min_rx_int decreases and the session is up */
  if ((s->loc_state != BFD_STATE_UP) || (val > s->req_min_rx_int))
  {
    s->req_min_rx_int = val;
    bfd_session_update_detection_time(s, 0);
  }

  bfd_session_request_poll(s, BFD_POLL_RX);
}

struct bfd_session *
bfd_find_session_by_id(struct bfd_proto *p, u32 id)
{
  return HASH_FIND(p->session_hash_id, HASH_ID, id);
}

struct bfd_session *
bfd_find_session_by_addr(struct bfd_proto *p, ip_addr addr, uint ifindex)
{
  return HASH_FIND(p->session_hash_ip, HASH_IP, addr, ifindex);
}

static void
bfd_tx_timer_hook(timer *t)
{
  struct bfd_session *s = t->data;

  s->last_tx = current_time();
  bfd_send_ctl(s->ifa->bfd, s, 0);
  bfd_publish(s, false);
}

static void
bfd_hold_timer_hook(timer *t)
{
  bfd_session_timeout(t->data);
}

static u32
bfd_get_free_id(struct bfd_proto *p)
{
  u32 id;
  for (id = random_u32(); 1; id++)
    if (id && !bfd_find_session_by_id(p, id))
      break;

  return id;
}

static struct bfd_session *
bfd_add_session(struct bfd_client *c, struct bfd_command *cmd)
{
  struct bfd_proto *p = c->proto;
  struct bfd_iface *ifa = bfd_get_iface(c);

  struct bfd_session *s = sl_allocz(p->session_slab);
  s->addr = c->addr;
  s->client = c;
  s->ifa = ifa;
  s->ifindex = c->ifindex;
  s->loc_id = bfd_get_free_id(p);

  HASH_INSERT(p->session_hash_id, HASH_ID, s);
  HASH_INSERT(p->session_hash_ip, HASH_IP, s);

  s->cf = cmd->config;
  s->options_pool = cmd->options;
  rmove(s->options_pool, p->tpool);
  cmd->options = NULL;

  /* Initialization of state variables - see RFC 5880 6.8.1 */
  s->loc_state = BFD_STATE_DOWN;
  s->rem_state = BFD_STATE_DOWN;
  s->des_min_tx_int = s->des_min_tx_new = s->cf.idle_tx_int;
  s->req_min_rx_int = s->req_min_rx_new = s->cf.min_rx_int;
  s->rem_min_rx_int = 1;
  s->detect_mult = s->cf.multiplier;
  s->passive = s->cf.passive;
  s->tx_csn = random_u32();

  s->tx_timer = tm_new_init(p->tpool, bfd_tx_timer_hook, s, 0, 0);
  s->hold_timer = tm_new_init(p->tpool, bfd_hold_timer_hook, s, 0, 0);
  bfd_session_update_tx_interval(s);
  bfd_session_control_tx_timer(s, 1);

  s->last_state_change = current_time();

  BFD_TRACE(D_EVENTS, "Session to %I added", s->addr);

  return s;
}

static void
bfd_remove_session(struct bfd_proto *p, struct bfd_session *s)
{
  BFD_TRACE(D_EVENTS, "Session to %I removed", s->addr);
  bfd_free_iface(s->ifa);
  rfree(s->tx_timer);
  rfree(s->hold_timer);
  rfree(s->options_pool);
  HASH_REMOVE(p->session_hash_id, HASH_ID, s);
  HASH_REMOVE(p->session_hash_ip, HASH_IP, s);
  sl_free(s);
}

static void
bfd_reconfigure_session(struct bfd_session *s, struct bfd_command *cmd)
{
  struct bfd_proto *p = s->ifa->bfd;
  rfree(s->options_pool);
  s->cf = cmd->config;
  s->options_pool = cmd->options;
  rmove(s->options_pool, p->tpool);
  cmd->options = NULL;

  u32 tx = (s->loc_state == BFD_STATE_UP) ? s->cf.min_tx_int : s->cf.idle_tx_int;
  bfd_session_set_min_tx(s, tx);
  bfd_session_set_min_rx(s, s->cf.min_rx_int);
  s->detect_mult = s->cf.multiplier;
  s->passive = s->cf.passive;
  bfd_session_control_tx_timer(s, 0);
  BFD_TRACE(D_EVENTS, "Session to %I reconfigured", s->addr);
}

static void
bfd_report(struct bfd_client *c, struct bfd_sample *sample)
{
  struct bfd_sample *old = atomic_exchange(&c->sample, sample);
  if (old)
    xfree(old);
  else
  {
    struct bfd_proto *p = c->proto;
    struct bfd_client *head = atomic_load(&p->samples);
    do
      c->sample_next = head;
    while (!atomic_compare_exchange_weak(&p->samples, &head, c));
    bfd_notify_kick(p);
  }
}

static void
bfd_publish(struct bfd_session *s, bool force)
{
  btime now = current_time();
  if (!force && now < s->last_report + 100 MS)
    return;
  s->last_report = now;

  struct bfd_sample *sample = xmalloc(sizeof(*sample));
  *sample = (struct bfd_sample) {
    .generation = s->client->worker_generation,
    .view = {
      .last_state_change = s->last_state_change,
      .tx_expires = s->tx_timer->expires, .hold_expires = s->hold_timer->expires,
      .loc_id = s->loc_id, .rem_id = s->rem_id, .des_min_tx_int = s->des_min_tx_int,
      .req_min_rx_int = s->req_min_rx_int, .rem_min_tx_int = s->rem_min_tx_int,
      .rem_min_rx_int = s->rem_min_rx_int, .tx_csn = s->tx_csn, .rx_csn = s->rx_csn,
      .loc_state = s->loc_state, .rem_state = s->rem_state, .loc_diag = s->loc_diag,
      .rem_diag = s->rem_diag, .detect_mult = s->detect_mult, .rem_detect_mult = s->rem_detect_mult,
      .auth_type = s->cf.auth_type, .demand_mode = s->demand_mode,
      .rem_demand_mode = s->rem_demand_mode, .rx_csn_known = s->rx_csn_known,
      .failure_count = s->failure_count, .failure_diag = s->failure_diag,
    },
  };
  bfd_report(s->client, sample);
}

static void
bfd_command_free(struct bfd_command *cmd)
{
  if (cmd)
  {
    rfree(cmd->options);
    xfree(cmd);
  }
}

static bool
bfd_apply_commands(void *data)
{
  struct bfd_proto *p = data;
  if (!p->work_pending)
  {
    struct bfd_client *c = atomic_exchange(&p->commands, NULL);
    while (c)
    {
      struct bfd_client *next = c->command_next;
      c->command_next = p->work_pending;
      p->work_pending = c;
      c = next;
    }
  }

  btime deadline = current_time_now() + 5 MS;
  for (uint count = 0; p->work_pending && count < 256; count++)
  {
    struct bfd_client *c = p->work_pending;
    p->work_pending = c->command_next;
    struct bfd_command *cmd = atomic_exchange(&c->command, NULL);
    c->worker_generation = cmd->generation;

    if (cmd->remove)
    {
      if (c->worker)
      {
        bfd_remove_session(p, c->worker);
        c->worker = NULL;
      }
      struct bfd_sample *sample = xmalloc(sizeof(*sample));
      *sample = (struct bfd_sample) { .generation = cmd->generation, .removed = true };
      bfd_report(c, sample);
    }
    else
    {
      if (c->worker)
        bfd_reconfigure_session(c->worker, cmd);
      else
        c->worker = bfd_add_session(c, cmd);
      bfd_publish(c->worker, true);
    }

    bfd_command_free(cmd);
    if (current_time_now() >= deadline)
      break;
  }

  return p->work_pending || atomic_load(&p->commands);
}

/*
 *	BFD interfaces
 */

static struct bfd_iface_config bfd_default_iface = {
  .min_rx_int = BFD_DEFAULT_MIN_RX_INT,
  .min_tx_int = BFD_DEFAULT_MIN_TX_INT,
  .idle_tx_int = BFD_DEFAULT_IDLE_TX_INT,
  .multiplier = BFD_DEFAULT_MULTIPLIER,
};

static inline struct bfd_iface_config *
bfd_find_iface_config(struct bfd_config *cf, struct iface *iface)
{
  struct bfd_iface_config *ic;

  ic = iface ? (void *) iface_patt_find(&cf->patt_list, iface, NULL) : cf->multihop;

  return ic ? ic : &bfd_default_iface;
}

static struct bfd_iface *
bfd_get_iface(struct bfd_client *c)
{
  struct bfd_proto *p = c->proto;
  struct bfd_iface *ifa;

  WALK_LIST(ifa, p->iface_list)
    if (ipa_equal(ifa->local, c->local) && (ifa->iface.index == c->ifindex) &&
        !strcmp(ifa->iface.name, c->ifname))
      return ifa->uc++, ifa;

  ifa = mb_allocz(p->tpool, sizeof(struct bfd_iface));
  ifa->local = c->local;
  ifa->iface.index = c->ifindex;
  memcpy(ifa->iface.name, c->ifname, sizeof(ifa->iface.name));
  ifa->bfd = p;

  struct iface *iface = c->ifname[0] ? &ifa->iface : NULL;
  ifa->sk = bfd_open_tx_sk(p, c->local, iface);
  ifa->uc = 1;

  if (p->strict_bind)
    ifa->rx = bfd_open_rx_sk_bound(p, c->local, iface);

  add_tail(&p->iface_list, &ifa->n);

  return ifa;
}

static void
bfd_free_iface(struct bfd_iface *ifa)
{
  if (!ifa || --ifa->uc)
    return;

  if (ifa->sk)
  {
    sk_stop(ifa->sk);
    rfree(ifa->sk);
  }

  if (ifa->rx)
  {
    sk_stop(ifa->rx);
    rfree(ifa->rx);
  }

  rem_node(&ifa->n);
  mb_free(ifa);
}

/*
 *	BFD requests
 */

static void
bfd_request_notify(struct bfd_request *req, u8 state, u8 remote, u8 diag)
{
  u8 old_state = req->state;

  if (state == old_state)
    return;

  req->state = state;
  req->diag = diag;
  req->old_state = old_state;
  req->down = (old_state == BFD_STATE_UP) && (state == BFD_STATE_DOWN) && (remote != BFD_STATE_ADMIN_DOWN);

  if (req->hook)
    req->hook(req);
}

static void
bfd_notify_requests(struct bfd_client *c, u8 state, u8 remote, u8 diag)
{
  /* Hooks can release other requests, including the next one to notify. */
  list pending;
  init_list(&pending);
  node *n;
  WALK_LIST(n, c->requests)
  {
    struct bfd_request *req = SKIP_BACK(struct bfd_request, n, n);
    add_tail(&pending, &req->notify_node);
  }

  WALK_LIST_FIRST(n, pending)
  {
    struct bfd_request *req = SKIP_BACK(struct bfd_request, notify_node, n);
    rem_node(n);
    bfd_request_notify(req, state, remote, diag);
  }
}

static void
bfd_queue_command(struct bfd_client *c)
{
  struct bfd_proto *p = c->proto;
  struct bfd_command *cmd = xmalloc(sizeof(*cmd));
  *cmd = (struct bfd_command) { .generation = ++c->generation, .remove = EMPTY_LIST(c->requests) };
  if (!cmd->remove)
  {
    struct bfd_request *req = SKIP_BACK(struct bfd_request, n, (node *) HEAD(c->requests));
    cmd->options = rp_new(NULL, "BFD session options");
    cmd->config = bfd_merge_options(bfd_find_iface_config(p->desired_config, c->iface), &req->opts);
    if (cmd->config.passwords)
    {
      list *passwords = mb_alloc(cmd->options, sizeof(*passwords));
      init_list(passwords);
      struct password_item *item;
      WALK_LIST(item, *cmd->config.passwords)
      {
        struct password_item *copy = mb_alloc(cmd->options, sizeof(*copy));
        *copy = *item;
        copy->n = (node) {};
        char *key = mb_alloc(cmd->options, (size_t) item->length + 1);
        memcpy(key, item->password, item->length);
        key[item->length] = 0;
        copy->password = key;
        add_tail(passwords, &copy->n);
      }
      cmd->config.passwords = passwords;
    }
  }

  struct bfd_command *old = atomic_exchange(&c->command, cmd);
  if (old)
    bfd_command_free(old);
  else
  {
    struct bfd_client *head = atomic_load(&p->commands);
    do
      c->command_next = head;
    while (!atomic_compare_exchange_weak(&p->commands, &head, c));
    birdloop_wake(p->loop);
  }
}

static int
bfd_add_request(struct bfd_proto *p, struct bfd_request *req)
{
  struct bfd_config *cf = p->desired_config;

  if (p->p.vrf_set && (p->p.vrf != req->vrf))
    return 0;

  if (ipa_is_ip4(req->addr) ? !cf->accept_ipv4 : !cf->accept_ipv6)
    return 0;

  if (req->iface ? !cf->accept_direct : !cf->accept_multihop)
    return 0;

  uint ifindex = req->iface ? req->iface->index : 0;
  struct bfd_client *c = HASH_FIND(p->clients, HASH_CLIENT, req->addr, ifindex);
  if (!c)
  {
    c = mb_allocz(p->p.pool, sizeof(*c));
    c->proto = p;
    c->addr = req->addr;
    c->local = req->local;
    c->iface = req->iface;
    c->ifindex = ifindex;
    if (req->iface)
      memcpy(c->ifname, req->iface->name, sizeof(c->ifname));

    c->view = (struct bfd_view) {
      .loc_state = BFD_STATE_DOWN, .rem_state = BFD_STATE_DOWN,
      .last_state_change = current_time(),
    };
    init_list(&c->requests);
    atomic_init(&c->command, NULL);
    atomic_init(&c->sample, NULL);
    HASH_INSERT(p->clients, HASH_CLIENT, c);
    add_tail(&p->all_clients, &c->n);
  }

  bool first = EMPTY_LIST(c->requests);
  rem_node(&req->n);
  add_tail(&c->requests, &req->n);
  req->session = c;

  if (first)
    bfd_queue_command(c);

  bfd_request_notify(req, c->view.loc_state, c->view.rem_state, c->view.loc_diag);
  return 1;
}

static void
bfd_submit_request(struct bfd_request *req)
{
  node *n;

  WALK_LIST(n, bfd_proto_list)
    if (bfd_add_request(SKIP_BACK(struct bfd_proto, bfd_node, n), req))
      return;

  rem_node(&req->n);
  add_tail(&bfd_wait_list, &req->n);
  req->session = NULL;
  bfd_request_notify(req, BFD_STATE_ADMIN_DOWN, BFD_STATE_ADMIN_DOWN, 0);
}

static void
bfd_take_requests(struct bfd_proto *p)
{
  list pending;
  init_list(&pending);
  add_tail_list(&pending, &bfd_wait_list);
  init_list(&bfd_wait_list);

  node *n;
  WALK_LIST_FIRST(n, pending)
    if (!bfd_add_request(p, SKIP_BACK(struct bfd_request, n, n)))
    {
      rem_node(n);
      add_tail(&bfd_wait_list, n);
    }
}

static void
bfd_drop_requests(struct bfd_proto *p)
{
  struct bfd_client *c;
  node *n;

  WALK_LIST(c, p->all_clients)
  {
    WALK_LIST_FIRST(n, c->requests)
      bfd_submit_request(SKIP_BACK(struct bfd_request, n, n));
    bfd_command_free(atomic_exchange(&c->command, NULL));
    xfree(atomic_exchange(&c->sample, NULL));
  }
}

static const struct resclass bfd_request_class;

struct bfd_request *
bfd_request_session(pool *p, ip_addr addr, ip_addr local,
		    struct iface *iface, struct iface *vrf,
		    void (*hook)(struct bfd_request *), void *data,
		    const struct bfd_options *opts)
{
  struct bfd_request *req = ralloc(p, &bfd_request_class);

  /* Hack: self-link req->n, we will call rem_node() on it */
  req->n.prev = req->n.next = &req->n;

  req->addr = addr;
  req->local = local;
  req->iface = iface;
  req->vrf = vrf;

  if (opts)
    req->opts = *opts;

  bfd_submit_request(req);

  req->hook = hook;
  req->data = data;

  return req;
}

void
bfd_update_request(struct bfd_request *req, const struct bfd_options *opts)
{
  struct bfd_client *c = req->session;

  if (!memcmp(opts, &req->opts, sizeof(const struct bfd_options)))
    return;

  req->opts = *opts;
  if (c && !c->proto->stopping && HEAD(c->requests) == &req->n)
    bfd_queue_command(c);
}

static void
bfd_request_free(resource *r)
{
  struct bfd_request *req = (struct bfd_request *) r;
  struct bfd_client *c = req->session;
  bool first = c && HEAD(c->requests) == &req->n;
  rem_node(&req->n);
  if (NODE_VALID(&req->notify_node))
    rem_node(&req->notify_node);

  if (first && !c->proto->stopping)
  {
    /* A new request can now use a different local address or interface. */
    if (EMPTY_LIST(c->requests))
      HASH_REMOVE(c->proto->clients, HASH_CLIENT, c);

    bfd_queue_command(c);
  }
}

static void
bfd_request_dump(struct dump_request *dreq, resource *r)
{
  struct bfd_request *req = (struct bfd_request *) r;

  RDUMP("(code %p, data %p)\n", req->hook, req->data);
}

static const struct resclass bfd_request_class = {
  .name = "BFD request",
  .size = sizeof(struct bfd_request),
  .free = bfd_request_free,
  .dump = bfd_request_dump,
};


/*
 *	BFD neighbors
 */

static void
bfd_neigh_notify(struct neighbor *nb)
{
  struct bfd_proto *p = (struct bfd_proto *) nb->proto;
  struct bfd_neighbor *n = nb->data;

  if (!n || p->stopping)
    return;

  if ((nb->scope > 0) && !n->req)
  {
    ip_addr local = ipa_nonzero(n->local) ? n->local : nb->ifa->ip;
    n->req = bfd_request_session(p->p.pool, n->addr, local, nb->iface, p->p.vrf, NULL, NULL, NULL);
  }

  if ((nb->scope <= 0) && n->req)
  {
    rfree(n->req);
    n->req = NULL;
  }
}

static void
bfd_start_neighbor(struct bfd_proto *p, struct bfd_neighbor *n)
{
  n->active = 1;

  if (n->multihop)
  {
    n->req = bfd_request_session(p->p.pool, n->addr, n->local, NULL, p->p.vrf, NULL, NULL, NULL);
    return;
  }

  struct neighbor *nb = neigh_find(&p->p, n->addr, n->iface, NEF_STICKY);
  if (!nb)
  {
    log(L_ERR "%s: Invalid remote address %I%J", p->p.name, n->addr, n->iface);
    return;
  }

  if (nb->data)
  {
    log(L_ERR "%s: Duplicate neighbor %I", p->p.name, n->addr);
    return;
  }

  n->neigh = nb;
  nb->data = n;

  if (nb->scope > 0)
    bfd_neigh_notify(nb);
  else
    TRACE(D_EVENTS, "Waiting for %I%J to become my neighbor", n->addr, n->iface);
}

static void
bfd_stop_neighbor(struct bfd_proto *p UNUSED, struct bfd_neighbor *n)
{
  if (n->neigh)
    n->neigh->data = NULL;
  n->neigh = NULL;

  rfree(n->req);
  n->req = NULL;
}

static inline int
bfd_same_neighbor(struct bfd_neighbor *x, struct bfd_neighbor *y)
{
  return ipa_equal(x->addr, y->addr) && ipa_equal(x->local, y->local) &&
    (x->iface == y->iface) && (x->multihop == y->multihop);
}

static void
bfd_reconfigure_neighbors(struct bfd_proto *p, struct bfd_config *new)
{
  struct bfd_config *old = (struct bfd_config *) (p->p.cf);
  struct bfd_neighbor *on, *nn;

  WALK_LIST(on, old->neigh_list)
  {
    WALK_LIST(nn, new->neigh_list)
      if (bfd_same_neighbor(nn, on))
      {
	nn->neigh = on->neigh;
	if (nn->neigh)
	  nn->neigh->data = nn;

	nn->req = on->req;
	nn->active = 1;
	goto next;
      }

    bfd_stop_neighbor(p, on);
  next:;
  }

  WALK_LIST(nn, new->neigh_list)
    if (!nn->active)
      bfd_start_neighbor(p, nn);
}


/*
 *	BFD notify socket
 */

/* This core notify code should be replaced after main loop transition to birdloop */

int pipe(int pipefd[2]);
void pipe_drain(int fd);
void pipe_kick(int fd);

static int
bfd_notify_hook(sock *sk, uint len UNUSED)
{
  struct bfd_proto *p = sk->data;
  pipe_drain(sk->fd);

  if (!p->notify_pending)
  {
    struct bfd_client *c = atomic_exchange(&p->samples, NULL);
    while (c)
    {
      struct bfd_client *next = c->sample_next;
      c->sample_next = p->notify_pending;
      p->notify_pending = c;
      c = next;
    }
  }

  btime deadline = current_time_now() + 5 MS;
  for (uint count = 0; p->notify_pending && count < 256; count++)
  {
    struct bfd_client *c = p->notify_pending;
    p->notify_pending = c->sample_next;
    struct bfd_sample *sample = atomic_exchange(&c->sample, NULL);
    if (sample->removed)
    {
      ASSERT((sample->generation == c->generation) && EMPTY_LIST(c->requests));
      rem_node(&c->n);
      mb_free(c);
    }
    else if (sample->generation == c->generation)
    {
      u8 old_state = c->view.loc_state;
      bool failed = (old_state == BFD_STATE_UP) &&
        (sample->view.failure_count != c->view.failure_count);

      c->view = sample->view;
      /* A genuine failure can be followed by recovery in the same mailbox. */
      if (failed)
        bfd_notify_requests(c, BFD_STATE_DOWN, BFD_STATE_DOWN, c->view.failure_diag);

      if ((failed ? BFD_STATE_DOWN : old_state) != c->view.loc_state)
        bfd_notify_requests(c, c->view.loc_state, c->view.rem_state, c->view.loc_diag);
    }

    xfree(sample);
    if (p->stopping || current_time_now() >= deadline)
      break;
  }

  if (!p->stopping && (p->notify_pending || atomic_load(&p->samples)))
    bfd_notify_kick(p);
  return 0;
}

static inline void
bfd_notify_kick(struct bfd_proto *p)
{
  pipe_kick(p->notify_ws->fd);
}

static void
bfd_noterr_hook(sock *sk, int err)
{
  struct bfd_proto *p = sk->data;
  log(L_ERR "%s: Notify socket error: %m", p->p.name, err);
}

static void
bfd_notify_init(struct bfd_proto *p)
{
  int pfds[2];
  sock *sk;

  int rv = pipe(pfds);
  if (rv < 0)
    die("pipe: %m");

  sk = sk_new(p->p.pool);
  sk->type = SK_MAGIC;
  sk->rx_hook = bfd_notify_hook;
  sk->err_hook = bfd_noterr_hook;
  sk->fd = pfds[0];
  sk->data = p;
  if (sk_open(sk) < 0)
    die("bfd: sk_open failed");
  p->notify_rs = sk;

  /* The write sock is not added to any event loop */
  sk = sk_new(p->p.pool);
  sk->type = SK_MAGIC;
  sk->fd = pfds[1];
  sk->data = p;
  sk->flags = SKF_THREAD;
  if (sk_open(sk) < 0)
    die("bfd: sk_open failed");
  p->notify_ws = sk;
}


/*
 *	BFD protocol glue
 */

static struct proto *
bfd_init(struct proto_config *c)
{
  struct bfd_proto *p = proto_new(c);

  atomic_init(&p->worker_debug, p->p.debug);
  p->p.neigh_notify = bfd_neigh_notify;

  return &p->p;
}

void
bfd_update_debug(struct proto *P)
{
  struct bfd_proto *p = (struct bfd_proto *) P;
  atomic_store_explicit(&p->worker_debug, P->debug, memory_order_relaxed);
}

static void
bfd_start_worker(void *data)
{
  struct bfd_proto *p = data;
  if (p->strict_bind)
    return;
  if (p->accept_ipv4 && p->accept_direct)
    bfd_open_rx_sk(p, 0, SK_IPV4);
  if (p->accept_ipv4 && p->accept_multihop)
    bfd_open_rx_sk(p, 1, SK_IPV4);
  if (p->accept_ipv6 && p->accept_direct)
    bfd_open_rx_sk(p, 0, SK_IPV6);
  if (p->accept_ipv6 && p->accept_multihop)
    bfd_open_rx_sk(p, 1, SK_IPV6);
}

static void
bfd_cleanup_worker(void *data)
{
  struct bfd_proto *p = data;
  rfree(p->tpool);
  p->tpool = NULL;
}

static int
bfd_start(struct proto *P)
{
  struct bfd_proto *p = (struct bfd_proto *) P;
  struct bfd_config *cf = (struct bfd_config *) (P->cf);

  p->loop = birdloop_new();
  p->desired_config = cf;
  p->stopping = false;
  p->tpool = rp_new(NULL, "BFD thread root");
  size_t name_len = strlen(P->name) + 1;
  p->worker_name = memcpy(mb_alloc(p->tpool, name_len), P->name, name_len);
  p->worker_vrf = NULL;
  if (P->vrf)
  {
    p->worker_vrf = mb_allocz(p->tpool, sizeof(*p->worker_vrf));
    memcpy(p->worker_vrf->name, P->vrf->name, sizeof(P->vrf->name));
    p->worker_vrf->index = P->vrf->index;
  }
  bfd_update_debug(P);
  p->strict_bind = cf->strict_bind;
  p->zero_udp6_checksum_rx = cf->zero_udp6_checksum_rx;
  p->accept_ipv4 = cf->accept_ipv4;
  p->accept_ipv6 = cf->accept_ipv6;
  p->accept_direct = cf->accept_direct;
  p->accept_multihop = cf->accept_multihop;
  p->work_pending = p->notify_pending = NULL;
  atomic_init(&p->commands, NULL);
  atomic_init(&p->samples, NULL);
  HASH_INIT(p->clients, P->pool, 8);
  init_list(&p->all_clients);
  birdloop_set_work(p->loop, bfd_start_worker, bfd_apply_commands, bfd_cleanup_worker, p);

  p->session_slab = sl_new(p->tpool, sizeof(struct bfd_session));
  HASH_INIT(p->session_hash_id, p->tpool, 8);
  HASH_INIT(p->session_hash_ip, p->tpool, 8);

  init_list(&p->iface_list);

  bfd_notify_init(p);

  add_tail(&bfd_proto_list, &p->bfd_node);

  bfd_take_requests(p);

  struct bfd_neighbor *n;
  WALK_LIST(n, cf->neigh_list)
    bfd_start_neighbor(p, n);

  birdloop_start(p->loop);

  return PS_UP;
}


static void
bfd_stopped(void *data)
{
  struct bfd_proto *p = data;
  struct proto *P = &p->p;
  struct bfd_config *cf = (struct bfd_config *) (P->cf);

  struct bfd_neighbor *n;
  WALK_LIST(n, cf->neigh_list)
    bfd_stop_neighbor(p, n);

  bfd_drop_requests(p);

  birdloop_free(p->loop);

  proto_notify_state(P, PS_DOWN);
}

static void
bfd_wait_for_stop(timer *t)
{
  struct bfd_proto *p = t->data;

  if (!birdloop_join(p->loop, p->p.pool, bfd_stopped, p))
    tm_start(t, 100 MS);
}

static int
bfd_shutdown(struct proto *P)
{
  struct bfd_proto *p = (struct bfd_proto *) P;

  rem_node(&p->bfd_node);
  p->stopping = true;
  p->notify_rs->rx_hook = NULL;
  birdloop_stop(p->loop);

  timer *retry = tm_new_init(P->pool, bfd_wait_for_stop, p, 0, 0);
  bfd_wait_for_stop(retry);
  return PS_STOP;
}
static int
bfd_reconfigure(struct proto *P, struct proto_config *c)
{
  struct bfd_proto *p = (struct bfd_proto *) P;
  struct bfd_config *old = (struct bfd_config *) (P->cf);
  struct bfd_config *new = (struct bfd_config *) c;

  if (p->stopping)
    return 0;

  /* TODO: Improve accept reconfiguration */
  if ((new->accept_ipv4 != old->accept_ipv4) ||
      (new->accept_ipv6 != old->accept_ipv6) ||
      (new->accept_direct != old->accept_direct) ||
      (new->accept_multihop != old->accept_multihop) ||
      (new->strict_bind != old->strict_bind) ||
      (new->zero_udp6_checksum_rx != old->zero_udp6_checksum_rx))
    return 0;

  bfd_update_debug(P);
  p->desired_config = new;
  HASH_WALK(p->clients, next_hash, client)
    bfd_queue_command(client);
  HASH_WALK_END;

  bfd_reconfigure_neighbors(p, new);

  return 1;
}

static void
bfd_copy_config(struct proto_config *dest, struct proto_config *src UNUSED)
{
  struct bfd_config *d = (struct bfd_config *) dest;
  // struct bfd_config *s = (struct bfd_config *) src;

  /* We clean up patt_list and neigh_list, neighbors and ifaces are non-sharable */
  init_list(&d->patt_list);
  init_list(&d->neigh_list);
}

static void
bfd_show_session(const struct bfd_client *c, int details)
{
  const struct bfd_view *s = &c->view;

  u8 loc_state = s->loc_state;
  u8 rem_state = s->rem_state;
  u8 loc_diag = s->loc_diag;
  u8 rem_diag = s->rem_diag;
  uint loc_id = s->loc_id;
  uint rem_id = s->rem_id;

  const char *ifname = c->iface ? c->ifname : "---";
  btime tx_int = s->tx_expires ? MAX(s->des_min_tx_int, s->rem_min_rx_int) : 0;
  btime timeout = (btime) MAX(s->req_min_rx_int, s->rem_min_tx_int) * s->rem_detect_mult;
  u8 auth_type = s->auth_type;

  loc_state = (loc_state < 4) ? loc_state : 0;
  rem_state = (rem_state < 4) ? rem_state : 0;

  byte dbuf[BFD_DIAG_BUFFER_SIZE];
  byte tbuf[TM_DATETIME_BUFFER_SIZE];
  tm_format_time(tbuf, (this_cli->tf ?: &config->tf_proto), s->last_state_change);

  if (!details)
  {
    cli_msg(-1020, "%-25I %-10s %-10s %-12s  %7t  %7t",
	    c->addr, ifname, bfd_state_names[loc_state], tbuf, tx_int, timeout);

    return;
  }

  cli_msg(-1020, "  %-21s %I", "Address:", c->addr);
  cli_msg(-1020, "  %-21s %s", "Interface:", ifname);
  cli_msg(-1020, "  %-21s %s", "Session type:", c->iface ? "Direct" : "Multihop");
  cli_msg(-1020, "  %-21s %s", "Session state:", bfd_state_names[loc_state]);
  cli_msg(-1020, "  %-21s %s", "Remote state:", bfd_state_names[rem_state]);
  cli_msg(-1020, "  %-21s %s", "Last state change:", tbuf);
  cli_msg(-1020, "  %-21s %s", "Local diagnostic:", bfd_diag_name(loc_diag, dbuf));
  cli_msg(-1020, "  %-21s %s", "Remote diagnostic:", bfd_diag_name(rem_diag, dbuf));
  cli_msg(-1020, "  %-21s %u", "Local discriminator:", loc_id);
  cli_msg(-1020, "  %-21s %u", "Remote discriminator:", rem_id);

  if (s->tx_expires)
    cli_msg(-1020, "  %-21s %t / %t", "Transmit timer:", MAX(s->tx_expires - current_time(), 0), tx_int);

  if (s->hold_expires)
    cli_msg(-1020, "  %-21s %t / %t", "Detect timer:", MAX(s->hold_expires - current_time(), 0), timeout);

  cli_msg(-1020, "  Local parameters:");
  cli_msg(-1020, "    %-19s %t", "Min TX interval:", (btime) s->des_min_tx_int);
  cli_msg(-1020, "    %-19s %t", "Min RX interval:", (btime) s->req_min_rx_int);
  cli_msg(-1020, "    %-19s %s", "Demand mode:", s->demand_mode ? "Yes" : "No");
  cli_msg(-1020, "    %-19s %i", "Multiplier:", s->detect_mult);
  cli_msg(-1020, "  Remote parameters:");
  cli_msg(-1020, "    %-19s %t", "Min TX interval:", (btime) s->rem_min_tx_int);
  cli_msg(-1020, "    %-19s %t", "Min RX interval:", (btime) s->rem_min_rx_int);
  cli_msg(-1020, "    %-19s %s", "Demand mode:", s->rem_demand_mode ? "Yes" : "No");
  cli_msg(-1020, "    %-19s %i", "Multiplier:", s->rem_detect_mult);

  if (auth_type)
  {
    cli_msg(-1020, "  Authentication:");
    cli_msg(-1020, "    %-19s %s", "Type:", bfd_auth_name(auth_type));

    if (s->rx_csn_known)
      cli_msg(-1020, "    %-19s %u", "RX CSN:", s->rx_csn);

    if (auth_type > BFD_AUTH_SIMPLE)
      cli_msg(-1020, "    %-19s %u", "TX CSN:", s->tx_csn);
  }

  cli_msg(-1020, "");
}

void
bfd_show_sessions(struct proto *P, struct bfd_show_sessions_cmd *args)
{
  struct bfd_proto *p = (struct bfd_proto *) P;

  if (p->p.proto_state != PS_UP)
  {
    cli_msg(-1020, "%s: is not up", p->p.name);
    return;
  }

  cli_msg(-1020, "%s:", p->p.name);
  if (!args->verbose)
    cli_msg(-1020, "%-25s %-10s %-10s %-12s  %8s %8s",
	  "IP address", "Interface", "State", "Since", "Interval", "Timeout");

  HASH_WALK(p->clients, next_hash, c)
  {
    if (EMPTY_LIST(c->requests))
      continue;

    if (args->address.type && !ipa_in_netX(c->addr, &args->address))
      continue;

    if (args->iface && (c->iface != args->iface))
      continue;

    if (ipa_is_ip4(c->addr) ? args->ipv6 :  args->ipv4)
      continue;

    if (c->iface ? args->multihop : args->direct)
      continue;

    bfd_show_session(c, args->verbose);
  }
  HASH_WALK_END;
}


struct protocol proto_bfd = {
  .name =		"BFD",
  .template =		"bfd%d",
  .class =		PROTOCOL_BFD,
  .proto_size =		sizeof(struct bfd_proto),
  .config_size =	sizeof(struct bfd_config),
  .init =		bfd_init,
  .start =		bfd_start,
  .shutdown =		bfd_shutdown,
  .reconfigure =	bfd_reconfigure,
  .copy_config =	bfd_copy_config,
};

void
bfd_build(void)
{
  proto_build(&proto_bfd);
}
