/*
 *	BIRD -- Linux shared IPv6 nexthops
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

#include <errno.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "nest/bird.h"
#include "nest/route.h"
#include "nest/protocol.h"
#include "nest/cli.h"
#include "sysdep/unix/krt.h"
#include "lib/hash.h"
#include "lib/string.h"
#include "sysdep/linux/netlink-sys.h"
#include "sysdep/linux/netlink-nh.h"

#ifdef __has_include
#if __has_include(<linux/nexthop.h>)
#include <linux/nexthop.h>
#define HAVE_NEXTHOP_UAPI
#endif
#endif

#ifndef HAVE_NEXTHOP_UAPI
/* Stable Linux UAPI subset, for builds with older userspace headers. */
struct nhmsg {
  u8 nh_family, nh_scope, nh_protocol, resvd;
  u32 nh_flags;
};

struct nexthop_grp {
  u32 id;
  u32 weight_reserved;
};

enum {
  NHA_UNSPEC, NHA_ID, NHA_GROUP, NHA_GROUP_TYPE, NHA_BLACKHOLE,
  NHA_OIF, NHA_GATEWAY, NHA_ENCAP_TYPE, NHA_ENCAP, NHA_GROUPS,
  NHA_MASTER, NHA_FDB
};
#endif

#define NH_AUDIT_INTERVAL (60 S)

struct nl_nh_key {
  ip6_addr gateway;
  u32 ifindex;
  u32 onlink;
};

struct nl_nh_entry {
  struct nl_nh_entry *next_id, *next_key;
  struct nl_nh_key key;
  u32 id;
  bool present, supported, bird, referenced;
};

struct nl_nh_db {
  pool *pool;
  HASH(struct nl_nh_entry) ids;
  HASH(struct nl_nh_entry) keys;
  uint referenced_routes;
  u32 first, last;
  bool conflict;
};

struct krt_nh_state {
  struct krt_proto *proto;
  struct nl_nh_db *db;
  timer *audit;
  btime last_audit;
  u32 first, last, cursor;
  uint errors, reclaimed, incomplete;
  bool enabled, refresh, uncertain;
};

#define NHI_KEY(x)	x->id
#define NHI_NEXT(x)	x->next_id
#define NHI_EQ(a,b)	((a) == (b))
#define NHI_FN(id)	u32_hash(id)
#define NHI_REHASH	nhi_rehash
#define NHI_PARAMS	/4, *2, 1, 1, 5, 20

#define NHK_KEY(x)	x->key
#define NHK_NEXT(x)	x->next_key
#define NHK_EQ(a,b)	(ip6_equal((a).gateway, (b).gateway) && \
			 (a).ifindex == (b).ifindex && (a).onlink == (b).onlink)
#define NHK_FN(k)	(ip6_hash((k).gateway) ^ u32_hash((k).ifindex ^ (k).onlink))
#define NHK_REHASH	nhk_rehash
#define NHK_PARAMS	/4, *2, 1, 1, 5, 20

HASH_DEFINE_REHASH_FN(NHI, struct nl_nh_entry)
HASH_DEFINE_REHASH_FN(NHK, struct nl_nh_entry)

typedef int (*nh_dump_hook)(const struct nlmsghdr *, void *);

/* Keep read-only audits separate from the route sync and notification sockets.
 * Incomplete dumps are errors, including a nonzero status inside NLMSG_DONE.
 */
static int
nh_exchange(struct nlmsghdr *request, nh_dump_hook hook, void *data)
{
  int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd < 0)
    return -errno;

  struct timeval timeout = { .tv_sec = 3 };
  struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
  int err = -EIO;
  if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0)
  {
    err = -errno;
    goto done;
  }

  request->nlmsg_seq = 1;
  if (sendto(fd, request, request->nlmsg_len, 0, (struct sockaddr *) &kernel, sizeof(kernel)) < 0)
  {
    err = -errno;
    goto done;
  }

  union {
    struct nlmsghdr align;
    byte data[32768];
  } rx;

  for (;;)
  {
    struct sockaddr_nl from;
    struct iovec iov = { rx.data, sizeof(rx.data) };
    struct msghdr msg = {
      .msg_name = &from, .msg_namelen = sizeof(from),
      .msg_iov = &iov, .msg_iovlen = 1,
    };
    int size = recvmsg(fd, &msg, 0);
    if (size < 0)
    {
      if (errno == EINTR)
	continue;
      err = -errno;
      goto done;
    }
    if (!size || (msg.msg_flags & MSG_TRUNC) || (msg.msg_namelen < sizeof(from)) || from.nl_pid)
      goto done;

    for (struct nlmsghdr *h = (void *) rx.data; NLMSG_OK(h, size); h = NLMSG_NEXT(h, size))
    {
      if (h->nlmsg_seq != request->nlmsg_seq)
	continue;

      if (h->nlmsg_flags & NLM_F_DUMP_INTR)
      {
	err = -EAGAIN;
	goto done;
      }

      switch (h->nlmsg_type)
      {
      case NLMSG_ERROR:
	if (h->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr)))
	  goto done;

	err = ((struct nlmsgerr *) NLMSG_DATA(h))->error;
	if (hook && !err)
	  err = -EBADMSG;
	goto done;

      case NLMSG_DONE:
	if (!hook)
	  goto done;
	err = 0;
	if (NLMSG_PAYLOAD(h, 0) >= sizeof(err))
	  memcpy(&err, NLMSG_DATA(h), sizeof(err));
	else if (NLMSG_PAYLOAD(h, 0))
	  err = -EBADMSG;
	goto done;

      default:
	if (!hook)
	  goto done;
	err = hook(h, data);
	if (err)
	  goto done;
	err = -EIO;
      }
    }
    if (size)
      goto done;
  }

done:
  close(fd);
  return err;
}

static int
nh_dump_objects(nh_dump_hook hook, void *data)
{
  struct {
    struct nlmsghdr h;
    struct nhmsg n;
  } r = {
    .h = { .nlmsg_type = RTM_GETNEXTHOP, .nlmsg_flags = NLM_F_DUMP | NLM_F_REQUEST,
	   .nlmsg_len = NLMSG_LENGTH(sizeof(struct nhmsg)) },
  };

  return nh_exchange(&r.h, hook, data);
}

static int
nh_dump_routes(nh_dump_hook hook, void *data)
{
  struct {
    struct nlmsghdr h;
    struct rtmsg r;
  } req = {
    .h = { .nlmsg_type = RTM_GETROUTE, .nlmsg_flags = NLM_F_DUMP | NLM_F_REQUEST,
	   .nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg)) },
  };

  return nh_exchange(&req.h, hook, data);
}

static int
nh_write(u32 id, const struct nl_nh_key *key)
{
  struct {
    struct nlmsghdr h;
    struct nhmsg n;
    struct rtattr id_attr;
    u32 id;
    struct rtattr oif_attr;
    u32 oif;
    struct rtattr gw_attr;
    byte gateway[16];
  } r = {
    .h = { .nlmsg_type = key ? RTM_NEWNEXTHOP : RTM_DELNEXTHOP,
	   .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK,
	   .nlmsg_len = NLMSG_LENGTH(sizeof(struct nhmsg)) + RTA_LENGTH(sizeof(u32)) },
    .id_attr = { .rta_type = NHA_ID, .rta_len = RTA_LENGTH(sizeof(u32)) },
    .id = id,
  };

  if (key)
  {
    r.h.nlmsg_flags |= NLM_F_CREATE | NLM_F_EXCL;
    r.h.nlmsg_len = sizeof(r);
    r.n.nh_family = AF_INET6;
    r.n.nh_protocol = RTPROT_BIRD;
    r.n.nh_flags = key->onlink;
    r.oif_attr = (struct rtattr) { .rta_type = NHA_OIF, .rta_len = RTA_LENGTH(sizeof(u32)) };
    r.oif = key->ifindex;
    r.gw_attr = (struct rtattr) { .rta_type = NHA_GATEWAY, .rta_len = RTA_LENGTH(16) };
    put_ip6(r.gateway, key->gateway);
  }

  return nh_exchange(&r.h, NULL, NULL);
}

static struct nl_nh_entry *
nh_db_entry(struct nl_nh_db *db, u32 id)
{
  struct nl_nh_entry *e = HASH_FIND(db->ids, NHI, id);
  if (!e)
  {
    e = mb_allocz(db->pool, sizeof(*e));
    e->id = id;
    HASH_INSERT2(db->ids, NHI, db->pool, e);
  }
  return e;
}

static inline bool
nh_db_contains(const struct nl_nh_db *db, u32 id)
{
  return !db->first || (id >= db->first && id <= db->last);
}

static int
nh_read_object(const struct nlmsghdr *h, void *data)
{
  struct nl_nh_db *db = data;
  if (h->nlmsg_type != RTM_NEWNEXTHOP || h->nlmsg_len < NLMSG_LENGTH(sizeof(struct nhmsg)))
    return -EBADMSG;

  const struct nhmsg *msg = NLMSG_DATA(h);
  struct rtattr *a = (void *) ((byte *) NLMSG_DATA(h) + NLMSG_ALIGN(sizeof(*msg)));
  int len = NLMSG_PAYLOAD(h, sizeof(*msg));
  struct nl_nh_key key = { .onlink = msg->nh_flags & RTNH_F_ONLINK };
  bool gateway = false, simple = true;
  u32 id = 0;

  for (; RTA_OK(a, len); a = RTA_NEXT(a, len))
    switch (a->rta_type)
    {
    case NHA_ID:
      if (RTA_PAYLOAD(a) != sizeof(u32))
	return -EBADMSG;
      memcpy(&id, RTA_DATA(a), sizeof(id));
      break;

    case NHA_OIF:
      if (RTA_PAYLOAD(a) != sizeof(u32))
	return -EBADMSG;
      memcpy(&key.ifindex, RTA_DATA(a), sizeof(key.ifindex));
      break;

    case NHA_GATEWAY:
      if (msg->nh_family == AF_INET6)
      {
	if (RTA_PAYLOAD(a) != 16)
	  return -EBADMSG;
	key.gateway = get_ip6(RTA_DATA(a));
	gateway = true;
      }
      break;

    case NHA_GROUP:
      if (RTA_PAYLOAD(a) % sizeof(struct nexthop_grp))
	return -EBADMSG;

      for (uint i = 0; i < RTA_PAYLOAD(a) / sizeof(struct nexthop_grp); i++)
      {
	struct nexthop_grp group;
	memcpy(&group, (byte *) RTA_DATA(a) + i * sizeof(group), sizeof(group));
	if (!group.id)
	  return -EBADMSG;
	if (nh_db_contains(db, group.id))
	  nh_db_entry(db, group.id)->referenced = true;
      }

      simple = false;
      break;

    case NHA_BLACKHOLE:
    case NHA_ENCAP_TYPE:
    case NHA_ENCAP:
    case NHA_FDB:
      simple = false;
      break;
    }

  if (len || !id)
    return -EBADMSG;

  if (!nh_db_contains(db, id))
    return 0;

  struct nl_nh_entry *e = nh_db_entry(db, id);
  if (e->present)
    return -EAGAIN;

  e->present = true;
  e->bird = msg->nh_protocol == RTPROT_BIRD;
  e->supported = simple && gateway && key.ifindex && ip6_nonzero(key.gateway);
  e->key = key;
  return 0;
}

struct nh_route_audit {
  struct nl_nh_db *db;
  const struct krt_config *cf;
  bool conflict;
};

static int
nh_read_reference(const struct nlmsghdr *h, void *data)
{
  struct nh_route_audit *audit = data;
  if (h->nlmsg_type != RTM_NEWROUTE || h->nlmsg_len < NLMSG_LENGTH(sizeof(struct rtmsg)))
    return -EBADMSG;

  const struct rtmsg *r = NLMSG_DATA(h);
  struct rtattr *a = RTM_RTA(r);
  int len = RTM_PAYLOAD(h);
  u32 table = r->rtm_table, metric = 0, id = 0;

  for (; RTA_OK(a, len); a = RTA_NEXT(a, len))
  {
    u32 *out;
    switch (a->rta_type)
    {
    case RTA_NH_ID: out = &id; break;
    case RTA_TABLE: out = &table; break;
    case RTA_PRIORITY: out = &metric; break;
    default: continue;
    }

    if (RTA_PAYLOAD(a) != sizeof(*out))
      return -EBADMSG;
    memcpy(out, RTA_DATA(a), sizeof(*out));
  }
  if (len)
    return -EBADMSG;

  if (id && audit->db)
  {
    struct nl_nh_entry *e = HASH_FIND(audit->db->ids, NHI, id);
    if (e)
      e->referenced = true;
    if (e && e->bird)
      audit->db->referenced_routes++;
  }

  if ((r->rtm_family == AF_INET6) && (table == audit->cf->sys.table_id) &&
      (metric == audit->cf->sys.metric) && (r->rtm_protocol != RTPROT_BIRD))
    audit->conflict = true;

  return 0;
}

static int
nh_probe_reply(const struct nlmsghdr *h, void *data UNUSED)
{
  return h->nlmsg_type == RTM_NEWNEXTHOP ? 0 : -EBADMSG;
}

int
krt_nh_check_config(const struct krt_config *cf)
{
  int err = nh_dump_objects(nh_probe_reply, NULL);
  if (err)
    return err;

  struct nh_route_audit audit = { .cf = cf };
  err = nh_dump_routes(nh_read_reference, &audit);
  return err ?: (audit.conflict ? -EADDRINUSE : 0);
}

static struct nl_nh_db *
nh_db_new(pool *parent)
{
  pool *pool = rp_new(parent, "Kernel nexthop objects");
  struct nl_nh_db *db = mb_allocz(pool, sizeof(*db));
  db->pool = pool;
  HASH_INIT(db->ids, pool, 5);
  HASH_INIT(db->keys, pool, 5);
  return db;
}

void
nl_nh_read_free(struct nl_nh_db *db)
{
  if (db)
    rfree(db->pool);
}

int
nl_nh_read(struct nl_nh_db **db, u32 id, ip_addr *gw, u32 *ifindex, byte *flags)
{
  if (!*db)
  {
    *db = nh_db_new(krt_pool);
    if (nh_dump_objects(nh_read_object, *db) < 0)
    {
      /* Remember the failed lookup for the rest of this scan. */
      nl_nh_read_free(*db);
      *db = nh_db_new(krt_pool);
      return 0;
    }
  }

  struct nl_nh_entry *e = HASH_FIND((*db)->ids, NHI, id);
  if (!e || !e->supported)
    return 0;

  *gw = ipa_from_ip6(e->key.gateway);
  *ifindex = e->key.ifindex;
  *flags |= e->key.onlink ? RNF_ONLINK : 0;
  return 1;
}

static inline bool
nh_owned(const struct krt_nh_state *s, const struct nl_nh_entry *e)
{
  return e->present && e->bird && e->supported && (e->id >= s->first) && (e->id <= s->last);
}

static void
nh_schedule_audit(struct krt_nh_state *s)
{
  if (!tm_active(s->audit))
    tm_start(s->audit, MAX(1 S, s->last_audit + NH_AUDIT_INTERVAL - current_time()));
}

/* Nexthop deletion also removes its kernel routes. Audit the whole namespace,
 * including group memberships, before deleting any IDs in the reserved range.
 * The range is exclusively managed by this instance.
 */
static int
nh_audit(struct krt_nh_state *s, const struct krt_config *cf, bool collect)
{
  struct nl_nh_db *db = nh_db_new(s->proto->p.pool);
  db->first = s->first;
  db->last = s->last;
  struct nh_route_audit audit = { .db = db, .cf = cf };
  int err = nh_dump_objects(nh_read_object, db);
  if (!err)
    err = nh_dump_routes(nh_read_reference, &audit);

  s->last_audit = current_time();
  if (err)
  {
    s->incomplete++;
    s->uncertain = true;
    nl_nh_read_free(db);
    return err;
  }

  db->conflict = audit.conflict;
  bool safe = !s->uncertain;
  s->uncertain = false;
  bool retry = false;
  HASH_WALK_DELSAFE(db->ids, next_id, e)
  {
    if (!nh_owned(s, e))
      continue;

    if (collect && safe && !e->referenced)
    {
      int rv = nh_write(e->id, NULL);
      if (!rv || rv == -ENOENT || rv == -ESRCH)
      {
	HASH_REMOVE(db->ids, NHI, e);
	mb_free(e);
	s->reclaimed++;
	continue;
      }
      s->errors++;
      retry = true;
    }

    if (e->key.ifindex && !HASH_FIND(db->keys, NHK, e->key))
      HASH_INSERT2(db->keys, NHK, db->pool, e);
  }
  HASH_WALK_DELSAFE_END;

  if (collect && s->db)
  {
    /* A lost notification can hide both removal of a nexthop and removal
     * of its routes. Reconcile the FIB after recovering the object view. */
    bool rescan = !safe;
    HASH_WALK(s->db->keys, next_key, old)
    {
      struct nl_nh_entry *now = HASH_FIND(db->ids, NHI, old->id);
      if (!now)
	rescan = true;
    }
    HASH_WALK_END;
    if (rescan && s->proto->ready)
      krt_request_scan(s->proto);
  }

  nl_nh_read_free(s->db);
  s->db = db;
  s->refresh = false;
  if (collect && (!safe || retry))
    nh_schedule_audit(s);

  return 0;
}

static void
nh_audit_timer(timer *t)
{
  struct krt_nh_state *s = t->data;
  struct krt_proto *p = s->proto;
  int err = nh_audit(s, KRT_CF, true);
  if (err)
  {
    log(L_WARN "%s: Nexthop audit incomplete: %s", s->proto->p.name, strerror(-err));
    nh_schedule_audit(s);
  }
}

int
krt_nh_start(struct krt_proto *p, const struct krt_config *cf)
{
  if (!cf->sys.nh_first)
    return 1;

  struct krt_nh_state *s = mb_allocz(p->p.pool, sizeof(*s));
  s->proto = p;
  s->first = s->cursor = cf->sys.nh_first;
  s->last = cf->sys.nh_last;
  s->enabled = true;
  s->audit = tm_new_init(p->p.pool, nh_audit_timer, s, 0, 0);

  int err = nh_audit(s, cf, false);
  if (err || s->db->conflict)
  {
    if (err)
      log(L_ERR "%s: Nexthop objects unavailable: %s", p->p.name, strerror(-err));
    else
      log(L_ERR "%s: Nexthop objects require an exclusive kernel metric %u in table %u",
	  p->p.name, cf->sys.metric, cf->sys.table_id);
    nl_nh_read_free(s->db);
    rfree(s->audit);
    mb_free(s);
    return 0;
  }

  p->sys.nh = s;
  nh_schedule_audit(s);
  return 1;
}

void
krt_nh_stop(struct krt_proto *p)
{
  struct krt_nh_state *s = p->sys.nh;
  if (!s)
    return;

  tm_stop(s->audit);
  /* The UNIX syncer has already flushed routes unless it is preserving them. */
  nh_audit(s, KRT_CF, true);
  rfree(s->audit);
  nl_nh_read_free(s->db);
  mb_free(s);
  p->sys.nh = NULL;
}

int
krt_nh_reconfigure(struct krt_proto *p, const struct krt_config *cf)
{
  struct krt_nh_state *s = p->sys.nh;
  if (!cf->sys.nh_first)
  {
    if (s && s->enabled)
    {
      /* Keep ownership while the next route scan converts routes to inline. */
      s->enabled = false;
      krt_request_scan(p);
      nh_schedule_audit(s);
    }

    return 1;
  }

  if (s)
  {
    if ((s->first != cf->sys.nh_first) || (s->last != cf->sys.nh_last))
      return 0;

    if (s->enabled)
      return 1;

    if (nh_audit(s, cf, false) || s->db->conflict)
      return 0;

    s->enabled = true;
  }
  else if (!krt_nh_start(p, cf))
    return 0;

  krt_request_scan(p);
  return 1;
}

static bool
nh_eligible(struct krt_proto *p, rte *r)
{
  rta *a = r->attrs;
  const struct nexthop *nh = &a->nh;
  return p->sys.nh && p->sys.nh->enabled && (r->net->n.addr->type == NET_IP6) &&
    (a->dest == RTD_UNICAST) && nh->iface && !nh->next && !nh->labels &&
    ipa_is_ip6(nh->gw) && ipa_nonzero(nh->gw) && !(nh->flags & ~RNF_ONLINK);
}

int
krt_nh_needs_sync(struct krt_proto *p, rte *old, rte *new)
{
  u32 id = ea_get_int(old->attrs->eattrs, EA_KRT_NH_ID, 0);
  if (!nh_eligible(p, new))
    return id != 0;

  struct krt_nh_state *s = p->sys.nh;
  struct nl_nh_entry *e = HASH_FIND(s->db->ids, NHI, id);
  return !e || !nh_owned(s, e);
}

int
krt_nh_select(struct krt_proto *p, rte *r, u32 *id)
{
  *id = 0;
  if (p->sys.nh && p->sys.nh->enabled && p->sys.nh->db->conflict)
    return 0;

  if (!nh_eligible(p, r))
    return 1;

  struct krt_nh_state *s = p->sys.nh;
  if ((s->refresh && nh_audit(s, KRT_CF, false)) || s->db->conflict)
    return 0;

  const struct nexthop *nh = &r->attrs->nh;
  struct nl_nh_key key = {
    .gateway = ipa_to_ip6(nh->gw),
    .ifindex = nh->iface->index,
    .onlink = (nh->flags & RNF_ONLINK) ? RTNH_F_ONLINK : 0,
  };
  struct nl_nh_entry *e = HASH_FIND(s->db->keys, NHK, key);
  if (e)
  {
    *id = e->id;
    return 1;
  }

  u32 first = s->cursor;
  do
  {
    u32 next = s->cursor;
    s->cursor = (next == s->last) ? s->first : next + 1;
    if (HASH_FIND(s->db->ids, NHI, next))
      continue;

    int err = nh_write(next, &key);
    if (err == -EEXIST)
    {
      nh_db_entry(s->db, next)->present = true;
      continue;
    }

    if (err)
    {
      if (!s->errors)
	log(L_WARN "%s: Cannot create IPv6 nexthop: %s", p->p.name, strerror(-err));
      return 0;
    }

    e = nh_db_entry(s->db, next);
    e->present = e->bird = e->supported = true;
    e->key = key;
    HASH_INSERT2(s->db->keys, NHK, s->db->pool, e);
    *id = next;
    return 1;
  }
  while (s->cursor != first);

  if (!s->errors)
    log(L_WARN "%s: Nexthop object range exhausted", p->p.name);
  return 0;
}

void
krt_nh_route_result(struct krt_proto *p, int result, u32 id, int cleanup)
{
  struct krt_nh_state *s = p->sys.nh;
  if (!s)
    return;

  if (result < 0)
  {
    s->errors++;
    s->refresh |= id != 0;
    krt_request_scan(p);
  }

  if (cleanup || result < 0)
    nh_schedule_audit(s);
}

void
krt_nh_notification(struct krt_proto *p, struct nlmsghdr *h)
{
  struct krt_nh_state *s = p->sys.nh;
  if (!s || (h->nlmsg_len < NLMSG_LENGTH(sizeof(struct nhmsg))))
    return;

  const struct nhmsg *msg = NLMSG_DATA(h);
  struct rtattr *a = (void *) ((byte *) NLMSG_DATA(h) + NLMSG_ALIGN(sizeof(*msg)));
  int len = NLMSG_PAYLOAD(h, sizeof(*msg));
  for (; RTA_OK(a, len); a = RTA_NEXT(a, len))
    if (a->rta_type == NHA_ID && RTA_PAYLOAD(a) == sizeof(u32))
    {
      u32 id;
      memcpy(&id, RTA_DATA(a), sizeof(id));
      struct nl_nh_entry *e = HASH_FIND(s->db->ids, NHI, id);
      if ((id >= s->first) && (id <= s->last) &&
	  (((h->nlmsg_type == RTM_DELNEXTHOP) && e) ||
	   ((h->nlmsg_type == RTM_NEWNEXTHOP) && (msg->nh_protocol != RTPROT_BIRD))))
      {
	s->refresh = true;
	s->uncertain = true;
	krt_request_scan(p);
	nh_schedule_audit(s);
      }
      return;
    }
}

void
krt_nh_lost(struct krt_proto *p)
{
  struct krt_nh_state *s = p->sys.nh;
  if (s)
  {
    s->uncertain = true;
    nh_schedule_audit(s);
  }
}

void
krt_nh_show(struct proto *P)
{
  struct channel *c;
  WALK_LIST(c, P->channels)
    channel_show_info(c);

  struct krt_proto *p = (void *) P;
  struct krt_nh_state *s = p->sys.nh;
  if (!s)
    return;

  uint owned = 0, occupied = 0;
  struct nl_nh_entry *e;
  HASH_WALK(s->db->ids, next_id, e)
    if (e->present && (e->id >= s->first) && (e->id <= s->last))
    {
      occupied++;
      owned += nh_owned(s, e);
    }
  HASH_WALK_END;

  cli_msg(-1006, "  Nexthop objects: %s, range %u..%u, %u owned, %u occupied",
	  s->enabled ? "on" : "draining", s->first, s->last, owned, occupied);
  cli_msg(-1006, "    Kernel synchronization: %s", p->initialized ? "ready" : "waiting");
  cli_msg(-1006, "    Last audit: %u route references, %u reclaimed, %u incomplete, %u write errors",
	  s->db->referenced_routes, s->reclaimed, s->incomplete, s->errors);
}
