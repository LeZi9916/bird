/*
 *	BIRD -- Linux nexthop objects
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

#ifndef _BIRD_NETLINK_NH_H_
#define _BIRD_NETLINK_NH_H_

struct nl_nh_db;

int nl_wait(int fd, short events, btime deadline);

int krt_nh_check_config(const struct krt_config *cf);
int krt_nh_start(struct krt_proto *p, const struct krt_config *cf);
void krt_nh_stop(struct krt_proto *p);
bool krt_nh_prepare_shutdown(struct krt_proto *p);
int krt_nh_reconfigure(struct krt_proto *p, const struct krt_config *cf);
int krt_nh_select(struct krt_proto *p, rte *r, u32 *id);
void krt_nh_route_result(struct krt_proto *p, int result, u32 id, int cleanup);
void krt_nh_notification(struct krt_proto *p, struct nlmsghdr *h);
void krt_nh_lost(struct krt_proto *p);

int nl_nh_snapshot(struct nl_nh_db **out, btime deadline);
int nl_nh_read(struct nl_nh_db *db, u32 id, ip_addr *gw, u32 *ifindex, byte *flags);
void nl_nh_read_free(struct nl_nh_db *db);

#endif
