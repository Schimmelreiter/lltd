/*
 * lltd - Link Layer Topology Discovery (LLTD) responder for Linux/OpenWrt
 *
 * Makes this host appear in the Windows network map and in LLTD mappers.
 * Implements [MS-LLTD] quick discovery and topology discovery tests.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <net/if.h>
#include <netpacket/packet.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include <linux/if_ether.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

#include "responder.h"
#include "sysinfo.h"

#ifndef LLTD_VERSION_STRING
#define LLTD_VERSION_STRING "1.0"
#endif

#define MAX_IFACES 8

extern const uint8_t lltd_default_icon[];
extern const size_t lltd_default_icon_len;

/* An interface given with -i. lltd answers on it while it exists and is up
 * (fd >= 0); otherwise it waits for it and looks again every few seconds. */
struct iface {
	char spec[IFNAMSIZ];    /* as given: a name or "auto" */
	char name[IFNAMSIZ];    /* the interface in use (kept for the log while waiting) */
	int ifindex;
	int fd;                 /* packet socket, -1 while waiting */
	int lock_fd;            /* one lltd per interface, -1 = no lock */
	const char *waiting;    /* reason last logged, NULL while in use */
	int promisc;
	int bridge;
	int vlan_filtering;
	uint16_t pvid;
	int carrier;
	struct lltd_ops ops;
	struct lltd_responder resp;
};

static struct {
	struct iface ifs[MAX_IFACES];
	int n_ifs;
	int verbose;
	int use_syslog;
	int foreground;
	int use_fdb;
	int fdb_hold_ms;
	int observe;
	int speed_mbit;
	int web;
	int nat_private;
	const char *hostname;
	const char *friendly_name;
	const char *icon_path;
	const char *detailed_icon_path;
	int no_icon;
	const char *pidfile;
	int nl_fd;
	uint32_t nl_seq;
	uint8_t *icon;
	size_t icon_len;
	uint8_t *detailed_icon;
	size_t detailed_icon_len;
	uint8_t friendly_ucs2[64];
	size_t friendly_len;
} g;   /* zero initialised (bss); defaults are set in main() */

static volatile sig_atomic_t stop_requested, reload_requested;

#define CHECK_INTERVAL_MS 2000  /* link state, address changes, waiting interfaces */

/* ------------------------------------------------------------------ */
/* logging                                                             */
/* ------------------------------------------------------------------ */

static void vlog(int level, const char *ifname, const char *fmt, va_list ap)
{
	static const int prio[] = { LOG_ERR, LOG_WARNING, LOG_INFO, LOG_DEBUG, LOG_DEBUG };
	char msg[1200];

	if (level > g.verbose && level > 0)
		return;
	vsnprintf(msg, sizeof(msg), fmt, ap);
	if (g.use_syslog) {
		if (ifname)
			syslog(prio[level > 4 ? 4 : level], "%s: %s", ifname, msg);
		else
			syslog(prio[level > 4 ? 4 : level], "%s", msg);
	} else {
		struct timespec ts;

		clock_gettime(CLOCK_REALTIME, &ts);
		fprintf(stderr, "%02ld:%02ld:%02ld.%03ld %s%s%s\n",
			(long)(ts.tv_sec / 3600 % 24), (long)(ts.tv_sec / 60 % 60), (long)(ts.tv_sec % 60),
			ts.tv_nsec / 1000000, ifname ? ifname : "", ifname ? ": " : "", msg);
	}
}

static void logx(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void logx(int level, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vlog(level, NULL, fmt, ap);
	va_end(ap);
}

static void core_log(void *ctx, int level, const char *msg)
{
	const struct iface *ifc = ctx;

	logx(level, "%s: %s", ifc->name, msg);
}

/* ------------------------------------------------------------------ */
/* time                                                                */
/* ------------------------------------------------------------------ */

static uint64_t now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	/* +1: the responder core uses 0 for "timer not running" */
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u + 1;
}

/* ------------------------------------------------------------------ */
/* bridge FDB via rtnetlink                                            */
/* ------------------------------------------------------------------ */

/* "bridge fdb replace MAC dev BRIDGE self local [vlan PVID]": frames for
 * MAC are then delivered to the host instead of being flooded, and DSA
 * switches install the address on their CPU port. */
static int fdb_request(const struct iface *ifc, int type, const mac_t *mac, uint16_t vid)
{
	struct {
		struct nlmsghdr nh;
		struct ndmsg ndm;
		char attrs[64];
	} req;
	struct rtattr *rta;
	char ack[512];
	struct nlmsghdr *h;
	ssize_t n;

	if (g.nl_fd < 0)
		return -1;
	memset(&req, 0, sizeof(req));
	req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
	req.nh.nlmsg_type = (uint16_t)type;
	req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	if (type == RTM_NEWNEIGH)
		req.nh.nlmsg_flags |= NLM_F_CREATE | NLM_F_REPLACE;
	req.nh.nlmsg_seq = ++g.nl_seq;
	req.ndm.ndm_family = AF_BRIDGE;
	req.ndm.ndm_ifindex = ifc->ifindex;
	req.ndm.ndm_state = NUD_PERMANENT;
	req.ndm.ndm_flags = NTF_SELF;

	rta = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
	rta->rta_type = NDA_LLADDR;
	rta->rta_len = RTA_LENGTH(ETH_ADDR_LEN);
	memcpy(RTA_DATA(rta), mac->a, ETH_ADDR_LEN);
	req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);
	if (vid) {
		rta = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
		rta->rta_type = NDA_VLAN;
		rta->rta_len = RTA_LENGTH(sizeof(uint16_t));
		memcpy(RTA_DATA(rta), &vid, sizeof(vid));
		req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);
	}

	if (send(g.nl_fd, &req, req.nh.nlmsg_len, 0) < 0)
		return -1;
	/* wait for the matching acknowledgement (skip stale ones) */
	for (;;) {
		n = recv(g.nl_fd, ack, sizeof(ack), 0);
		if (n < 0)
			return -1;
		for (h = (struct nlmsghdr *)ack; NLMSG_OK(h, (unsigned int)n); h = NLMSG_NEXT(h, n)) {
			if (h->nlmsg_type == NLMSG_ERROR && h->nlmsg_seq == req.nh.nlmsg_seq) {
				struct nlmsgerr *e = NLMSG_DATA(h);

				if (e->error) {
					errno = -e->error;
					return -1;
				}
				return 0;
			}
		}
	}
}

/* Interfaces that are not bridges: register the address as an additional
 * unicast address of the interface (PACKET_MR_UNICAST = dev_uc_add()).
 * Some NICs and switch chips (e.g. DSA user ports of Broadcom set-top boxes)
 * drop unicast frames to foreign addresses even in promiscuous mode, but
 * accept addresses in the unicast list. The kernel removes the entry again
 * when the socket is closed. */
static int uc_request(const struct iface *ifc, int add, const mac_t *mac)
{
	struct packet_mreq mr;

	memset(&mr, 0, sizeof(mr));
	mr.mr_ifindex = ifc->ifindex;
	mr.mr_type = PACKET_MR_UNICAST;
	mr.mr_alen = ETH_ADDR_LEN;
	memcpy(mr.mr_address, mac->a, ETH_ADDR_LEN);
	return setsockopt(ifc->fd, SOL_PACKET, add ? PACKET_ADD_MEMBERSHIP : PACKET_DROP_MEMBERSHIP,
			  &mr, sizeof(mr));
}

static void fdb_add(void *ctx, const mac_t *mac)
{
	struct iface *ifc = ctx;
	char m[18];

	if (!g.use_fdb)
		return;
	mac_format(mac, m);
	if (!ifc->bridge) {
		if (uc_request(ifc, 1, mac) != 0)
			logx(1, "%s: unicast address add %s failed: %s", ifc->name, m, strerror(errno));
		else
			logx(3, "%s: unicast address add %s", ifc->name, m);
		return;
	}
	if (fdb_request(ifc, RTM_NEWNEIGH, mac, ifc->vlan_filtering ? ifc->pvid : 0) != 0)
		logx(1, "%s: bridge fdb add %s failed: %s", ifc->name, m, strerror(errno));
	else
		logx(3, "%s: bridge fdb add %s (local)", ifc->name, m);
}

static void fdb_del(void *ctx, const mac_t *mac)
{
	struct iface *ifc = ctx;
	char m[18];

	if (!g.use_fdb)
		return;
	mac_format(mac, m);
	if (!ifc->bridge) {
		if (uc_request(ifc, 0, mac) != 0)
			logx(3, "%s: unicast address del %s failed: %s", ifc->name, m, strerror(errno));
		else
			logx(3, "%s: unicast address del %s", ifc->name, m);
		return;
	}
	if (fdb_request(ifc, RTM_DELNEIGH, mac, ifc->vlan_filtering ? ifc->pvid : 0) != 0 && errno != ENOENT)
		logx(3, "%s: bridge fdb del %s failed: %s", ifc->name, m, strerror(errno));
	else
		logx(3, "%s: bridge fdb del %s", ifc->name, m);
}

/* A lltd that was killed (SIGKILL, crash) could not remove its entries: they
 * are permanent and would keep the test addresses at this device for good.
 * Removes what is left on this bridge from the LLTD address pool. */
static void fdb_cleanup(const struct iface *ifc)
{
	struct {
		struct nlmsghdr nh;
		struct ndmsg ndm;
	} req;
	struct {
		mac_t mac;
		uint16_t vid;
	} stale[LLTD_FDB_MAX];
	char buf[16384];
	int n_stale = 0, done = 0;

	if (g.nl_fd < 0)
		return;
	memset(&req, 0, sizeof(req));
	req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
	req.nh.nlmsg_type = RTM_GETNEIGH;
	req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	req.nh.nlmsg_seq = ++g.nl_seq;
	req.ndm.ndm_family = AF_BRIDGE;
	if (send(g.nl_fd, &req, req.nh.nlmsg_len, 0) < 0)
		return;
	/* bounded: the socket has a receive timeout, and a dump ends with NLMSG_DONE */
	for (int i = 0; !done && i < 4096; i++) {
		ssize_t len = recv(g.nl_fd, buf, sizeof(buf), 0);
		struct nlmsghdr *h;

		if (len <= 0)
			break;
		for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, (unsigned int)len); h = NLMSG_NEXT(h, len)) {
			const struct ndmsg *ndm;
			const struct rtattr *rta;
			const uint8_t *lladdr = NULL;
			uint16_t vid = 0;
			int alen;
			mac_t mac;

			if (h->nlmsg_seq != req.nh.nlmsg_seq)
				continue;
			if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) {
				done = 1;
				break;
			}
			if (h->nlmsg_type != RTM_NEWNEIGH || h->nlmsg_len < NLMSG_LENGTH(sizeof(*ndm)))
				continue;
			ndm = NLMSG_DATA(h);
			if (ndm->ndm_ifindex != ifc->ifindex || !(ndm->ndm_state & NUD_PERMANENT))
				continue;
			alen = (int)(h->nlmsg_len - NLMSG_LENGTH(sizeof(*ndm)));
			for (rta = (const struct rtattr *)((const char *)ndm + NLMSG_ALIGN(sizeof(*ndm)));
			     RTA_OK(rta, alen); rta = RTA_NEXT(rta, alen)) {
				if (rta->rta_type == NDA_LLADDR && RTA_PAYLOAD(rta) == ETH_ADDR_LEN)
					lladdr = RTA_DATA(rta);
				else if (rta->rta_type == NDA_VLAN && RTA_PAYLOAD(rta) == sizeof(vid))
					memcpy(&vid, RTA_DATA(rta), sizeof(vid));
			}
			if (!lladdr)
				continue;
			memcpy(mac.a, lladdr, ETH_ADDR_LEN);
			if (mac_in_lltd_pool(&mac) && n_stale < LLTD_FDB_MAX) {
				stale[n_stale].mac = mac;
				stale[n_stale++].vid = vid;
			}
		}
	}
	for (int i = 0; i < n_stale; i++) {
		char m[18];

		mac_format(&stale[i].mac, m);
		if (fdb_request(ifc, RTM_DELNEIGH, &stale[i].mac, stale[i].vid) == 0)
			logx(1, "%s: removed bridge fdb entry %s left behind by an earlier lltd", ifc->name, m);
		else
			logx(1, "%s: bridge fdb entry %s left behind by an earlier lltd not removed: %s",
			     ifc->name, m, strerror(errno));
	}
}

/* ------------------------------------------------------------------ */
/* packet socket                                                       */
/* ------------------------------------------------------------------ */

static int open_socket(const char *name, int ifindex)
{
	struct sockaddr_ll sll;
	int fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, htons(LLTD_ETHERTYPE));

	if (fd < 0)
		return -1;
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(LLTD_ETHERTYPE);
	sll.sll_ifindex = ifindex;
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) != 0) {
		int e = errno;

		close(fd);
		errno = e;
		return -1;
	}
	return fd;
}

/* Two responders on one interface would answer every request twice. The
 * lock is an abstract UNIX socket named after the interface: it belongs to
 * the network namespace, like the interface, and goes away with the process.
 * Returns the lock, -1 if another lltd holds it, -2 if there are no locks. */
static int lock_iface(const char *name)
{
	struct sockaddr_un sa;
	int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	int n;

	if (fd < 0)
		return -2;
	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_UNIX;
	n = snprintf(sa.sun_path + 1, sizeof(sa.sun_path) - 1, "lltd/%s", name);
	if (bind(fd, (struct sockaddr *)&sa, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + (size_t)n)) != 0) {
		int in_use = errno == EADDRINUSE;

		close(fd);
		return in_use ? -1 : -2;
	}
	return fd;
}

static int sock_send(void *ctx, const uint8_t *frame, size_t len)
{
	struct iface *ifc = ctx;
	struct sockaddr_ll sll;

	if (ifc->fd < 0)
		return -1;
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(LLTD_ETHERTYPE);
	sll.sll_ifindex = ifc->ifindex;
	sll.sll_halen = ETH_ADDR_LEN;
	memcpy(sll.sll_addr, frame, ETH_ADDR_LEN);
	if (sendto(ifc->fd, frame, len, 0, (struct sockaddr *)&sll, sizeof(sll)) != (ssize_t)len) {
		logx(1, "%s: send: %s", ifc->name, strerror(errno));
		return -1;
	}
	return 0;
}

static void set_promisc(void *ctx, int on)
{
	struct iface *ifc = ctx;
	struct packet_mreq mr;

	if (ifc->promisc == on)
		return;
	memset(&mr, 0, sizeof(mr));
	mr.mr_ifindex = ifc->ifindex;
	mr.mr_type = PACKET_MR_PROMISC;
	if (setsockopt(ifc->fd, SOL_PACKET, on ? PACKET_ADD_MEMBERSHIP : PACKET_DROP_MEMBERSHIP,
		       &mr, sizeof(mr)) != 0) {
		/* switching off fails when the interface is gone; closing the socket ends it anyway */
		logx(on ? 1 : 3, "%s: promiscuous mode %s: %s", ifc->name, on ? "on" : "off", strerror(errno));
		return;
	}
	ifc->promisc = on;
	logx(3, "%s: promiscuous mode %s", ifc->name, on ? "on" : "off");
}

static uint32_t random32(void *ctx)
{
	(void)ctx;
	return ((uint32_t)random() << 16) ^ (uint32_t)random();
}

static void refresh(void *ctx, struct lltd_hostinfo *info)
{
	struct iface *ifc = ctx;

	sys_refresh_info(ifc->name, info, g.speed_mbit);
}

/* ------------------------------------------------------------------ */
/* setup                                                               */
/* ------------------------------------------------------------------ */

static void build_info(struct lltd_hostinfo *info, const struct iface *ifc, const mac_t *host_id)
{
	char host[256];

	memset(info, 0, sizeof(*info));
	sys_if_mac(ifc->name, &info->mac);
	info->host_id = *host_id;
	if (g.hostname)
		snprintf(host, sizeof(host), "%s", g.hostname);
	else
		sys_short_hostname(host, sizeof(host));
	info->machine_name_len = utf8_to_ucs2le(host, info->machine_name, 16);
	if (info->machine_name_len == 0)
		info->machine_name_len = utf8_to_ucs2le("lltd", info->machine_name, 16);
	if (g.web)
		info->characteristics |= CHAR_HAS_WEB_PAGE;
	if (g.nat_private)
		info->characteristics |= CHAR_NAT_PRIVATE;
	info->bridge = ifc->bridge;
	if (g.icon) {
		info->icon = g.icon;
		info->icon_len = g.icon_len;
	}
	if (g.detailed_icon) {
		info->detailed_icon = g.detailed_icon;
		info->detailed_icon_len = g.detailed_icon_len;
	}
	if (g.friendly_len) {
		info->friendly_name = g.friendly_ucs2;
		info->friendly_name_len = g.friendly_len;
	}
	sys_refresh_info(ifc->name, info, g.speed_mbit);
}

/* Host ID: the lowest MAC address of the interfaces in use */
static mac_t lowest_mac(void)
{
	mac_t best;

	memset(best.a, 0xff, sizeof(best.a));
	for (int i = 0; i < g.n_ifs; i++) {
		mac_t m;

		if (g.ifs[i].fd >= 0 && sys_if_mac(g.ifs[i].name, &m) == 0 && !mac_is_zero(&m) &&
		    mac_to_u64(&m) < mac_to_u64(&best))
			best = m;
	}
	return best;
}

static void reload_info(void)
{
	mac_t host_id = lowest_mac();

	for (int i = 0; i < g.n_ifs; i++) {
		struct lltd_hostinfo info;

		if (g.ifs[i].fd < 0)
			continue;
		build_info(&info, &g.ifs[i], &host_id);
		lltd_set_info(&g.ifs[i].resp, &info);
	}
}

enum { IF_OK, IF_WAITING, IF_FATAL };

/* logs why an interface cannot be used yet, once per reason */
static int iface_wait(struct iface *ifc, const char *name, const char *why)
{
	if (!ifc->waiting || strcmp(ifc->waiting, why) != 0)
		logx(1, "%s: %s", name, why);
	ifc->waiting = why;
	return IF_WAITING;
}

/* Stops answering on an interface that went down or away. The sessions end
 * like on a lost link; lltd keeps running and takes the interface back when
 * it is usable again (iface_open). */
static void iface_close(struct iface *ifc, const char *why)
{
	if (ifc->fd < 0)
		return;
	logx(1, "%s: %s", ifc->name, why);
	lltd_media_disconnect(&ifc->resp);      /* drops fdb entries and promiscuous mode */
	close(ifc->fd);
	ifc->fd = -1;
	ifc->promisc = 0;
	if (ifc->lock_fd >= 0)
		close(ifc->lock_fd);
	ifc->lock_fd = -1;
	reload_info();      /* the Host ID of the others may have been this address */
}

/* Starts answering on the interface if it exists and is up */
static int iface_open(struct iface *ifc)
{
	char name[IFNAMSIZ], m[18];
	int ifindex, fd, lock;
	mac_t mac;

	if (strcmp(ifc->spec, "auto") == 0) {
		if (sys_default_route_if(name, sizeof(name)) != 0)
			return iface_wait(ifc, "auto", "no default route yet, waiting for one");
	} else {
		snprintf(name, sizeof(name), "%s", ifc->spec);
	}
	ifindex = (int)if_nametoindex(name);
	if (!ifindex)
		return iface_wait(ifc, name, "no such interface, waiting for it");
	/* a socket bound to an interface that is down would only report ENETDOWN */
	if (sys_if_up(name) != 1)
		return iface_wait(ifc, name, "interface is down, waiting until it is up");
	for (int i = 0; i < g.n_ifs; i++)
		if (&g.ifs[i] != ifc && g.ifs[i].fd >= 0 && g.ifs[i].ifindex == ifindex)
			return iface_wait(ifc, name, "given twice (-i), used once");

	lock = lock_iface(name);
	if (lock == -1) {
		logx(0, "%s: another lltd is already responding on this interface", name);
		return IF_FATAL;
	}
	fd = open_socket(name, ifindex);
	if (fd < 0) {
		int e = errno;

		if (lock >= 0)
			close(lock);
		if (e == EPERM || e == EACCES) {
			logx(0, "%s: packet socket: %s (root or CAP_NET_RAW required)", name, strerror(e));
			return IF_FATAL;
		}
		logx(1, "%s: packet socket: %s", name, strerror(e));
		return iface_wait(ifc, name, "cannot be opened, trying again");
	}

	snprintf(ifc->name, sizeof(ifc->name), "%s", name);
	ifc->ifindex = ifindex;
	ifc->fd = fd;
	ifc->lock_fd = lock >= 0 ? lock : -1;
	ifc->waiting = NULL;
	ifc->promisc = 0;
	ifc->bridge = sys_if_is_bridge(name);
	ifc->vlan_filtering = ifc->bridge && sys_bridge_vlan(name, &ifc->pvid);
	ifc->carrier = sys_if_carrier(name);
	if (ifc->bridge && g.use_fdb)
		fdb_cleanup(ifc);
	reload_info();      /* this interface, and the Host ID of all */

	memset(&mac, 0, sizeof(mac));
	sys_if_mac(name, &mac);
	mac_format(&mac, m);
	logx(2, "%s: responding as %s%s%s", ifc->name, m,
	     ifc->bridge ? " (bridge" : " (",
	     ifc->bridge ? (g.use_fdb ? ", fdb learning on)" : ", fdb learning off)")
			 : (g.use_fdb ? "unicast address registration on)" : "unicast address registration off)"));
	return IF_OK;
}

static int setup_iface(struct iface *ifc)
{
	struct lltd_hostinfo info;

	ifc->fd = -1;
	ifc->lock_fd = -1;
	ifc->ops.ctx = ifc;
	ifc->ops.send = sock_send;
	ifc->ops.set_promisc = set_promisc;
	ifc->ops.fdb_add = fdb_add;
	ifc->ops.fdb_del = fdb_del;
	ifc->ops.random = random32;
	ifc->ops.refresh = refresh;
	ifc->ops.log = core_log;

	memset(&info, 0, sizeof(info));     /* filled in by iface_open */
	if (lltd_init(&ifc->resp, &ifc->ops, &info) != 0) {
		logx(0, "%s: out of memory", ifc->spec);
		return IF_FATAL;
	}
	ifc->resp.fdb_hold_ms = g.fdb_hold_ms;
	ifc->resp.observe_mode = (enum lltd_observe)g.observe;
	ifc->resp.log_level = g.verbose;
	return iface_open(ifc);
}

/* Regular look at an interface: is it still the same and up, did link or
 * address change, or can a waiting one be used now? */
static int check_iface(struct iface *ifc)
{
	int ifindex, up;
	mac_t mac;

	if (ifc->fd < 0)
		return iface_open(ifc);

	ifindex = (int)if_nametoindex(ifc->name);
	if (ifindex != ifc->ifindex) {
		/* removed, or removed and created again under the same name */
		iface_close(ifc, ifindex ? "interface was replaced, opening it again" : "interface is gone");
		return iface_open(ifc);
	}
	if (sys_if_up(ifc->name) != 1) {
		iface_close(ifc, "interface went down");
		return iface_open(ifc);
	}
	up = sys_if_carrier(ifc->name);
	if (ifc->carrier && !up)
		lltd_media_disconnect(&ifc->resp);
	ifc->carrier = up;
	/* a bridge takes the lowest port MAC unless it has a fixed one */
	if (sys_if_mac(ifc->name, &mac) == 0 && !mac_eq(&mac, &ifc->resp.info.mac)) {
		char m[18];

		mac_format(&mac, m);
		logx(1, "%s: MAC address changed to %s", ifc->name, m);
		lltd_media_disconnect(&ifc->resp);
		reload_requested = 1;
	}
	return IF_OK;
}

static void load_files(void)
{
	if (g.icon_path) {
		g.icon = sys_read_file(g.icon_path, 32768, &g.icon_len);
		if (!g.icon)
			logx(1, "icon %s not used: %s (max. 32768 bytes)", g.icon_path, strerror(errno));
	} else if (!g.no_icon) {
		g.icon = (uint8_t *)lltd_default_icon;
		g.icon_len = lltd_default_icon_len;
	}
	if (g.detailed_icon_path) {
		g.detailed_icon = sys_read_file(g.detailed_icon_path, 262144, &g.detailed_icon_len);
		if (!g.detailed_icon)
			logx(1, "detailed icon %s not used: %s (max. 262144 bytes)",
			     g.detailed_icon_path, strerror(errno));
	}
	if (g.friendly_name)
		g.friendly_len = utf8_to_ucs2le(g.friendly_name, g.friendly_ucs2, 32);
}

static void on_signal(int sig)
{
	if (sig == SIGHUP)
		reload_requested = 1;
	else
		stop_requested = 1;
}

static void usage(FILE *out)
{
	fprintf(out,
		"Usage: lltd [options] -i <interface> [-i <interface> ...]\n"
		"Link Layer Topology Discovery (LLTD) responder, version " LLTD_VERSION_STRING "\n"
		"\n"
		"  -i, --interface IF       answer on this interface (repeatable, max. %d);\n"
		"                           \"auto\" = interface of the default route\n"
		"  -H, --hostname NAME      machine name to report (default: host name)\n"
		"  -F, --friendly-name TXT  friendly name offered to the mapper\n"
		"  -I, --icon FILE          icon image (ICO/PNG/GIF/JPEG, max. 32 KiB)\n"
		"      --detailed-icon FILE high resolution icon (max. 256 KiB)\n"
		"      --no-icon            do not offer the built-in icon\n"
		"  -w, --web                announce a management web page (http://<ip>/)\n"
		"      --nat-private        interface is the private side of a NAT router\n"
		"      --speed MBIT         report this link speed instead of the detected one\n"
		"      --no-fdb             do not register Train sources (bridge FDB or\n"
		"                           unicast address list of the interface)\n"
		"      --fdb-hold MS        how long a Train source stays registered (default 5000)\n"
		"      --observe MODE       auto (default): warn if probes to test addresses never\n"
		"                           arrive; yes: no check; no: refuse Train emits\n"
		"  -f, --foreground         do not daemonize, log to stderr\n"
		"  -s, --syslog             log to syslog (default when daemonized)\n"
		"  -p, --pidfile FILE       write the process ID to FILE\n"
		"  -v, --verbose            more output: -v info, -vv debug, -vvv frame dump\n"
		"  -V, --version            show version and exit\n"
		"  -h, --help               show this help and exit\n",
		MAX_IFACES);
}

int main(int argc, char **argv)
{
	enum { OPT_DETAILED = 256, OPT_NO_ICON, OPT_NAT, OPT_SPEED, OPT_NO_FDB, OPT_FDB_HOLD, OPT_OBSERVE };
	static const struct option opts[] = {
		{ "interface", required_argument, NULL, 'i' },
		{ "hostname", required_argument, NULL, 'H' },
		{ "friendly-name", required_argument, NULL, 'F' },
		{ "icon", required_argument, NULL, 'I' },
		{ "detailed-icon", required_argument, NULL, OPT_DETAILED },
		{ "no-icon", no_argument, NULL, OPT_NO_ICON },
		{ "web", no_argument, NULL, 'w' },
		{ "nat-private", no_argument, NULL, OPT_NAT },
		{ "speed", required_argument, NULL, OPT_SPEED },
		{ "no-fdb", no_argument, NULL, OPT_NO_FDB },
		{ "fdb-hold", required_argument, NULL, OPT_FDB_HOLD },
		{ "observe", required_argument, NULL, OPT_OBSERVE },
		{ "foreground", no_argument, NULL, 'f' },
		{ "syslog", no_argument, NULL, 's' },
		{ "pidfile", required_argument, NULL, 'p' },
		{ "verbose", no_argument, NULL, 'v' },
		{ "version", no_argument, NULL, 'V' },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 },
	};
	struct pollfd pfd[MAX_IFACES];
	int c, force_syslog = 0, fatal = 0, probe;
	uint64_t next_check = 0;

	g.use_fdb = 1;
	g.fdb_hold_ms = 5000;
	g.nl_fd = -1;

	while ((c = getopt_long(argc, argv, "i:H:F:I:wfsp:vVh", opts, NULL)) != -1) {
		switch (c) {
		case 'i':
			if (g.n_ifs == MAX_IFACES) {
				fprintf(stderr, "lltd: too many interfaces\n");
				return 2;
			}
			snprintf(g.ifs[g.n_ifs++].spec, IFNAMSIZ, "%s", optarg);
			break;
		case 'H': g.hostname = optarg; break;
		case 'F': g.friendly_name = optarg; break;
		case 'I': g.icon_path = optarg; break;
		case OPT_DETAILED: g.detailed_icon_path = optarg; break;
		case OPT_NO_ICON: g.no_icon = 1; break;
		case 'w': g.web = 1; break;
		case OPT_NAT: g.nat_private = 1; break;
		case OPT_SPEED: g.speed_mbit = atoi(optarg); break;
		case OPT_NO_FDB: g.use_fdb = 0; break;
		case OPT_FDB_HOLD: g.fdb_hold_ms = atoi(optarg); break;
		case OPT_OBSERVE:
			if (!strcmp(optarg, "auto"))
				g.observe = LLTD_OBSERVE_AUTO;
			else if (!strcmp(optarg, "yes"))
				g.observe = LLTD_OBSERVE_YES;
			else if (!strcmp(optarg, "no"))
				g.observe = LLTD_OBSERVE_NO;
			else {
				fprintf(stderr, "lltd: --observe must be auto, yes or no\n");
				return 2;
			}
			break;
		case 'f': g.foreground = 1; break;
		case 's': force_syslog = 1; break;
		case 'p': g.pidfile = optarg; break;
		case 'v': g.verbose++; break;
		case 'V': printf("lltd " LLTD_VERSION_STRING "\n"); return 0;
		case 'h': usage(stdout); return 0;
		default: usage(stderr); return 2;
		}
	}
	if (g.n_ifs == 0 || optind < argc) {
		usage(stderr);
		return 2;
	}
	if (g.verbose < 1)
		g.verbose = 1;      /* errors and warnings */
	else
		g.verbose++;        /* -v -> 2 (info) ... -vvv -> 4 (frames) */
	if (g.fdb_hold_ms < 100)
		g.fdb_hold_ms = 100;

	g.use_syslog = force_syslog || !g.foreground;
	if (g.use_syslog)
		openlog("lltd", LOG_PID, LOG_DAEMON);

	srandom((unsigned int)(time(NULL) ^ getpid()));
	load_files();

	g.nl_fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (g.nl_fd >= 0) {
		struct timeval tv = { 0, 200000 };   /* never stall an Emit */

		setsockopt(g.nl_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	}

	/* fail now without the rights for packet sockets, not when an interface appears */
	probe = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(LLTD_ETHERTYPE));
	if (probe < 0) {
		logx(0, "packet socket: %s (root or CAP_NET_RAW required)", strerror(errno));
		return 1;
	}
	close(probe);

	/* An interface that is missing or down, or "auto" without a default route
	 * (boot order, hotplug), is not an error: lltd waits for it. */
	for (int i = 0; i < g.n_ifs; i++)
		if (setup_iface(&g.ifs[i]) == IF_FATAL)
			return 1;

	if (!g.foreground && daemon(0, 0) != 0) {
		logx(0, "daemon: %s", strerror(errno));
		return 1;
	}
	if (g.pidfile) {
		FILE *pf = fopen(g.pidfile, "w");

		if (pf) {
			fprintf(pf, "%d\n", (int)getpid());
			fclose(pf);
		}
	}

	signal(SIGTERM, on_signal);
	signal(SIGINT, on_signal);
	signal(SIGHUP, on_signal);
	signal(SIGPIPE, SIG_IGN);

	while (!stop_requested && !fatal) {
		uint64_t now = now_ms(), next = now + 1000;
		int timeout;

		if (reload_requested) {
			reload_requested = 0;
			reload_info();
			logx(2, "host information reloaded");
		}
		if (now >= next_check) {
			next_check = now + CHECK_INTERVAL_MS;
			for (int i = 0; i < g.n_ifs; i++)
				if (check_iface(&g.ifs[i]) == IF_FATAL)
					fatal = 1;
		}
		for (int i = 0; i < g.n_ifs; i++) {
			uint64_t d = g.ifs[i].fd >= 0 ? lltd_next_deadline(&g.ifs[i].resp) : 0;

			if (d && d < next)
				next = d;
			pfd[i].fd = g.ifs[i].fd;        /* poll() ignores negative descriptors */
			pfd[i].events = POLLIN;
			pfd[i].revents = 0;
		}
		timeout = next > now ? (int)(next - now) : 0;
		if (poll(pfd, (nfds_t)g.n_ifs, timeout) < 0) {
			if (errno == EINTR)
				continue;
			logx(0, "poll: %s", strerror(errno));
			fatal = 1;
			break;
		}

		for (int i = 0; i < g.n_ifs; i++) {
			struct iface *ifc = &g.ifs[i];

			if (ifc->fd < 0)
				continue;
			/* The interface went down or away (ENETDOWN). The error stays on the
			 * socket and poll() reports it at once, every time, until it is read:
			 * give the interface up and wait until it can be opened again. */
			if (pfd[i].revents & (POLLERR | POLLHUP | POLLNVAL)) {
				char why[96];
				int err = 0;
				socklen_t el = sizeof(err);

				getsockopt(ifc->fd, SOL_SOCKET, SO_ERROR, &err, &el);
				snprintf(why, sizeof(why), "socket error (%s)", err ? strerror(err) : "unknown");
				iface_close(ifc, why);
				continue;
			}
			if (pfd[i].revents & POLLIN) {
				for (int k = 0; k < 64 && ifc->fd >= 0; k++) {
					uint8_t buf[2048];
					struct sockaddr_ll from;
					socklen_t fl = sizeof(from);
					ssize_t n;

					memset(&from, 0, sizeof(from));
					n = recvfrom(ifc->fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
					if (n < 0) {
						if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
							char why[96];

							snprintf(why, sizeof(why), "receive: %s", strerror(errno));
							iface_close(ifc, why);
						}
						break;
					}
					if (from.sll_pkttype == PACKET_OUTGOING)
						continue;   /* our own transmissions */
					lltd_rx(&ifc->resp, buf, (size_t)n, now_ms());
					lltd_tick(&ifc->resp, now_ms());
				}
			}
			if (ifc->fd >= 0)
				lltd_tick(&ifc->resp, now_ms());
		}
	}

	logx(2, "shutting down");
	for (int i = 0; i < g.n_ifs; i++) {
		struct iface *ifc = &g.ifs[i];

		lltd_free(&ifc->resp);      /* removes fdb entries, ends promiscuous mode */
		if (ifc->fd >= 0)
			close(ifc->fd);
		if (ifc->lock_fd >= 0)
			close(ifc->lock_fd);
	}
	if (g.nl_fd >= 0)
		close(g.nl_fd);
	if (g.pidfile)
		unlink(g.pidfile);
	return fatal ? 1 : 0;
}
