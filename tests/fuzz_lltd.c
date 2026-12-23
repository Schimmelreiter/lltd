/*
 * lltd - randomised test of the responder core
 *
 * Plays random conversations against lltd_rx() and lltd_tick(): a mapper that
 * mostly follows the protocol (association, Charge, Emit, Query, Reset), other
 * stations, wrong sequence numbers, truncated and random frames, bursts of
 * probes and Discovers, send errors, lost links and pauses of any length.
 *
 * After every step the state of the responder is checked:
 *   - counters and indices stay inside their arrays and limits;
 *   - the state engines agree with the session table and the timers;
 *   - no timer stays due after lltd_tick() (the daemon would spin in poll());
 *   - bridge FDB entries are added and removed in pairs, promiscuous mode is
 *     on exactly while a topology session is active.
 * Every conversation ends with silence, after which the responder must be
 * quiescent again, with nothing registered and no timer running.
 *
 * Meant to be built with -fsanitize=address,undefined ("make fuzz").
 * Usage: fuzz_lltd [conversations [seed]]
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "responder.h"

/* ------------------------------------------------------------------ */
/* random numbers (xorshift64): the same seed gives the same run        */
/* ------------------------------------------------------------------ */

static uint64_t rng_state;

static uint64_t rnd(void)
{
	rng_state ^= rng_state << 13;
	rng_state ^= rng_state >> 7;
	rng_state ^= rng_state << 17;
	return rng_state;
}

static unsigned int rn(unsigned int n) { return (unsigned int)(rnd() % n); }
static int chance(unsigned int percent) { return rn(100) < percent; }

/* ------------------------------------------------------------------ */
/* the system around the responder                                     */
/* ------------------------------------------------------------------ */

static struct lltd_responder R;
static uint64_t now;
static unsigned long conversation, seed;
static const char *step_name = "start";

#define CHECK(c) do { \
		if (!(c)) { \
			fprintf(stderr, "FAILED: %s\n  %s:%d, conversation %lu of seed %lu, step \"%s\", time %llu\n", \
				#c, __FILE__, __LINE__, conversation, seed, step_name, (unsigned long long)now); \
			abort(); \
		} \
	} while (0)

static mac_t fdb_set[LLTD_FDB_MAX + 1];
static int fdb_n, fdb_error, promisc, send_fail_every;
static unsigned long sends, frames_sent;

static int mock_send(void *ctx, const uint8_t *frame, size_t len)
{
	struct lltd_frame f;

	(void)ctx;
	CHECK(len >= ETH_MIN_FRAME && len <= ETH_MAX_FRAME);
	CHECK(lltd_parse(frame, len, &f) == 0);
	frames_sent++;
	return send_fail_every && ++sends % (unsigned long)send_fail_every == 0 ? -1 : 0;
}

static void mock_promisc(void *ctx, int on)
{
	(void)ctx;
	promisc = on;
}

static void mock_fdb_add(void *ctx, const mac_t *mac)
{
	(void)ctx;
	for (int i = 0; i < fdb_n; i++)
		if (mac_eq(&fdb_set[i], mac))
			fdb_error = 1;          /* added twice */
	if (fdb_n < LLTD_FDB_MAX + 1)
		fdb_set[fdb_n++] = *mac;
	else
		fdb_error = 1;                  /* more than the table holds */
}

static void mock_fdb_del(void *ctx, const mac_t *mac)
{
	(void)ctx;
	for (int i = 0; i < fdb_n; i++)
		if (mac_eq(&fdb_set[i], mac)) {
			fdb_set[i] = fdb_set[--fdb_n];
			return;
		}
	fdb_error = 1;                          /* removed without being added */
}

static uint32_t mock_random(void *ctx)
{
	(void)ctx;
	return (uint32_t)rnd();
}

static void mock_refresh(void *ctx, struct lltd_hostinfo *info)
{
	(void)ctx;
	(void)info;
}

static void mock_log(void *ctx, int level, const char *msg)
{
	(void)ctx;
	(void)level;
	CHECK(strlen(msg) < 512);
}

static const struct lltd_ops OPS = {
	NULL, mock_send, mock_promisc, mock_fdb_add, mock_fdb_del, mock_random, mock_refresh, mock_log,
};

/* ------------------------------------------------------------------ */
/* checks                                                              */
/* ------------------------------------------------------------------ */

static unsigned int max_rounds, max_fdb, deaf_seen;
static size_t max_sees;

static void invariants(void)
{
	int in_use = 0, waiting = 0, complete_topology = 0;

	CHECK(R.sees_count <= R.sees_cap && R.sees_head < R.sees_cap);
	CHECK(R.fdb_count >= 0 && R.fdb_count <= LLTD_FDB_MAX);
	CHECK(R.emit_count >= 0 && R.emit_count <= EMIT_MAX_DESCS);
	CHECK(R.emit_pos >= 0 && R.emit_pos <= R.emit_count);
	CHECK(R.ctc_fc <= CTC_MAX_FC && R.ctc_bc <= CTC_MAX_BC);
	CHECK(R.last_len <= ETH_MAX_FRAME);
	CHECK(!fdb_error && fdb_n == R.fdb_count);

	for (int i = 0; i < LLTD_MAX_SESSIONS; i++) {
		const struct lltd_session *s = &R.sessions[i];

		if (s->state != SESS_FREE)
			in_use++;
		if (s->state == SESS_PENDING || s->state == SESS_TEMPORARY)
			waiting++;
		if (s->state == SESS_COMPLETE && s->tos == TOS_TOPOLOGY)
			complete_topology++;
	}

	/* topology engine */
	CHECK(R.have_mapper == (complete_topology > 0));
	if (R.tstate != TOPO_QUIESCENT)
		CHECK(R.have_mapper);
	CHECK((R.tstate != TOPO_QUIESCENT) == (promisc != 0));
	if (R.tstate == TOPO_EMIT)
		CHECK(R.emit_deadline != 0 && R.emit_pos < R.emit_count);
	else
		CHECK(R.emit_deadline == 0);
	if (R.tstate == TOPO_QUIESCENT)
		CHECK(R.fdb_count == 0 && R.sees_count == 0 && R.charge_deadline == 0);

	/* enumeration engine */
	if (R.estate == ENUM_QUIESCENT) {
		CHECK(in_use == 0);
		CHECK(!R.block_deadline && !R.hello_deadline && !R.inactivity_deadline);
	} else {
		CHECK(in_use > 0 && R.inactivity_deadline != 0);
	}
	CHECK((R.estate == ENUM_PAUSING) == (waiting > 0));
	if (R.estate == ENUM_PAUSING)
		CHECK(R.block_deadline != 0);
	else
		CHECK(!R.block_deadline && !R.hello_deadline);

	if (R.obs_rounds > max_rounds)
		max_rounds = R.obs_rounds;
	if ((unsigned int)R.fdb_count > max_fdb)
		max_fdb = (unsigned int)R.fdb_count;
	if (R.sees_count > max_sees)
		max_sees = R.sees_count;
	if (R.observe_deaf)
		deaf_seen = 1;
}

/* Runs the timers until nothing is due at the current time. An Emit takes
 * one call per frame; a timer that stays due would never let poll() wait. */
static void run_timers(void)
{
	for (int calls = 0;; calls++) {
		uint64_t next;

		lltd_tick(&R, now);
		invariants();
		next = lltd_next_deadline(&R);
		if (!next || next > now)
			return;
		CHECK(calls < 2 * EMIT_MAX_DESCS + 16);
	}
}

static void rx(const uint8_t *frame, size_t len)
{
	lltd_rx(&R, frame, len, now);
	invariants();
}

/* ------------------------------------------------------------------ */
/* stations and frames                                                 */
/* ------------------------------------------------------------------ */

static const mac_t OWN = { { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 } };
static const mac_t MAPPER[3] = {
	{ { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x01 } },
	{ { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x02 } },
	{ { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x03 } },
};
static const mac_t MULTICAST = { { 0x01, 0x00, 0x5e, 0x00, 0x00, 0x01 } };

static mac_t pool_mac(unsigned int n)   /* test addresses of the LLTD pool */
{
	mac_t m = { { 0x00, 0x0d, 0x3a, 0xd7, 0xf2, 0x00 } };

	m.a[4] = (uint8_t)(0xf2 + (n >> 8) % 8);
	m.a[5] = (uint8_t)n;
	return m;
}

static mac_t station_mac(unsigned int n)        /* other stations on the link */
{
	mac_t m = { { 0x02, 0xbb, 0x00, 0x00, 0x00, 0x00 } };

	m.a[4] = (uint8_t)(n >> 8);
	m.a[5] = (uint8_t)n;
	return m;
}

static mac_t any_mac(void)
{
	mac_t m;

	switch (rn(8)) {
	case 0: return OWN;
	case 1: return MAPPER[rn(3)];
	case 2: return pool_mac(rn(6));
	case 3: return pool_mac(rn(2048));
	case 4: return MAC_BROADCAST;
	case 5: return MULTICAST;
	case 6: return station_mac(rn(40));
	default:
		for (int i = 0; i < ETH_ADDR_LEN; i++)
			m.a[i] = (uint8_t)rnd();
		return m;
	}
}

/* who a request claims to come from: the mapper of this conversation, now
 * and then somebody else, a rewritten Ethernet source or a broadcast */
struct sender {
	mac_t real_src, eth_src, eth_dst;
};

static unsigned int cur_mapper;

static struct sender mapper_sender(void)
{
	struct sender s;

	s.real_src = chance(4) ? any_mac() : MAPPER[chance(6) ? rn(3) : cur_mapper];
	s.eth_src = chance(6) ? any_mac() : s.real_src;
	s.eth_dst = chance(6) ? MAC_BROADCAST : OWN;
	return s;
}

/* the sequence number the responder expects, or a wrong one */
static uint16_t seq_for_request(void)
{
	switch (chance(88) ? 0 : 1 + rn(4)) {
	case 0: return R.next_seq ? R.next_seq : 1;
	case 1: return 0;
	case 2: return R.last_seq;
	case 3: return 0xffff;
	default: return (uint16_t)rnd();
	}
}

static uint8_t buf[2100];

static void request(const struct sender *s, uint8_t fn, uint16_t seq, size_t len)
{
	lltd_put_header(buf, &s->eth_dst, &s->eth_src, TOS_TOPOLOGY, fn, &OWN, &s->real_src, seq);
	rx(buf, len < ETH_MIN_FRAME ? ETH_MIN_FRAME : len);
}

/* ------------------------------------------------------------------ */
/* steps of a conversation                                             */
/* ------------------------------------------------------------------ */

static void do_discover(int acknowledged)
{
	struct sender s = mapper_sender();
	uint8_t tos = chance(80) ? TOS_TOPOLOGY : chance(90) ? TOS_QUICK : (uint8_t)rnd();
	unsigned int n = acknowledged ? 1 + rn(3) : rn(4);
	uint16_t xid = chance(90) ? (uint16_t)(100 + cur_mapper) : (uint16_t)rnd();
	size_t len;

	memset(buf, 0, 100);
	lltd_put_header(buf, &MAC_BROADCAST, &s.eth_src, tos, FN_DISCOVER, &MAC_BROADCAST, &s.real_src, xid);
	put_be16(buf + LLTD_HDR_LEN, chance(20) ? (uint16_t)rnd() : 0);
	put_be16(buf + LLTD_HDR_LEN + 2, chance(5) ? (uint16_t)rnd() : (uint16_t)n);
	for (unsigned int i = 0; i < n; i++) {
		mac_t st = i == 0 && acknowledged ? OWN : station_mac(rn(40));

		memcpy(buf + LLTD_HDR_LEN + 4 + 6 * i, st.a, ETH_ADDR_LEN);
	}
	len = LLTD_HDR_LEN + 4 + 6 * n;
	if (chance(3))
		len = LLTD_HDR_LEN + rn(8);     /* truncated */
	rx(buf, len);
}

static void do_charge(int acknowledged)
{
	struct sender s = mapper_sender();

	memset(buf, 0, ETH_MAX_FRAME);
	request(&s, FN_CHARGE, acknowledged ? seq_for_request() : 0, chance(10) ? 60 + rn(1500) : 60);
}

/* An Emit with n descriptors; mostly Train frames from pool addresses */
static void do_emit(unsigned int n, int acknowledged, int distinct)
{
	struct sender s = mapper_sender();
	size_t len;

	memset(buf, 0, sizeof(buf));
	for (unsigned int i = 0; i < n && i < 140; i++) {
		uint8_t *d = buf + LLTD_HDR_LEN + 2 + EMITEE_DESC_LEN * i;
		mac_t src = chance(3) ? any_mac() : chance(10) ? OWN : pool_mac(distinct ? rn(2048) : rn(6));
		mac_t dst = chance(3) ? any_mac() : chance(50) ? s.real_src : station_mac(rn(40));

		d[0] = chance(2) ? (uint8_t)rnd() : chance(75) ? EMITEE_TRAIN : EMITEE_PROBE;
		d[1] = chance(80) ? 0 : chance(90) ? (uint8_t)rn(20) : (uint8_t)rnd();
		memcpy(d + 2, src.a, ETH_ADDR_LEN);
		memcpy(d + 8, dst.a, ETH_ADDR_LEN);
	}
	put_be16(buf + LLTD_HDR_LEN, chance(3) ? (uint16_t)rnd() : (uint16_t)n);
	len = LLTD_HDR_LEN + 2 + EMITEE_DESC_LEN * (n < 140 ? n : 140);
	if (chance(3))
		len -= rn(16);                  /* truncated */
	lltd_put_header(buf, &s.eth_dst, &s.eth_src, TOS_TOPOLOGY, FN_EMIT, &OWN, &s.real_src,
			acknowledged ? seq_for_request() : 0);
	rx(buf, len < ETH_MIN_FRAME ? ETH_MIN_FRAME : len);
}

static void do_query(void)
{
	struct sender s = mapper_sender();

	memset(buf, 0, ETH_MIN_FRAME);
	request(&s, FN_QUERY, seq_for_request(), ETH_MIN_FRAME);
}

static void do_query_large_tlv(void)
{
	static const uint8_t types[] = { TLV_ICON, TLV_FRIENDLY_NAME, TLV_DETAILED_ICON, 0x55 };
	struct sender s = mapper_sender();

	memset(buf, 0, ETH_MIN_FRAME);
	buf[LLTD_HDR_LEN] = chance(5) ? (uint8_t)rnd() : types[rn(4)];
	buf[LLTD_HDR_LEN + 1] = chance(10) ? (uint8_t)rnd() : 0;
	buf[LLTD_HDR_LEN + 2] = (uint8_t)rnd();
	buf[LLTD_HDR_LEN + 3] = (uint8_t)rnd();
	request(&s, FN_QUERY_LARGE_TLV, seq_for_request(), chance(5) ? LLTD_HDR_LEN + rn(6) : ETH_MIN_FRAME);
}

/* Probe or Train frames of other stations, seen in promiscuous mode */
static void do_probes(unsigned int n)
{
	memset(buf, 0, ETH_MIN_FRAME);
	for (unsigned int i = 0; i < n; i++) {
		mac_t src = chance(5) ? any_mac() : station_mac(rn(40));
		mac_t dst = chance(5) ? any_mac() : pool_mac(rn(6));

		lltd_put_header(buf, &dst, &src, TOS_TOPOLOGY, chance(90) ? FN_PROBE : FN_TRAIN, &dst, &src, 0);
		lltd_rx(&R, buf, ETH_MIN_FRAME, now);
	}
	invariants();
}

static void do_reset(void)
{
	struct sender s = mapper_sender();

	memset(buf, 0, ETH_MIN_FRAME);
	lltd_put_header(buf, chance(50) ? &MAC_BROADCAST : &OWN, &s.eth_src, chance(70) ? TOS_TOPOLOGY : TOS_QUICK,
			FN_RESET, &MAC_BROADCAST, &s.real_src, 0);
	rx(buf, ETH_MIN_FRAME);
}

static void do_hello_of_other(void)
{
	mac_t src = station_mac(rn(40));

	memset(buf, 0, ETH_MIN_FRAME);
	lltd_put_header(buf, &MAC_BROADCAST, &src, (uint8_t)rn(2), FN_HELLO, &MAC_BROADCAST, &src, 0);
	rx(buf, ETH_MIN_FRAME);
}

/* Discovers of many mappers at once: more than the session table holds */
static void do_many_mappers(void)
{
	unsigned int n = rn(48);

	memset(buf, 0, ETH_MIN_FRAME);
	for (unsigned int i = 0; i < n; i++) {
		mac_t src = { { 0x02, 0xcc, 0x00, 0x00, 0x00, 0x00 } };

		src.a[5] = (uint8_t)i;
		lltd_put_header(buf, &MAC_BROADCAST, &src, (uint8_t)(i & 1), FN_DISCOVER, &MAC_BROADCAST, &src,
				(uint16_t)(1 + i));
		rx(buf, ETH_MIN_FRAME);
	}
}

static void do_random_frame(void)
{
	size_t len = rn(2000);

	for (size_t i = 0; i < len && i < 80; i++)
		buf[i] = (uint8_t)rnd();
	if (chance(70)) {                       /* at least a valid frame start */
		put_be16(buf + 12, LLTD_ETHERTYPE);
		buf[14] = LLTD_VERSION;
		if (chance(50))
			memcpy(buf + 18, OWN.a, ETH_ADDR_LEN);
	}
	rx(buf, len);
}

static void do_pass_time(void)
{
	static const unsigned int ms[] = { 0, 1, 5, 50, 250, 301, 1000, 5001, 31000, 61000 };
	unsigned int total = ms[chance(80) ? rn(5) : rn(10)], slices = 1 + rn(8);

	for (unsigned int i = 0; i < slices; i++) {
		now += total / slices + (i == 0 ? total % slices : 0);
		run_timers();
	}
}

/* Test rounds as a mapper runs them: enough Charge, an Emit with Train
 * frames, a moment for the responder to send them, sometimes the probes of
 * another responder, and a Query. */
static void do_rounds(void)
{
	unsigned int rounds = 1 + rn(12);
	int big = chance(15);                   /* many test addresses: fills the FDB table */

	for (unsigned int i = 0; i < rounds; i++) {
		unsigned int n = big ? 20 + rn(44) : 1 + rn(4);  /* an Emit can be charged for 64 frames */

		for (unsigned int k = 0; k <= n; k++)
			do_charge(0);
		do_emit(n, chance(75), big);
		do_pass_time();
		if (chance(25))
			do_probes(chance(85) ? rn(150) : rn(12000));
		if (chance(80))
			do_query();
		if (chance(12))
			do_query();
	}
}

static void step(void)
{
	unsigned int r = rn(100);

	if (r < 8) {
		step_name = "Discover";
		do_discover(chance(85));
	} else if (r < 36) {
		step_name = "Charge";
		do_charge(chance(25));
	} else if (r < 58) {
		step_name = "Emit";
		do_emit(chance(97) ? 1 + rn(4) : rn(140), chance(66), 0);
	} else if (r < 70) {
		step_name = "Query";
		do_query();
	} else if (r < 74) {
		step_name = "QueryLargeTlv";
		do_query_large_tlv();
	} else if (r < 82) {
		step_name = "probes";
		do_probes(1 + rn(3));
	} else if (r < 88) {
		step_name = "time";
		do_pass_time();
	} else if (r < 90) {
		step_name = "Reset";
		do_reset();
	} else if (r < 93) {
		step_name = "rounds";
		do_rounds();
	} else if (r < 94) {
		step_name = "probe burst";
		do_probes(rn(12000));
	} else if (r < 95) {
		step_name = "many mappers";
		do_many_mappers();
	} else if (r < 96) {
		step_name = "Hello";
		do_hello_of_other();
	} else if (r < 97) {
		step_name = "link down";
		lltd_media_disconnect(&R);
		invariants();
	} else if (r < 98) {
		step_name = "send errors";
		send_fail_every = (int)rn(5);
	} else {
		step_name = "random frame";
		do_random_frame();
	}
	run_timers();
}

static uint8_t icon[40000], detailed_icon[70000];

static void converse(void)
{
	struct lltd_hostinfo info;
	unsigned int steps = 3 + rn(60);

	memset(&info, 0, sizeof(info));
	info.mac = OWN;
	info.host_id = OWN;
	memcpy(info.machine_name, "l\0l\0t\0d\0", 8);
	info.machine_name_len = 8;
	info.medium = IFTYPE_ETHERNET;
	info.has_ipv4 = info.has_ipv6 = 1;
	info.link_speed = 10000000;
	info.wireless = 1;
	info.ssid_len = sizeof(info.ssid);
	info.icon = icon;
	info.icon_len = sizeof(icon) - 7;
	info.detailed_icon = detailed_icon;
	info.detailed_icon_len = sizeof(detailed_icon);
	info.friendly_name = (const uint8_t *)"a\0b\0";
	info.friendly_name_len = 4;

	now = 1000;
	fdb_n = fdb_error = promisc = send_fail_every = 0;
	sends = 0;
	cur_mapper = chance(85) ? 0 : rn(3);
	step_name = "start";
	CHECK(lltd_init(&R, &OPS, &info) == 0);
	R.fdb_hold_ms = 100 + (int)rn(256) * 40;
	R.observe_mode = (enum lltd_observe)rn(3);
	R.log_level = chance(12) ? 4 : 3;       /* 4 also decodes every frame for the log */
	invariants();

	do_discover(1);                         /* most conversations start with an association */
	run_timers();
	for (unsigned int i = 0; i < steps; i++)
		step();

	/* silence: every session times out, nothing is left behind */
	step_name = "silence";
	for (int i = 0; i < 1400; i++) {
		now += 50;
		run_timers();
	}
	CHECK(R.estate == ENUM_QUIESCENT && R.tstate == TOPO_QUIESCENT && !R.have_mapper);
	CHECK(lltd_next_deadline(&R) == 0 && fdb_n == 0 && !promisc);
	lltd_free(&R);
}

int main(int argc, char **argv)
{
	unsigned long count = argc > 1 ? strtoul(argv[1], NULL, 10) : 20000;

	seed = argc > 2 ? strtoul(argv[2], NULL, 10) : 1;
	rng_state = 88172645463325252ull ^ ((uint64_t)(seed + 1) * 0x9E3779B97F4A7C15ull);
	for (conversation = 1; conversation <= count; conversation++)
		converse();
	printf("%lu conversations (seed %lu), %lu frames sent, no failed check\n", count, seed, frames_sent);
	printf("reached: %u rounds with Train frames in one session, %u FDB entries, %zu sees-list entries%s\n",
	       max_rounds, max_fdb, max_sees, deaf_seen ? ", observation warning" : "");
	return 0;
}
