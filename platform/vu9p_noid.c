/* vu9p_noid.c - VU9P driver for the NOID Poseidon2b bitstream family (proof of concept).
 *
 * The image holds NUM_RINGS search rings of RING_LEN pipelined step units each; one nonce takes
 * 270 unit steps (the three permutations after the host midstate), so a card does
 * units / 270 * f nonces per second (72 units at 400 MHz: 106.7 MH/s). Rings may differ in length.
 *
 * Register map (byte addresses, 32-bit words; job registers are written with run = 0 only):
 *   0x000..0x03C  W  ms[16]     state after permutation 5 with field 10 (low 40 bits zero) and field 11
 *                               absorbed, word i = bits 32i+31..32i of {lane3, lane2, lane1, lane0} (tower basis)
 *   0x040..0x07C  W  fa[16]     {f15, f14, f13, f12}
 *   0x080..0x09C  W  target[8]  hit if digest (32 bytes, little-endian 256-bit) < target, word i = bytes 4i..4i+3
 *   0x0A0/0x0A4   W  cnt_start lo32 / hi8: ring r searches 40-bit counters from {hi8 + r, lo32}
 *   0x200 RW ctrl: bit0 run, bit1 flush (new epoch, in-flight nonces of the old job are dropped)
 *   0x204 R  status: bit0 run, bit1 hit available, bits 31:16 fifo count
 *   0x208 W  pop
 *   0x210 R  head: counter bits 31..0          0x214 R head: {valid, 7'b0, ring[7:0], 8'b0, counter bits 39..32}
 *   0x218 R  head: digest bits 223..192        0x21C R head: digest bits 255..224
 *   0x220 R build id (0x40EDxxxx)  0x224 R units  0x228/0x22C R ring 0 counter lo/hi8  0x230 R drops
 *   0x234 R core kHz  0x23C R FEATURES (bit1 tunable clock, bit4 NOID)  0x240/0x244 clock (vu9p_clock.h)
 *   0x248 R NUM_RINGS  0x24C R RING_LEN
 *
 * Nonce layout (field 10, 16 bytes little-endian): bits 0..39 counter (FPGA), bits 40..55 restart
 * sequence, bits 56..63 device index (host), bits 64..127 pool nonce prefix.  Each ring has 2^32
 * counters before it reaches the next ring's range, so the driver restarts with the next sequence
 * value after 0xF0000000 counters (about 2.5 minutes at 400 MHz).
 *
 * Every hit is recomputed on the host; a hit whose top 64 digest bits differ from the FPGA's, or that
 * is not below the target, counts as a hardware error.  Tunable images accept --vu9p-clock-table,
 * --vu9p-clock and --vu9p-autotune like the Proxima images.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/time.h>
#include <time.h>

#include "miner.h"
#include "noid.h"
#include "vu9p_bridge.h"
#include "vu9p_driver.h"
#include "vu9p_clock.h"

#define R_JOB        0x000
#define R_CTRL       0x200
#define R_STATUS     0x204
#define R_POP        0x208
#define R_HEAD       0x210
#define R_BUILD_ID   0x220
#define R_UNITS      0x224
#define R_COUNTER    0x228
#define R_DROPS      0x230
#define R_CORE_KHZ   0x234
#define R_FEATURES   0x23C
#define R_RINGS      0x248
#define R_RING_LEN   0x24C

#define CTRL_RUN     1
#define CTRL_FLUSH   2
#define ST_HIT       2
#define FEAT_NOID    0x10

#define STEPS_PER_NONCE  270
#define JOB_WORDS        42           /* ms 16, fa 16, target 8, cnt_start 2 */
#define RING_WINDOW      0xF0000000ULL
#define MAX_RINGS        16
#define COVER_MAX        40000        /* ring-0 counters recomputed on the host per known-answer run */

struct noid_state {
	uint32_t rings, ring_len, units, core_khz;
	struct noid_job job;
	uint8_t  share_target[32], block_target[32];
	uint64_t cnt_start;               /* ring 0 start counter of the running job */
	uint32_t seq;                     /* restart sequence (field 10 bits 40..55) */
	int      running;
	uint64_t hits, submitted, blocks;
	uint32_t drops;
	time_t   exh_checked;
	/* tunable core clock */
	int      tune_pos;
	const char *tune_bw;
	uint64_t hw_seen;
	time_t   hw_t[2];
};

#define MAX_TUNE_DEV 64
static int tune_done[MAX_TUNE_DEV];
static int st_quiet;
static int nd_selftest(struct vu9p_dev *d);
static int clock_open(struct vu9p_dev *d);
static void clock_on_hw_error(struct vu9p_dev *d);

static int nd_stop(struct vu9p_dev *d)
{
	struct noid_state *s = (struct noid_state *) d->algo_state;
	if (s) s->running = 0;
	return vu9p_wr(d, R_CTRL, 0);
}

static int nd_open(struct vu9p_dev *d)
{
	struct noid_state *s = (struct noid_state *) calloc(1, sizeof(*s));
	uint32_t feat = 0;
	if (!s) return -1;
	if (vu9p_rd(d, R_FEATURES, &feat) || vu9p_rd(d, R_RINGS, &s->rings) || vu9p_rd(d, R_RING_LEN, &s->ring_len) ||
	    vu9p_rd(d, R_UNITS, &s->units) || vu9p_rd(d, R_CORE_KHZ, &s->core_khz)) { free(s); return -1; }
	if (feat == 0xDEADBEEF || !(feat & FEAT_NOID)) {
		applog(LOG_ERR, "%s: FEATURES %08x: not a NOID image (bit 4 missing)", d->label, feat);
		free(s); return -1;
	}
	if (s->rings == 0 || s->rings > MAX_RINGS || s->ring_len == 0 || s->ring_len > 90 || s->units > s->rings * s->ring_len || s->units < s->rings) {	/* rings may differ in length: ring_len is the longest */
		applog(LOG_ERR, "%s: implausible image geometry: %u rings x %u units, %u units total", d->label, s->rings,
		       s->ring_len, s->units);
		free(s); return -1;
	}
	if (d->index < 0 || d->index > 255) {
		applog(LOG_ERR, "%s: at most 256 devices per instance", d->label);
		free(s); return -1;
	}
	s->tune_pos = -1;
	d->algo_state = s;
	if ((feat & VU9P_FEAT_TUNE) && clock_open(d)) { d->algo_state = NULL; free(s); return -1; }
	applog(LOG_INFO, "%s: noid Poseidon2b bitstream %08x: %u rings, %u step units at %.1f MHz, nominal %.1f MH/s%s",
	       d->label, d->build_id, s->rings, s->units, s->core_khz / 1000.0,
	       (double) s->units * s->core_khz / STEPS_PER_NONCE / 1000.0, (feat & VU9P_FEAT_TUNE) ? ", tunable clock" : "");
	return nd_stop(d);
}

static int counter(struct vu9p_dev *d, uint64_t *c)
{
	uint32_t v[2];
	if (vu9p_rb(d, R_COUNTER, v, 2)) return -1;
	*c = ((uint64_t)(v[1] & 0xff) << 32) | v[0];
	return 0;
}

/* counters ring 0 has injected since the start (0 while the start has not reached the core yet) */
static uint64_t ring0_done(const struct noid_state *s, uint64_t c)
{
	uint64_t n = (c - s->cnt_start) & NOID_CNT_MASK;
	return n > (1ULL << 33) ? 0 : n;
}

static int drain(struct vu9p_dev *d)
{
	int i;
	for (i = 0; i < 2048; i++) {
		uint32_t st;
		if (vu9p_rd(d, R_STATUS, &st)) return -1;
		if (!(st & ST_HIT)) return 0;
		if (vu9p_wr(d, R_POP, 1)) return -1;
	}
	return 0;
}

/* stop with a new epoch (drops the old job's slots), load the registers, drain old hits, run */
static int load_job(struct vu9p_dev *d, const struct noid_job *j, const uint8_t target[32], uint64_t cnt_start)
{
	uint32_t w[JOB_WORDS];
	if (vu9p_wr(d, R_CTRL, CTRL_FLUSH) || vu9p_wr(d, R_CTRL, 0)) return -1;
	noid_job_regs(j, w, w + 16);
	noid_target_words(target, w + 32);
	w[40] = (uint32_t) cnt_start;
	w[41] = (uint32_t)(cnt_start >> 32) & 0xff;
	if (vu9p_wb(d, R_JOB, w, JOB_WORDS)) return -1;
	if (drain(d)) return -1;
	return vu9p_wr(d, R_CTRL, CTRL_RUN | CTRL_FLUSH);
}

struct hit { uint32_t ring; uint64_t cnt, top; };

static int read_hits(struct vu9p_dev *d, struct hit *h, int max)
{
	uint32_t st, v[4];
	int n = 0;
	if (vu9p_rd(d, R_STATUS, &st)) return -1;
	while ((st & ST_HIT) && n < max) {
		if (vu9p_rb(d, R_HEAD, v, 4)) return -1;
		if (!(v[1] >> 31)) break;
		h[n].cnt = ((uint64_t)(v[1] & 0xff) << 32) | v[0];
		h[n].ring = (v[1] >> 16) & 0xff;
		h[n].top = ((uint64_t) v[3] << 32) | v[2];
		n++;
		if (vu9p_wr(d, R_POP, 1)) return -1;
		if (vu9p_rd(d, R_STATUS, &st)) return -1;
	}
	return n;
}

/* field 10 bits 40..55 = restart sequence, 56..63 = device index; the job is rebuilt for the next value */
static void set_sequence(struct vu9p_dev *d, uint8_t fields[NOID_POW_BYTES])
{
	struct noid_state *s = (struct noid_state *) d->algo_state;
	fields[16 * NOID_NONCE_FIELD + 5] = (uint8_t) s->seq;
	fields[16 * NOID_NONCE_FIELD + 6] = (uint8_t)(s->seq >> 8);
	fields[16 * NOID_NONCE_FIELD + 7] = (uint8_t) d->index;
	s->seq = (s->seq + 1) & 0xffff;
	noid_job_init(&s->job, fields);
	s->cnt_start = 0;
}

static void next_sequence(struct vu9p_dev *d)
{
	struct noid_state *s = (struct noid_state *) d->algo_state;
	uint8_t fields[NOID_POW_BYTES];
	memcpy(fields, s->job.fields, sizeof(fields));
	set_sequence(d, fields);
}

static int nd_start(struct vu9p_dev *d, const struct work *w)
{
	struct noid_state *s = (struct noid_state *) d->algo_state;
	uint8_t fields[NOID_POW_BYTES];
	double diff;

	if (!w->noid_domain[0] || w->xnonce1_len != NOID_PREFIX_BYTES) {
		applog(LOG_ERR, "%s: work without NOID job data", d->label);
		return -1;
	}
	memcpy(fields, w->noid_fields, sizeof(fields));
	set_sequence(d, fields);
	memcpy(s->share_target, w->noid_share_target, 32);
	memcpy(s->block_target, w->noid_block_target, 32);
	diff = noid_difficulty(s->share_target);
	if (diff < 1e4)
		applog(LOG_WARNING, "%s: share difficulty %.3g is very low for an FPGA (hits may be dropped)", d->label, diff);
	if (load_job(d, &s->job, s->share_target, s->cnt_start)) return -1;
	s->running = 1;
	s->exh_checked = time(NULL);
	applog(LOG_INFO, "%s: job %s height %d diff %.4g nonce bits 40..63 %06x ttl %.0fs%s", d->label, w->job_id, w->height,
	       diff, (unsigned) ((fields[16 * NOID_NONCE_FIELD + 7] << 16) | (fields[16 * NOID_NONCE_FIELD + 6] << 8) |
	       fields[16 * NOID_NONCE_FIELD + 5]), w->proxi_ttl, w->proxi_clean ? " clean" : "");
	return 0;
}

static int nd_poll(struct vu9p_dev *d, const struct work *w, vu9p_submit_fn submit, void *ctx)
{
	struct noid_state *s = (struct noid_state *) d->algo_state;
	struct hit h[64];
	int n, i;

	if (!s->running) return 0;
	n = read_hits(d, h, 64);
	if (n < 0) return -1;
	if (n == 0 && d->hw_errors != s->hw_seen) clock_on_hw_error(d);
	for (i = 0; i < n; i++) {
		uint8_t digest[32];
		noid_job_digest(&s->job, h[i].cnt, digest);
		s->hits++;
		if (noid_digest_top64(digest) != h[i].top || !noid_le256_lt(digest, s->share_target)) {
			d->hw_errors++;
			applog(LOG_ERR, "%s: HARDWARE ERROR ring %u counter %010llx fpga top64 %016llx host %016llx%s (hw_errors %llu)",
			       d->label, h[i].ring, (unsigned long long) h[i].cnt, (unsigned long long) h[i].top,
			       (unsigned long long) noid_digest_top64(digest),
			       noid_le256_lt(digest, s->share_target) ? "" : ", not below the target", (unsigned long long) d->hw_errors);
			continue;
		}
		{
			struct work sol;
			int block = noid_le256_lt(digest, s->block_target);
			memset(&sol, 0, sizeof(sol));
			if (!vu9p_work_clone(&sol, w)) { applog(LOG_ERR, "%s: out of memory cloning work", d->label); continue; }
			noid_job_nonce(&s->job, h[i].cnt, sol.noid_nonce);
			sol.dev_board = -1; sol.dev_fpga = -1;
			s->submitted++;
			if (block) s->blocks++;
			applog(LOG_NOTICE, "%s: share job %.16s ring %u counter %010llx diff %.4g%s", d->label, w->job_id, h[i].ring,
			       (unsigned long long) h[i].cnt, noid_difficulty(digest), block ? " BLOCK CANDIDATE" : "");
			submit(ctx, &sol);
			vu9p_work_release(&sol);
		}
	}
	return n;
}

static int nd_hashes(struct vu9p_dev *d, uint64_t *done)
{
	struct noid_state *s = (struct noid_state *) d->algo_state;
	uint64_t c;
	if (!s->running) { *done = 0; return 0; }
	if (counter(d, &c)) return -1;
	*done = ring0_done(s, c) * s->units / s->ring_len;	/* ring 0 is the longest ring */
	return 0;
}

static int nd_exhausted(struct vu9p_dev *d)
{
	struct noid_state *s = (struct noid_state *) d->algo_state;
	time_t now = time(NULL);
	uint64_t c;
	if (!s->running || now == s->exh_checked) return 0;
	s->exh_checked = now;
	if (counter(d, &c)) return 0;
	if (ring0_done(s, c) < RING_WINDOW) return 0;
	applog(LOG_INFO, "%s: ring counter window used up, restarting with the next nonce sequence", d->label);
	return 1;
}

static int nd_expired(const struct work *w)
{
	struct timeval now;
	double age;
	if (w->proxi_ttl <= 0) return 0;
	gettimeofday(&now, NULL);
	age = (now.tv_sec - w->proxi_t0.tv_sec) + (now.tv_usec - w->proxi_t0.tv_usec) / 1e6;
	return age > w->proxi_ttl;
}

static void nd_status(struct vu9p_dev *d, char *buf, size_t len)
{
	struct noid_state *s = (struct noid_state *) d->algo_state;
	int n;
	uint32_t drops;
	if (vu9p_rd(d, R_DROPS, &drops) == 0) s->drops = drops;
	n = snprintf(buf, len, "hits %llu submitted %llu hw_errors %llu drops %u", (unsigned long long) s->hits,
	             (unsigned long long) s->submitted, (unsigned long long) d->hw_errors, s->drops);
	if (s->blocks && n > 0 && (size_t) n < len)
		n += snprintf(buf + n, len - n, " block candidates %llu", (unsigned long long) s->blocks);
	if (s->tune_pos >= 0 && n > 0 && (size_t) n < len)
		snprintf(buf + n, len - n, " clk %.1f MHz", s->core_khz / 1000.0);
}

/* ---- self-test
 * 1. CPU: permutation, sponge and the job path against the reference vectors and real mainnet blocks.
 * 2. Known answers: for each mainnet block the FPGA searches from the block's own counter (ring 0) with
 *    target 2^250.  Every hit must be below the target and carry the host's top 64 digest bits, the
 *    block's nonce must come back first on ring 0 with the block's digest, and every host hit in the
 *    covered ring-0 window must have been reported (a miss is only accepted when the drop counter
 *    accounts for it: a ring whose holding register is still full drops the next hit).
 * 3. Batch: target 2^240 for 150 ms on all rings, every hit verified, no drops, hit count consistent
 *    with the counter, measured rate. */
static int cmp_u64(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *) a, y = *(const uint64_t *) b;
	return x < y ? -1 : x > y;
}

static int ring_ok(const struct noid_state *s, const struct hit *h, uint64_t cnt_start)
{
	uint64_t off = (h->cnt - (cnt_start + ((uint64_t) h->ring << 32))) & NOID_CNT_MASK;
	return h->ring < s->rings && off < (1ULL << 30);
}

static int selftest_vector(struct vu9p_dev *d, const struct noid_block_vector *v, int *checked)
{
	struct noid_state *s = (struct noid_state *) d->algo_state;
	static struct hit h[1200];
	uint8_t fields[NOID_POW_BYTES], target[32], digest[32], exp[32];
	uint64_t cnt, ring0[1200], c;
	uint32_t drops0 = 0, drops1 = 0;
	struct noid_job job;
	int n, k, nr0 = 0, wrong = 0, kat = 0, missing = 0, lvl;

	if (noid_vector_fields(v, fields) || noid_hex2bin(exp, v->digest_hex, 32)) return 1;
	cnt = 0;
	for (k = 4; k >= 0; k--) cnt = (cnt << 8) | fields[16 * NOID_NONCE_FIELD + k];
	noid_job_init(&job, fields);
	noid_target_pow2(target, 250);
	if (vu9p_rd(d, R_DROPS, &drops0)) return -1;
	if (load_job(d, &job, target, cnt)) return -1;
	usleep(20000);
	if (vu9p_wr(d, R_CTRL, 0)) return -1;
	usleep(20000);
	if (vu9p_rd(d, R_DROPS, &drops1) || counter(d, &c)) return -1;
	n = read_hits(d, h, 1200);
	if (n < 0) return -1;
	for (k = 0; k < n; k++) {
		noid_job_digest(&job, h[k].cnt, digest);
		(*checked)++;
		if (noid_digest_top64(digest) != h[k].top || !noid_le256_lt(digest, target) || !ring_ok(s, &h[k], cnt)) {
			wrong++;
			if (wrong <= 5)
				applog(LOG_ERR, "selftest block %llu: bad hit ring %u counter %010llx fpga %016llx host %016llx",
				       (unsigned long long) v->height, h[k].ring, (unsigned long long) h[k].cnt,
				       (unsigned long long) h[k].top, (unsigned long long) noid_digest_top64(digest));
			continue;
		}
		if (h[k].ring == 0) {
			if (h[k].cnt == cnt && nr0 == 0 && !memcmp(digest, exp, 32)) kat = 1;
			ring0[nr0++] = h[k].cnt;
		}
	}
	/* coverage of ring 0 up to its second-highest reported counter (the highest may have waited in the
	 * holding register while later hits were dropped) */
	if (nr0 >= 2) {
		uint64_t top, x;
		int idx = 0;
		qsort(ring0, nr0, sizeof(ring0[0]), cmp_u64);
		top = ring0[nr0 - 2];
		if (top - cnt > COVER_MAX) top = cnt + COVER_MAX;
		for (x = cnt; x <= top; x++) {
			noid_job_digest(&job, x, digest);
			if (!noid_le256_lt(digest, target)) continue;
			while (idx < nr0 && ring0[idx] < x) idx++;
			if (idx >= nr0 || ring0[idx] != x) missing++;
		}
	}
	/* a ring's hit that finds its holding register still occupied is dropped: at target 2^250 a few
	 * percent of the window's hits; anything beyond that is a compare or collection fault */
	lvl = wrong || !kat || nr0 < 16 || missing > 3 + nr0 / 12 || (missing && drops1 == drops0) ? LOG_ERR : LOG_INFO;
	applog(st_quiet ? LOG_DEBUG : lvl, "selftest block %llu: %d hits (%d on ring 0), %d wrong, block nonce %s, ring 0 window %d missed "
	       "(%u dropped), ring 0 at +%llu", (unsigned long long) v->height, n, nr0, wrong, kat ? "OK" : "MISSING", missing,
	       drops1 - drops0, (unsigned long long)((c - cnt) & NOID_CNT_MASK));
	return lvl == LOG_ERR;
}

static int selftest_batch(struct vu9p_dev *d, int *checked)
{
	struct noid_state *s = (struct noid_state *) d->algo_state;
	static struct hit h[1200];
	uint8_t fields[NOID_POW_BYTES], target[32], digest[32];
	uint32_t drops0 = 0, drops1 = 0, per_ring[MAX_RINGS] = { 0 };
	uint64_t c0, c1, c2, done;
	struct timeval t0, t1;
	struct noid_job job;
	double secs, expect, rate;
	int n, k, wrong = 0, fail = 0, empty = 0;

	noid_vector_fields(&noid_block_vectors[0], fields);
	fields[16 * NOID_NONCE_FIELD + 7] ^= 0x5a;      /* a different nonce region than the known-answer runs */
	noid_job_init(&job, fields);
	noid_target_pow2(target, 240);
	if (vu9p_rd(d, R_DROPS, &drops0)) return -1;
	if (load_job(d, &job, target, 0)) return -1;
	usleep(20000);
	if (counter(d, &c0)) return -1;
	gettimeofday(&t0, NULL);
	usleep(100000);
	if (counter(d, &c1)) return -1;
	gettimeofday(&t1, NULL);
	usleep(30000);
	if (vu9p_wr(d, R_CTRL, 0)) return -1;
	usleep(20000);
	if (counter(d, &c2) || vu9p_rd(d, R_DROPS, &drops1)) return -1;
	n = read_hits(d, h, 1200);
	if (n < 0) return -1;
	for (k = 0; k < n; k++) {
		noid_job_digest(&job, h[k].cnt, digest);
		(*checked)++;
		if (noid_digest_top64(digest) != h[k].top || !noid_le256_lt(digest, target) || !ring_ok(s, &h[k], 0)) {
			wrong++;
			if (wrong <= 5)
				applog(LOG_ERR, "selftest batch: bad hit ring %u counter %010llx fpga %016llx host %016llx", h[k].ring,
				       (unsigned long long) h[k].cnt, (unsigned long long) h[k].top,
				       (unsigned long long) noid_digest_top64(digest));
			continue;
		}
		per_ring[h[k].ring]++;
	}
	secs = (t1.tv_sec - t0.tv_sec) + (t1.tv_usec - t0.tv_usec) / 1e6;
	rate = secs > 0 ? (double)((c1 - c0) & NOID_CNT_MASK) * s->units / s->ring_len / secs : 0;
	done = (c2 & NOID_CNT_MASK) * s->units / s->ring_len;       /* ring 0 started at 0 */
	expect = done / 65536.0;
	for (k = 0; k < (int) s->rings; k++) if (expect / s->rings >= 20 && per_ring[k] == 0) empty++;
	fail = wrong || drops1 != drops0 || n >= 1200 || empty ||
	       (expect >= 50 && (n < 0.6 * expect || n > 1.5 * expect));
	applog(st_quiet ? LOG_DEBUG : (fail ? LOG_ERR : LOG_INFO),
	       "selftest batch (target 2^240): %d hits, %.0f expected from %llu nonces, %d wrong, %u dropped, %d silent rings, "
	       "measured %.1f MH/s (nominal %.1f)", n, expect, (unsigned long long) done, wrong, drops1 - drops0, empty, rate / 1e6,
	       (double) s->units * s->core_khz / STEPS_PER_NONCE / 1000.0);
	return fail;
}

static int nd_selftest(struct vu9p_dev *d)
{
	char msg[160];
	int i, r, fails = 0, checked = 0;

	if (noid_cpu_selfcheck(msg, sizeof(msg))) { applog(LOG_ERR, "%s", msg); return -1; }
	if (!st_quiet) applog(LOG_INFO, "%s", msg);
	for (i = 0; i < noid_nblock_vectors; i++) {
		r = selftest_vector(d, &noid_block_vectors[i], &checked);
		if (r < 0) { nd_stop(d); return -1; }
		fails += r;
	}
	r = selftest_batch(d, &checked);
	if (r < 0) { nd_stop(d); return -1; }
	fails += r;
	nd_stop(d);
	drain(d);
	applog(st_quiet ? LOG_DEBUG : (fails ? LOG_ERR : LOG_INFO), "%s: noid SELFTEST %s: %d hits verified against the host hash, %d failed parts",
	       d->label, fails ? "FAIL" : "PASS", checked, fails);
	return fails ? -1 : 0;
}

/* ---- tunable core clock (see vu9p_clock.h), as for the Proxima images */
static int clock_to(struct vu9p_dev *d, int pos)
{
	struct noid_state *s = (struct noid_state *) d->algo_state;
	const struct vu9p_clk_entry *e = vu9p_clk_get(s->tune_bw, pos);
	if (!e) return -1;
	if (vu9p_wr(d, R_CTRL, 0)) return -1;
	if (vu9p_clk_set(d, s->tune_bw, pos)) {
		if (s->tune_pos >= 0 && pos != s->tune_pos && vu9p_clk_set(d, s->tune_bw, s->tune_pos) == 0)
			applog(LOG_WARNING, "%s: clock change failed, back at %.1f MHz", d->label, s->core_khz / 1000.0);
		return -1;
	}
	s->tune_pos = pos;
	s->core_khz = e->khz;
	return 0;
}

static int clock_probe(struct vu9p_dev *d, int pos)
{
	struct noid_state *s = (struct noid_state *) d->algo_state;
	int ok;
	if (clock_to(d, pos)) return 0;
	st_quiet = 1;
	ok = nd_selftest(d) == 0 && nd_selftest(d) == 0;
	st_quiet = 0;
	applog(ok ? LOG_INFO : LOG_WARNING, "%s: autotune %.1f MHz: %s", d->label, s->core_khz / 1000.0, ok ? "clean" : "ERRORS");
	return ok;
}

static void clock_autotune(struct vu9p_dev *d)
{
	struct noid_state *s = (struct noid_state *) d->algo_state;
	int n = vu9p_clk_count(s->tune_bw), top = n - 1, start = s->tune_pos, best = -1, p, fin;

	if (opt_vu9p_clock_max > 0) {
		int t = vu9p_clk_pos_for_khz(s->tune_bw, (uint32_t)(opt_vu9p_clock_max * 1000 + 0.5));
		if (t >= 0 && t < top) top = t;
	}
	applog(LOG_INFO, "%s: autotune from %.1f MHz up to %.1f MHz, margin %d step(s)", d->label, s->core_khz / 1000.0,
	       vu9p_clk_get(s->tune_bw, top)->khz / 1000.0, opt_vu9p_tune_margin);
	if (start > top) start = top;
	for (p = start; p <= top; p++) {
		if (!clock_probe(d, p)) break;
		best = p;
	}
	if (best < 0)
		for (p = start - 1; p >= 0; p--)
			if (clock_probe(d, p)) { best = p; break; }
	if (best < 0) {
		applog(LOG_ERR, "%s: autotune: no clean frequency in the table, staying at the lowest", d->label);
		clock_to(d, 0);
		return;
	}
	fin = best - opt_vu9p_tune_margin;
	if (fin < 0) fin = 0;
	if (clock_to(d, fin)) { applog(LOG_ERR, "%s: autotune: setting the final frequency failed", d->label); return; }
	applog(LOG_NOTICE, "%s: autotune: highest clean %.1f MHz, running at %.1f MHz (nominal %.1f MH/s)", d->label,
	       vu9p_clk_get(s->tune_bw, best)->khz / 1000.0, s->core_khz / 1000.0,
	       (double) s->units * s->core_khz / STEPS_PER_NONCE / 1000.0);
}

static int clock_open(struct vu9p_dev *d)
{
	struct noid_state *s = (struct noid_state *) d->algo_state;
	const char *bw = NULL;
	int pos, first;

	if (!opt_vu9p_clock_table) {
		if (opt_vu9p_clock > 0 || opt_vu9p_autotune)
			applog(LOG_WARNING, "%s: tunable image but no --vu9p-clock-table: clock left at %.1f MHz", d->label, s->core_khz / 1000.0);
		return 0;
	}
	if (vu9p_clk_table_load(opt_vu9p_clock_table)) return -1;
	pos = vu9p_clk_identify(d, s->core_khz, &bw);
	if (pos < 0) return opt_vu9p_clock > 0 || opt_vu9p_autotune ? -1 : 0;
	s->tune_bw = bw;
	s->tune_pos = pos;
	s->core_khz = vu9p_clk_get(bw, pos)->khz;
	first = d->index < 0 || d->index >= MAX_TUNE_DEV || !tune_done[d->index];
	applog(LOG_INFO, "%s: tunable core clock at %.1f MHz (table bandwidth %s, %d steps %.1f-%.1f MHz)%s", d->label,
	       s->core_khz / 1000.0, bw, vu9p_clk_count(bw), vu9p_clk_get(bw, 0)->khz / 1000.0,
	       vu9p_clk_get(bw, vu9p_clk_count(bw) - 1)->khz / 1000.0, first ? "" : ", kept from before the reconnect");
	if (!first) return 0;
	if (d->index >= 0 && d->index < MAX_TUNE_DEV) tune_done[d->index] = 1;
	if (opt_vu9p_clock > 0) {
		int p = vu9p_clk_pos_for_khz(bw, (uint32_t)(opt_vu9p_clock * 1000 + 0.5));
		if (p < 0) p = 0;
		if (clock_to(d, p)) return -1;
		applog(LOG_NOTICE, "%s: core clock set to %.1f MHz", d->label, s->core_khz / 1000.0);
	}
	if (opt_vu9p_autotune) clock_autotune(d);
	return 0;
}

/* while mining: 2 hardware errors within 10 minutes -> one step down and a restart of the job with the
 * next nonce sequence (no counter is searched twice under the same nonce bits) */
static void clock_on_hw_error(struct vu9p_dev *d)
{
	struct noid_state *s = (struct noid_state *) d->algo_state;
	time_t now = time(NULL);

	s->hw_seen = d->hw_errors;
	if (s->tune_pos < 0 || !opt_vu9p_autotune) return;
	s->hw_t[0] = s->hw_t[1]; s->hw_t[1] = now;
	if (!s->hw_t[0] || now - s->hw_t[0] > 600) return;
	if (s->tune_pos == 0) { applog(LOG_ERR, "%s: hardware errors at the lowest clock step", d->label); return; }
	if (clock_to(d, s->tune_pos - 1)) return;
	s->hw_t[0] = s->hw_t[1] = 0;
	next_sequence(d);
	if (load_job(d, &s->job, s->share_target, s->cnt_start) != 0)
		s->running = 0;
	applog(LOG_WARNING, "%s: 2 hardware errors within 10 min: core clock down to %.1f MHz", d->label, s->core_khz / 1000.0);
}

const struct vu9p_algo_driver vu9p_noid_driver = {
	.name = "noid",
	.build_id_addr = R_BUILD_ID, .build_id_mask = 0xFFFF0000, .build_id_value = 0x40ED0000,
	.open = nd_open, .start = nd_start, .stop = nd_stop, .poll = nd_poll, .hashes = nd_hashes,
	.work_expired = nd_expired, .exhausted = nd_exhausted, .selftest = nd_selftest, .status = nd_status,
};
