/* noid_test.c - host regression for the NOID Poseidon2b reference (algo/noid.c).
 *
 * Built in: field axioms, the reference permutation/sponge vectors, three mainnet blocks
 * (full digest, midstate job path, nonce assembly, target) and the FPGA job-register layout
 * against the ring test-bench vectors.  Optional data files extend it:
 *   noid_test --headers RAW_HEADERS_HEX --digests DIGESTS_TSV   (212-byte mainnet headers, one per line;
 *                                                              TSV: height, ?, ?, digest hex)
 *   noid_test --ring VECTORS                                   (ms line, fa line, cnt_start, then
 *                                                              "cnt top64 digest" lines)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "algo/noid.h"

static int failures;
#define CHECK(c, ...) do { if (!(c)) { failures++; fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
	fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); } } while (0)

static uint64_t rng = 0x9e3779b97f4a7c15ULL;
static uint64_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }
static noid_w128 rw(void) { noid_w128 w; w.lo = rnd(); w.hi = rnd(); return w; }
static int eq(noid_w128 a, noid_w128 b) { return a.lo == b.lo && a.hi == b.hi; }
static noid_w128 add(noid_w128 a, noid_w128 b) { a.lo ^= b.lo; a.hi ^= b.hi; return a; }

/* 256-bit hex as printed by the generator (big-endian integer) -> LE bytes */
static int be_hex_to_le(uint8_t *out, const char *hex, size_t len)
{
	uint8_t tmp[64];
	size_t i;
	if (len > sizeof(tmp) || noid_hex2bin(tmp, hex, len)) return -1;
	for (i = 0; i < len; i++) out[i] = tmp[len - 1 - i];
	return 0;
}

static void test_field(void)
{
	noid_w128 one = { 1, 0 };
	int i;
	for (i = 0; i < 200; i++) {
		noid_w128 a = rw(), b = rw(), c = rw();
		CHECK(eq(noid_mul(a, b), noid_mul(b, a)), "commutativity");
		CHECK(eq(noid_mul(a, one), a), "identity");
		CHECK(eq(noid_mul(a, add(b, c)), add(noid_mul(a, b), noid_mul(a, c))), "distributivity");
		CHECK(eq(noid_mul(noid_mul(a, b), c), noid_mul(a, noid_mul(b, c))), "associativity");
	}
	/* x^(2^128) = x: 128 squarings return to the start */
	{
		noid_w128 a = rw(), x = a;
		for (i = 0; i < 128; i++) x = noid_mul(x, x);
		CHECK(eq(x, a), "Frobenius x^(2^128) != x");
	}
	/* tower constants: X7^2 = X7 + C7 */
	{
		noid_w128 X7 = { 0, 1 }, s = noid_mul(X7, X7);
		CHECK(s.hi == 1 && s.lo == 0x2000000000000000ULL, "X7^2 = %016llx%016llx", (unsigned long long) s.hi,
		      (unsigned long long) s.lo);
	}
}

/* ring test-bench vectors (model/gen_ring_vectors.py, header 5 of the mainnet sample): the job registers
 * the RTL simulation was checked with, and the digests for the first counters */
static const char *ring_ms = "4412d2b568410bb2cc86d7b506f47245b10768ad50e6a7c1441a1659e2294b30"
                             "dd44996283298d43c12e0221522c8df74840f706ffa0862895ebe5af78f631e3";
static const char *ring_fa = "00000000000000000000000000096cbc00000000000000000000000000017219"
                             "0000000000000000000000000000001800000000000bc9270b970885528727ec";
static const struct { uint64_t cnt; const char *digest; } ring_vec[] = {
	{ 0x1234567000ULL, "8efbef7ddac964aff7e52aa77bda16f76b0544d893fe4392c203ddab42a4bc1e" },
	{ 0x1234567001ULL, "bd74b517462b2c2d551389dbbd9dfc7c01a8d3946a2decb0f6771e3c024defbb" },
	{ 0x1234567003ULL, "0139db5421ca88c753fe72b8c70afa52273416f4a7c8775f776eafbbd343c3de" },
};

/* a job built only from register words (as the FPGA sees them) */
static void job_from_regs(struct noid_job *j, const uint32_t ms[16], const uint32_t fa[16])
{
	int k;
	memset(j, 0, sizeof(*j));
	for (k = 0; k < 4; k++) {
		j->ms[k].lo = ms[4 * k] | (uint64_t) ms[4 * k + 1] << 32; j->ms[k].hi = ms[4 * k + 2] | (uint64_t) ms[4 * k + 3] << 32;
		j->fa[k].lo = fa[4 * k] | (uint64_t) fa[4 * k + 1] << 32; j->fa[k].hi = fa[4 * k + 2] | (uint64_t) fa[4 * k + 3] << 32;
	}
}

static void regs_from_hex(uint32_t w[16], const char *hex)
{
	uint8_t le[64];
	int i;
	be_hex_to_le(le, hex, 64);       /* hex is {w15 .. w0} big-endian */
	for (i = 0; i < 16; i++)
		w[i] = le[4 * i] | (uint32_t) le[4 * i + 1] << 8 | (uint32_t) le[4 * i + 2] << 16 | (uint32_t) le[4 * i + 3] << 24;
}

static void test_ring_layout(void)
{
	uint32_t ms[16], fa[16];
	struct noid_job j;
	uint8_t exp[32], got[32];
	size_t i;
	regs_from_hex(ms, ring_ms);
	regs_from_hex(fa, ring_fa);
	job_from_regs(&j, ms, fa);
	for (i = 0; i < sizeof(ring_vec) / sizeof(ring_vec[0]); i++) {
		be_hex_to_le(exp, ring_vec[i].digest, 32);
		noid_job_digest(&j, ring_vec[i].cnt, got);
		CHECK(!memcmp(got, exp, 32), "ring vector cnt %010llx", (unsigned long long) ring_vec[i].cnt);
		CHECK(noid_digest_top64(got) == noid_digest_top64(exp), "top64");
	}
}

static void test_blocks(void)
{
	char msg[200];
	int i;
	CHECK(noid_cpu_selfcheck(msg, sizeof(msg)) == 0, "%s", msg);
	printf("%s\n", msg);
	for (i = 0; i < noid_nblock_vectors; i++) {
		const struct noid_block_vector *v = &noid_block_vectors[i];
		uint8_t fields[256], exp[32], got[32], tgt[32];
		uint32_t ms[16], fa[16], tw[8];
		struct noid_job j, r;
		uint64_t cnt;
		CHECK(noid_vector_fields(v, fields) == 0, "vector fields");
		noid_hex2bin(exp, v->digest_hex, 32);
		noid_hex2bin(tgt, v->target_hex, 32);
		cnt = 0;
		for (int b = 4; b >= 0; b--) cnt = (cnt << 8) | fields[160 + b];
		noid_job_init(&j, fields);
		/* register round trip: what the FPGA gets must reproduce the digest */
		noid_job_regs(&j, ms, fa);
		job_from_regs(&r, ms, fa);
		noid_job_digest(&r, cnt, got);
		CHECK(!memcmp(got, exp, 32), "block %llu via registers", (unsigned long long) v->height);
		/* neighbouring counter differs, nonce bits 40..127 untouched by the counter */
		noid_job_digest(&j, cnt ^ 1, got);
		CHECK(memcmp(got, exp, 32) != 0, "counter has no effect");
		noid_target_words(tgt, tw);
		CHECK(tw[0] == (uint32_t)(tgt[0] | tgt[1] << 8 | tgt[2] << 16 | (uint32_t) tgt[3] << 24), "target word 0");
		CHECK(noid_le256_lt(exp, tgt) && !noid_le256_lt(tgt, exp) && !noid_le256_lt(exp, exp), "le256_lt");
		CHECK(noid_difficulty(exp) > noid_difficulty(tgt), "difficulty order");
	}
	{
		uint8_t t[32], d[32];
		noid_target_pow2(t, 240);
		memset(d, 0, 32); d[29] = 0xff; d[30] = 0x00;  /* < 2^240 */
		CHECK(noid_le256_lt(d, t), "pow2 target");
		d[30] = 1;
		CHECK(!noid_le256_lt(d, t), "pow2 target edge");
		CHECK(noid_difficulty(t) > 65535.9 && noid_difficulty(t) < 65536.1, "difficulty of 2^240");
	}
}

/* ---- optional data files */
static uint64_t le_n(const uint8_t *p, int n) { uint64_t v = 0; while (n--) v = (v << 8) | p[n]; return v; }

/* 212-byte header -> 16 PoW fields (consensus pow_header_fields) */
static void header_fields(const uint8_t h[212], uint8_t f[256])
{
	static const struct { int off, len; } map[16] = {
		{ 0, 16 }, { 16, 16 }, { 32, 16 }, { 48, 16 }, { 64, 16 }, { 80, 16 }, { 96, 8 }, { 104, 8 },
		{ 112, 16 }, { 128, 16 }, { 144, 16 }, { 160, 16 }, { 176, 16 }, { 192, 4 }, { 196, 8 }, { 204, 8 } };
	int i;
	memset(f, 0, 256);
	for (i = 0; i < 16; i++) memcpy(f + 16 * i, h + map[i].off, map[i].len);
}

static int test_headers(const char *hpath, const char *dpath)
{
	FILE *fh = fopen(hpath, "r"), *fd = fopen(dpath, "r");
	static char line[1024];
	static struct { uint64_t h; uint8_t d[32]; } *dig;
	size_t nd = 0, cap = 0, i;
	int ok = 0, n = 0;
	if (!fh || !fd) { fprintf(stderr, "cannot open %s / %s\n", hpath, dpath); return -1; }
	while (fgets(line, sizeof(line), fd)) {
		char *t1, *t2, *t3, *t4;
		if (line[0] < '0' || line[0] > '9') continue;
		t1 = strtok(line, "\t"); t2 = strtok(NULL, "\t"); t3 = strtok(NULL, "\t"); t4 = strtok(NULL, "\t\r\n");
		(void) t2; (void) t3;
		if (!t1 || !t4) continue;
		if (nd == cap) { cap = cap ? 2 * cap : 4096; dig = realloc(dig, cap * sizeof(*dig)); }
		dig[nd].h = strtoull(t1, NULL, 10);
		if (noid_hex2bin(dig[nd].d, t4, 32) == 0) nd++;
	}
	while (fgets(line, sizeof(line), fh)) {
		uint8_t h[212], f[256], got[32];
		uint64_t height;
		size_t L = strcspn(line, "\r\n");
		line[L] = 0;
		if (!L) continue;
		if (noid_hex2bin(h, line, 212)) { CHECK(0, "bad header line"); continue; }
		header_fields(h, f);
		height = le_n(h + 104, 8);
		noid_pow_digest(f, got);
		n++;
		for (i = 0; i < nd; i++)
			if (dig[i].h == height) break;
		CHECK(i < nd, "no digest for height %llu", (unsigned long long) height);
		if (i < nd) {
			int good = !memcmp(got, dig[i].d, 32) && noid_le256_lt(got, h + 160);
			CHECK(good, "height %llu digest mismatch", (unsigned long long) height);
			ok += good;
		}
	}
	printf("mainnet headers: %d of %d verified\n", ok, n);
	fclose(fh); fclose(fd); free(dig);
	return 0;
}

static int test_ring_file(const char *path)
{
	FILE *f = fopen(path, "r");
	char ms_hex[200], fa_hex[200], cs[32], dg[100], tp[40];
	unsigned long long cnt;
	uint32_t ms[16], fa[16];
	struct noid_job j;
	int n = 0, ok = 0;
	if (!f || fscanf(f, "%199s %199s %31s", ms_hex, fa_hex, cs) != 3) { fprintf(stderr, "cannot read %s\n", path); return -1; }
	regs_from_hex(ms, ms_hex); regs_from_hex(fa, fa_hex);
	job_from_regs(&j, ms, fa);
	while (fscanf(f, "%llx %39s %99s", &cnt, tp, dg) == 3) {
		uint8_t exp[32], got[32];
		be_hex_to_le(exp, dg, 32);
		noid_job_digest(&j, cnt, got);
		n++;
		if (!memcmp(got, exp, 32) && noid_digest_top64(got) == strtoull(tp, NULL, 16)) ok++;
		else CHECK(0, "ring file cnt %010llx", cnt);
	}
	printf("ring vectors: %d of %d verified\n", ok, n);
	fclose(f);
	return 0;
}

int main(int argc, char **argv)
{
	const char *hp = NULL, *dp = NULL, *rp = NULL;
	int i;
	clock_t t0;
	for (i = 1; i + 1 < argc; i += 2) {
		if (!strcmp(argv[i], "--headers")) hp = argv[i + 1];
		else if (!strcmp(argv[i], "--digests")) dp = argv[i + 1];
		else if (!strcmp(argv[i], "--ring")) rp = argv[i + 1];
		else { fprintf(stderr, "unknown option %s\n", argv[i]); return 2; }
	}
	test_field();
	test_ring_layout();
	test_blocks();
	t0 = clock();
	{
		struct noid_job j; uint8_t f[256], d[32]; int k;
		noid_vector_fields(&noid_block_vectors[0], f);
		noid_job_init(&j, f);
		for (k = 0; k < 200; k++) noid_job_digest(&j, (uint64_t) k, d);
		printf("job digest: %.1f us per nonce on this CPU\n", (double)(clock() - t0) / CLOCKS_PER_SEC * 1e6 / 200);
	}
	if (hp && dp && test_headers(hp, dp)) failures++;
	if (rp && test_ring_file(rp)) failures++;
	if (failures) { fprintf(stderr, "noid_test: %d failures\n", failures); return 1; }
	printf("noid_test: all checks passed\n");
	return 0;
}
