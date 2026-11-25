/* noid.c - NOID (Parano1d) Poseidon2b PoW reference in the tower basis of GF(2^128),
 * plus the FPGA job precompute.  See noid.h.
 *
 * Algorithm constants (round constants, MDS matrices, sponge tag) are those of the
 * Parano1d reference implementation (Apache-2.0); the known answers are real NOID
 * mainnet blocks and the reference's published permutation / sponge vectors. */
#include <string.h>
#include <stdio.h>
#include <pthread.h>

#include "noid.h"

/* ---- GF(2^8), x^8 + x^4 + x^3 + x + 1 (bottom of the tower) */
static uint8_t gf8_mul(uint8_t a, uint8_t b)
{
	uint8_t r = 0;
	while (b) {
		if (b & 1) r ^= a;
		a = (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1b : 0));
		b >>= 1;
	}
	return r;
}

/* GF(2^16) = GF(2^8)[X4], X4^2 = X4 + 0x20 */
static uint16_t gf16_mul_slow(uint16_t a, uint16_t b)
{
	uint8_t a0 = (uint8_t) a, a1 = (uint8_t)(a >> 8), b0 = (uint8_t) b, b1 = (uint8_t)(b >> 8);
	uint8_t p0 = gf8_mul(a0, b0), p1 = gf8_mul(a1, b1), pm = gf8_mul(a0 ^ a1, b0 ^ b1);
	return (uint16_t)((p0 ^ gf8_mul(p1, 0x20)) | ((uint16_t)(pm ^ p0) << 8));
}

/* GF(2^16) log/exp tables (generator found at init), built once */
static uint16_t gf16_exp[2 * 65535];
static uint16_t gf16_log[65536];
static pthread_once_t gf16_once = PTHREAD_ONCE_INIT;

static uint16_t gf16_pow(uint16_t g, uint32_t e)
{
	uint16_t r = 1;
	while (e) {
		if (e & 1) r = gf16_mul_slow(r, g);
		g = gf16_mul_slow(g, g);
		e >>= 1;
	}
	return r;
}

static void gf16_init(void)
{
	static const uint32_t pf[4] = { 3, 5, 17, 257 };     /* 65535 = 3 * 5 * 17 * 257 */
	uint16_t g, x = 1;
	uint32_t i;
	int k;
	for (g = 2; ; g++) {
		for (k = 0; k < 4; k++)
			if (gf16_pow(g, 65535 / pf[k]) == 1) break;
		if (k == 4) break;
	}
	for (i = 0; i < 65535; i++) {
		gf16_exp[i] = gf16_exp[i + 65535] = x;
		gf16_log[x] = (uint16_t) i;
		x = gf16_mul_slow(x, g);
	}
}

static inline uint16_t gf16_mul(uint16_t a, uint16_t b)
{
	if (!a || !b) return 0;
	return gf16_exp[(uint32_t) gf16_log[a] + gf16_log[b]];
}

/* multiplication by a constant with known log (c != 0) */
static inline uint16_t gf16_mul_log(uint16_t a, uint32_t logc)
{
	return a ? gf16_exp[gf16_log[a] + logc] : 0;
}

/* ---- the quadratic extensions above GF(2^16): X5^2 = X5 + 0x2000, X6^2 = X6 + 0x20000000,
 * X7^2 = X7 + 0x2000000000000000 (Karatsuba) */
static uint32_t gf32_mul(uint32_t a, uint32_t b)
{
	uint16_t a0 = (uint16_t) a, a1 = (uint16_t)(a >> 16), b0 = (uint16_t) b, b1 = (uint16_t)(b >> 16);
	uint16_t p0 = gf16_mul(a0, b0), p1 = gf16_mul(a1, b1), pm = gf16_mul(a0 ^ a1, b0 ^ b1);
	return (uint32_t)(uint16_t)(p0 ^ gf16_mul(p1, 0x2000)) | ((uint32_t)(uint16_t)(pm ^ p0) << 16);
}

static uint64_t gf64_mul(uint64_t a, uint64_t b)
{
	uint32_t a0 = (uint32_t) a, a1 = (uint32_t)(a >> 32), b0 = (uint32_t) b, b1 = (uint32_t)(b >> 32);
	uint32_t p0 = gf32_mul(a0, b0), p1 = gf32_mul(a1, b1), pm = gf32_mul(a0 ^ a1, b0 ^ b1);
	return (uint64_t)(p0 ^ gf32_mul(p1, 0x20000000u)) | ((uint64_t)(pm ^ p0) << 32);
}

noid_w128 noid_mul(noid_w128 a, noid_w128 b)
{
	uint64_t p0, p1, pm;
	noid_w128 r;
	pthread_once(&gf16_once, gf16_init);
	p0 = gf64_mul(a.lo, b.lo);
	p1 = gf64_mul(a.hi, b.hi);
	pm = gf64_mul(a.lo ^ a.hi, b.lo ^ b.hi);
	r.lo = p0 ^ gf64_mul(p1, 0x2000000000000000ULL);
	r.hi = pm ^ p0;
	return r;
}

/* multiplication by a GF(2^16) constant: the tower is a GF(2^16) vector space, so it acts on
 * every 16-bit coordinate separately */
static noid_w128 mul_small(noid_w128 a, uint32_t logc)
{
	noid_w128 r = { 0, 0 };
	int i;
	for (i = 0; i < 64; i += 16) {
		r.lo |= (uint64_t) gf16_mul_log((uint16_t)(a.lo >> i), logc) << i;
		r.hi |= (uint64_t) gf16_mul_log((uint16_t)(a.hi >> i), logc) << i;
	}
	return r;
}

/* ---- Poseidon2b */
#define F_ROUNDS 8
#define P_ROUNDS 58
#define N_ROUNDS (F_ROUNDS + P_ROUNDS)

static const uint8_t RC[4][N_ROUNDS] = {
	{ 0, 1, 0, 3, 7, 7, 6, 6, 2, 1, 7, 2, 2, 3, 3, 2, 6, 5, 7, 5, 0, 2, 2, 3, 1, 5, 2, 6, 1, 4, 1, 0, 3, 7, 2, 0, 1, 2, 4, 1, 0, 0, 2, 5, 7, 2, 0, 4, 1, 5, 5, 1, 2, 7, 3, 1, 0, 1, 3, 7, 1, 6, 1, 6, 6, 2 },
	{ 3, 3, 0, 6, 7, 1, 1, 2, 7, 3, 7, 5, 7, 1, 7, 3, 6, 1, 7, 5, 5, 5, 7, 1, 6, 5, 1, 2, 6, 3, 5, 4, 4, 6, 3, 2, 3, 0, 4, 1, 0, 6, 1, 7, 6, 7, 1, 6, 4, 1, 4, 0, 4, 3, 4, 0, 3, 0, 0, 7, 3, 2, 3, 5, 0, 2 },
	{ 6, 0, 5, 3, 2, 5, 6, 5, 6, 7, 2, 7, 6, 4, 1, 0, 6, 3, 2, 6, 2, 1, 5, 3, 1, 7, 7, 6, 7, 1, 1, 4, 4, 4, 6, 2, 5, 4, 0, 3, 1, 4, 1, 6, 1, 6, 7, 7, 6, 2, 7, 3, 3, 3, 0, 2, 6, 4, 0, 0, 0, 3, 1, 4, 1, 5 },
	{ 7, 1, 1, 5, 1, 2, 2, 7, 5, 0, 5, 5, 1, 4, 6, 5, 2, 4, 0, 1, 0, 4, 6, 4, 3, 7, 3, 2, 4, 0, 1, 6, 3, 3, 2, 6, 3, 4, 6, 3, 2, 3, 5, 1, 1, 2, 4, 5, 5, 6, 0, 5, 5, 6, 4, 1, 2, 1, 5, 7, 1, 3, 1, 2, 2, 2 }
};
/* tower-basis matrix entries (all in GF(2^16)) */
static const uint16_t MDS_FULL[4][4] = { { 5, 7, 1, 3 }, { 4, 6, 1, 1 }, { 1, 3, 5, 7 }, { 1, 1, 4, 6 } };
static const uint16_t MDS_PART[4][4] = { { 0x20, 1, 1, 1 }, { 1, 0x2000, 1, 1 }, { 1, 1, 0x200, 1 }, { 1, 1, 1, 0x800 } };

static void mds(noid_w128 st[4], const uint16_t M[4][4])
{
	noid_w128 out[4];
	int i, j;
	for (i = 0; i < 4; i++) {
		out[i].lo = out[i].hi = 0;
		for (j = 0; j < 4; j++) {
			noid_w128 t = M[i][j] == 1 ? st[j] : mul_small(st[j], gf16_log[M[i][j]]);
			out[i].lo ^= t.lo; out[i].hi ^= t.hi;
		}
	}
	memcpy(st, out, sizeof(out));
}

static noid_w128 sbox7(noid_w128 x)
{
	noid_w128 x2 = noid_mul(x, x), x4 = noid_mul(x2, x2), x3 = noid_mul(x, x2);
	return noid_mul(x3, x4);
}

void noid_permute(noid_w128 st[4])
{
	int r, i;
	pthread_once(&gf16_once, gf16_init);
	mds(st, MDS_FULL);
	for (r = 0; r < N_ROUNDS; r++) {
		if (r < F_ROUNDS / 2 || r >= F_ROUNDS / 2 + P_ROUNDS) {
			for (i = 0; i < 4; i++) { st[i].lo ^= RC[i][r]; st[i] = sbox7(st[i]); }
			mds(st, MDS_FULL);
		} else {
			st[0].lo ^= RC[0][r];
			st[0] = sbox7(st[0]);
			mds(st, MDS_PART);
		}
	}
}

/* ---- sponge */
#define TAG 0x504f574844525f5fULL         /* "POWHDR__" big-endian */

static uint64_t le64(const uint8_t *p)
{
	uint64_t v = 0;
	int i;
	for (i = 7; i >= 0; i--) v = (v << 8) | p[i];
	return v;
}

static void put_le64(uint8_t *p, uint64_t v)
{
	int i;
	for (i = 0; i < 8; i++) { p[i] = (uint8_t) v; v >>= 8; }
}

static noid_w128 field(const uint8_t *fields, int i)
{
	noid_w128 w;
	w.lo = le64(fields + 16 * i);
	w.hi = le64(fields + 16 * i + 8);
	return w;
}

static void iv(noid_w128 st[4])
{
	st[0].lo = st[0].hi = st[1].lo = st[1].hi = 0;
	st[2].lo = 0;   st[2].hi = TAG;       /* TAG << 64 */
	st[3].lo = TAG; st[3].hi = 0;
}

static void absorb(noid_w128 st[4], noid_w128 a, noid_w128 b)
{
	st[0].lo ^= a.lo; st[0].hi ^= a.hi;
	st[1].lo ^= b.lo; st[1].hi ^= b.hi;
}

static void squeeze(const noid_w128 st[4], uint8_t digest[32])
{
	put_le64(digest, st[0].lo); put_le64(digest + 8, st[0].hi);
	put_le64(digest + 16, st[1].lo); put_le64(digest + 24, st[1].hi);
}

void noid_pow_digest(const uint8_t fields[NOID_POW_BYTES], uint8_t digest[NOID_DIGEST_BYTES])
{
	noid_w128 st[4];
	int k;
	iv(st);
	for (k = 0; k < 8; k++) {
		absorb(st, field(fields, 2 * k), field(fields, 2 * k + 1));
		noid_permute(st);
	}
	squeeze(st, digest);
}

/* ---- search jobs */
void noid_job_init(struct noid_job *j, const uint8_t fields[NOID_POW_BYTES])
{
	int k;
	memcpy(j->fields, fields, NOID_POW_BYTES);
	memset(j->fields + 16 * NOID_NONCE_FIELD, 0, 5);           /* counter bits 0..39 */
	iv(j->ms);
	for (k = 0; k < 5; k++) {
		absorb(j->ms, field(j->fields, 2 * k), field(j->fields, 2 * k + 1));
		noid_permute(j->ms);
	}
	absorb(j->ms, field(j->fields, 10), field(j->fields, 11));
	for (k = 0; k < 4; k++) j->fa[k] = field(j->fields, 12 + k);
}

void noid_job_digest(const struct noid_job *j, uint64_t cnt, uint8_t digest[NOID_DIGEST_BYTES])
{
	noid_w128 st[4];
	memcpy(st, j->ms, sizeof(st));
	st[0].lo ^= cnt & NOID_CNT_MASK;
	noid_permute(st);
	absorb(st, j->fa[0], j->fa[1]);
	noid_permute(st);
	absorb(st, j->fa[2], j->fa[3]);
	noid_permute(st);
	squeeze(st, digest);
}

void noid_job_nonce(const struct noid_job *j, uint64_t cnt, uint8_t nonce[NOID_NONCE_BYTES])
{
	int i;
	memcpy(nonce, j->fields + 16 * NOID_NONCE_FIELD, NOID_NONCE_BYTES);
	for (i = 0; i < 5; i++) nonce[i] = (uint8_t)(cnt >> (8 * i));
}

static void w128_words(noid_w128 w, uint32_t out[4])
{
	out[0] = (uint32_t) w.lo; out[1] = (uint32_t)(w.lo >> 32);
	out[2] = (uint32_t) w.hi; out[3] = (uint32_t)(w.hi >> 32);
}

void noid_job_regs(const struct noid_job *j, uint32_t ms[16], uint32_t fa[16])
{
	int k;
	for (k = 0; k < 4; k++) { w128_words(j->ms[k], ms + 4 * k); w128_words(j->fa[k], fa + 4 * k); }
}

void noid_target_words(const uint8_t target[32], uint32_t w[8])
{
	int i;
	for (i = 0; i < 8; i++)
		w[i] = (uint32_t) target[4 * i] | ((uint32_t) target[4 * i + 1] << 8) |
		       ((uint32_t) target[4 * i + 2] << 16) | ((uint32_t) target[4 * i + 3] << 24);
}

int noid_le256_lt(const uint8_t a[32], const uint8_t b[32])
{
	int i;
	for (i = 31; i >= 0; i--)
		if (a[i] != b[i]) return a[i] < b[i];
	return 0;
}

uint64_t noid_digest_top64(const uint8_t digest[NOID_DIGEST_BYTES])
{
	return le64(digest + 24);
}

void noid_target_pow2(uint8_t target[32], int bits)
{
	memset(target, 0, 32);
	if (bits <= 0) { target[0] = 1; return; }
	if (bits >= 256) { memset(target, 0xff, 32); return; }
	target[bits / 8] = (uint8_t)(1u << (bits % 8));
}

double noid_difficulty(const uint8_t v[32])
{
	double x = 0;
	int i;
	for (i = 31; i >= 0; i--) x = x * 256.0 + v[i];
	/* 2^256 / (v + 1) */
	return 115792089237316195423570985008687907853269984665640564039457584007913129639936.0 / (x + 1.0);
}

int noid_hex2bin(uint8_t *out, const char *hex, size_t len)
{
	size_t i;
	if (!hex || strlen(hex) != 2 * len) return -1;
	for (i = 0; i < 2 * len; i++) {
		char c = hex[i];
		int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 :
		        c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
		if (v < 0) return -1;
		if (i & 1) out[i / 2] |= (uint8_t) v; else out[i / 2] = (uint8_t)(v << 4);
	}
	return 0;
}

/* ---- known answers */
const struct noid_block_vector noid_block_vectors[] = {
	{ 48700,
	  "4882730fd886c9f42cd5d46ea347fd360a840f876c3f9f3bb83d20f133c41627d925b3c93e90bbedec4182aac70e15017ac8a890e9cf5d46c2012365c49fd6b3"
	  "9ed62f3692f5615c0df416128f9adea1c1156f683dbb199266eb0acb75f90bc1f987986a0000000000000000000000003cbe0000000000000000000000000000"
	  "564b924bdc139702a3e289feec44eeace685495a5a0d90d7c93ec10476f05be700000000000000000000000000000000ed5704de69183bdf9058c160566e629c"
	  "67d536b3ac4e0c1865224c010000000018000000000000000000000000000000465a0000000000000000000000000000fd9c0100000000000000000000000000",
	  "e65de5b600000000052d020000000200",
	  "e90f8b23532de6d856de9713370caecb080328c663c8d6a93c23380100000000",
	  "ed5704de69183bdf9058c160566e629c67d536b3ac4e0c1865224c0100000000" },
	{ 48701,
	  "d6361dd756915445eb8a0f5340c457a9006d5c4bc580fcd623b38bdd9ff38ee75d8cecb4617abaa3c9a36c95bf7daf0b49151f9ae3a99b4a5c2a2d185775b916"
	  "1f8b6f40c75ed05440ebaa195e727aad612ff9dac7119bb9b24caec59f4620ce0488986a0000000000000000000000003dbe0000000000000000000000000000"
	  "76ba2f07e76c873bfa8dde35133a0c22ae76d0f452f32a847254eddf994cd8ff000000000000000000000000000000004e2a6c7185512411afae7594f499c4e4"
	  "59760e10db5b1c8e024a10010000000018000000000000000000000000000000475a0000000000000000000000000000fe9c0100000000000000000000000000",
	  "9bc6844901000000ae2b020000000200",
	  "a86864fc8f4064874ed79ae1948f8a8d80fba031f4e18bd242141a0000000000",
	  "4e2a6c7185512411afae7594f499c4e459760e10db5b1c8e024a100100000000" },
	{ 48702,
	  "558fc9bcee8a9e1fb6fa3f0fd3f9d732bff4b1b6d63454af2f3e3c7787db19ae62cb42587e9f824a33c4c08f69d3de56a8cae24ac6fc4e0222f2b36e44587f8a"
	  "f67e1ef547bce48986a73403fc674053c6647ef03bf3388f5ef999e4d0f40f322288986a0000000000000000000000003ebe0000000000000000000000000000"
	  "6459e76392f3676758990b5b1619d5175d117d825b58ec86085970917ec65fc30000000000000000000000000000000003efa614380a2a9652c7cbb0feea0c3a"
	  "74855034d8e05f55460b4e010000000018000000000000000000000000000000495a0000000000000000000000000000019d0100000000000000000000000000",
	  "dbe164ddd7db965ccd13020000000200",
	  "ed422c818acfca7d4f949f0f6ff560d2c49a5d60092542d839ed160000000000",
	  "03efa614380a2a9652c7cbb0feea0c3a74855034d8e05f55460b4e0100000000" },
};
const int noid_nblock_vectors = (int)(sizeof(noid_block_vectors) / sizeof(noid_block_vectors[0]));

int noid_vector_fields(const struct noid_block_vector *v, uint8_t fields[NOID_POW_BYTES])
{
	if (noid_hex2bin(fields, v->fields_hex, NOID_POW_BYTES)) return -1;
	return noid_hex2bin(fields + 16 * NOID_NONCE_FIELD, v->nonce_hex, NOID_NONCE_BYTES);
}

/* reference permutation vectors (tower basis, words as {hi, lo}) */
static const uint64_t perm_vec[3][2][4][2] = {
	{ { { 0, 0 }, { 0, 0 }, { 0, 0 }, { 0, 0 } },
	  { { 0, 0xf45a }, { 0, 0xf2b6 }, { 0, 0xd578 }, { 0, 0x0bf8 } } },
	{ { { 0, 1 }, { 0, 0 }, { 0, 1 }, { 0, 0 } },
	  { { 0, 0x33e3 }, { 0, 0xa8e1 }, { 0, 0x3948 }, { 0, 0x7c50 } } },
	{ { { 0x0123456789abcdefULL, 0xfedcba9876543210ULL }, { 0xffff0000ffff0000ULL, 0xaaaa5555aaaa5555ULL },
	    { 0x1111222233334444ULL, 0x5555666677778888ULL }, { 0xdeadbeefcafebabeULL, 0x0123456789abcdefULL } },
	  { { 0x151994a655cbaaa4ULL, 0x195071b72415cc0eULL }, { 0xbf0c28977c0ab1e2ULL, 0x5a16456ae9eff77cULL },
	    { 0xe24ed06034983e4fULL, 0xe07d754484fddc73ULL }, { 0xf95d4b6bd9521e68ULL, 0xd07a268f2c573a3cULL } } },
};

/* sponge vectors: all-zero fields with nonce 0 and nonce 1 (field 10 byte 0) */
static const char *zero_digest[2] = {
	"226907e6c7c1de5221f9e2c049659dafb7bcef23c4199a7a11436d31d5031185",
	"b6f83a8b57996bb0f746b4e3ecbef735f3a12b519de931622ba29f0ddde2171f",
};

int noid_cpu_selfcheck(char *msg, size_t len)
{
	int i, k, fails = 0, checks = 0;
	uint8_t fields[NOID_POW_BYTES], exp[32], got[32], target[32];

	for (i = 0; i < 3; i++) {                         /* permutation */
		noid_w128 st[4];
		for (k = 0; k < 4; k++) { st[k].hi = perm_vec[i][0][k][0]; st[k].lo = perm_vec[i][0][k][1]; }
		noid_permute(st);
		for (k = 0; k < 4; k++)
			if (st[k].hi != perm_vec[i][1][k][0] || st[k].lo != perm_vec[i][1][k][1]) { fails++; break; }
		checks++;
	}
	for (i = 0; i < 2; i++) {                         /* sponge */
		memset(fields, 0, sizeof(fields));
		fields[16 * NOID_NONCE_FIELD] = (uint8_t) i;
		noid_hex2bin(exp, zero_digest[i], 32);
		noid_pow_digest(fields, got);
		if (memcmp(got, exp, 32)) fails++;
		checks++;
	}
	for (i = 0; i < noid_nblock_vectors; i++) {      /* mainnet blocks: full digest, job path, target */
		const struct noid_block_vector *v = &noid_block_vectors[i];
		struct noid_job j;
		uint8_t nonce[16], want_nonce[16];
		uint64_t cnt;
		if (noid_vector_fields(v, fields) || noid_hex2bin(exp, v->digest_hex, 32) ||
		    noid_hex2bin(target, v->target_hex, 32) || noid_hex2bin(want_nonce, v->nonce_hex, 16)) { fails++; continue; }
		noid_pow_digest(fields, got);
		if (memcmp(got, exp, 32) || !noid_le256_lt(got, target)) fails++;
		cnt = le64(fields + 16 * NOID_NONCE_FIELD) & NOID_CNT_MASK;
		noid_job_init(&j, fields);
		noid_job_digest(&j, cnt, got);
		noid_job_nonce(&j, cnt, nonce);
		if (memcmp(got, exp, 32) || memcmp(nonce, want_nonce, 16)) fails++;
		checks += 2;
	}
	if (msg && len)
		snprintf(msg, len, "noid CPU self-check: %d checks (permutation, sponge, %d mainnet blocks), %d failures",
		         checks, noid_nblock_vectors, fails);
	return fails;
}
