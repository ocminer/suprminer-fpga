/* noid.h - NOID (Parano1d) Poseidon2b proof of work: reference arithmetic plus the
 * per-job constants the FPGA search core needs.  Pure math, no I/O, no platform code.
 *
 * The PoW input is 16 field elements of GF(2^128) (16 bytes each, little-endian,
 * 256 bytes in total, as sent by the pool in pow_fields_hex).  Field 10 is the
 * 128-bit nonce.  digest = Poseidon2b sponge with capacity IV "POWHDR__":
 *     state = {0, 0, TAG << 64, TAG}            (TAG = "POWHDR__" as a big-endian u64)
 *     for k in 0..7: state[0] ^= f[2k]; state[1] ^= f[2k+1]; state = P(state)
 *     digest = LE16(state[0]) || LE16(state[1])
 * A digest is valid iff it is smaller than the target, both read as little-endian
 * 256-bit integers.
 *
 * Everything here works in the tower basis of GF(2^128) (the coin's canonical
 * representation): GF(2^8) with x^8 + x^4 + x^3 + x + 1 at the bottom, then four
 * quadratic extensions X_k^2 = X_k + C_k, C = 0x20, 0x2000, 0x20000000,
 * 0x2000000000000000.  The permutation is Poseidon2 over t = 4 words, S-box x^7,
 * 8 full and 58 partial rounds.
 *
 * Only fields 10 and later depend on the nonce, so a search job keeps the state after
 * the first five permutations (fields 0..9) and runs three permutations per nonce.
 * The FPGA enumerates the low 40 bits of field 10 (a counter); the host chooses
 * bits 40..63 and the pool fixes bits 64..127 (nonce prefix).
 */
#ifndef NOID_H
#define NOID_H

#include <stdint.h>
#include <stddef.h>

#define NOID_FIELDS        16
#define NOID_POW_BYTES     256
#define NOID_DIGEST_BYTES  32
#define NOID_NONCE_BYTES   16
#define NOID_NONCE_FIELD   10
#define NOID_PREFIX_BYTES  8          /* field 10 bytes 8..15: pool nonce prefix (session namespace) */
#define NOID_CNT_BITS      40
#define NOID_CNT_MASK      0xFFFFFFFFFFULL

/* one GF(2^128) element in the tower basis: bit i of the 128-bit word, lo = bits 0..63 */
typedef struct { uint64_t lo, hi; } noid_w128;

/* field arithmetic (tower basis) */
noid_w128 noid_mul(noid_w128 a, noid_w128 b);

/* the Poseidon2b permutation on a tower-basis state */
void noid_permute(noid_w128 st[4]);

/* full PoW digest of 16 fields (256 bytes, field 10 included) */
void noid_pow_digest(const uint8_t fields[NOID_POW_BYTES], uint8_t digest[NOID_DIGEST_BYTES]);

/* A search job: fields with field 10 = nonce base (low 40 bits zero). */
struct noid_job {
	uint8_t   fields[NOID_POW_BYTES];
	noid_w128 ms[4];          /* state after permutation 5, field 10 (base) and field 11 absorbed */
	noid_w128 fa[4];          /* fields 12, 13, 14, 15 */
};

/* Per-job constants.  The low 40 bits of field 10 are cleared (the counter goes there). */
void noid_job_init(struct noid_job *j, const uint8_t fields[NOID_POW_BYTES]);

/* digest for counter cnt (40 bits) of a job: three permutations from the midstate */
void noid_job_digest(const struct noid_job *j, uint64_t cnt, uint8_t digest[NOID_DIGEST_BYTES]);

/* the full 16-byte field 10 (as submitted to the pool) for counter cnt */
void noid_job_nonce(const struct noid_job *j, uint64_t cnt, uint8_t nonce[NOID_NONCE_BYTES]);

/* FPGA job registers: ms[16] and fa[16], word i = bits 32i+31..32i of the 512-bit
 * value {lane3, lane2, lane1, lane0} (fa: {f15, f14, f13, f12}) */
void noid_job_regs(const struct noid_job *j, uint32_t ms[16], uint32_t fa[16]);

/* target (32 bytes LE) as eight 32-bit words, word i = bytes 4i..4i+3 little-endian */
void noid_target_words(const uint8_t target[32], uint32_t w[8]);

/* a < b as little-endian 256-bit integers */
int noid_le256_lt(const uint8_t a[32], const uint8_t b[32]);

/* digest bytes 24..31 as a little-endian u64 (the top 64 bits of the 256-bit value,
 * which the FPGA reports with every hit) */
uint64_t noid_digest_top64(const uint8_t digest[NOID_DIGEST_BYTES]);

/* target = 2^bits (0 < bits < 256) as 32 bytes LE */
void noid_target_pow2(uint8_t target[32], int bits);

/* difficulty of a target or digest: 2^256 / (value + 1), approximately */
double noid_difficulty(const uint8_t le256[32]);

/* Known answers from real NOID mainnet blocks: the pool-format fields (field 10 zero),
 * the block's nonce (field 10) and its digest.  Used by the CPU self-check and the FPGA
 * self-test. */
struct noid_block_vector {
	uint64_t    height;
	const char *fields_hex;   /* 512 hex chars, field 10 zero */
	const char *nonce_hex;    /* 32 hex chars, field 10 bytes in order */
	const char *digest_hex;   /* 64 hex chars, digest bytes in order */
	const char *target_hex;   /* 64 hex chars, network target (LE) */
};
extern const struct noid_block_vector noid_block_vectors[];
extern const int noid_nblock_vectors;

/* fields with the vector's nonce in field 10 */
int noid_vector_fields(const struct noid_block_vector *v, uint8_t fields[NOID_POW_BYTES]);

/* CPU self-check: permutation, sponge and job path against the known answers.
 * Returns the number of failures (0 = pass); a one-line summary goes to msg. */
int noid_cpu_selfcheck(char *msg, size_t len);

/* hex helper (no 0x prefix, exactly 2*len chars); 0 = ok */
int noid_hex2bin(uint8_t *out, const char *hex, size_t len);

#endif /* NOID_H */
