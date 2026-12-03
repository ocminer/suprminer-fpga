#ifndef __MINER_H__
#define __MINER_H__

#define PACKAGE_NAME "suprminer-fpga"
#define PACKAGE_VERSION "1.0.2"

#define USER_AGENT PACKAGE_NAME "/" PACKAGE_VERSION
#define MAX_CPUS 16

#ifdef _MSC_VER

#undef USE_ASM  /* to fix */

#ifdef NOASM
#undef USE_ASM
#endif

/* missing arch defines for msvc */
#if defined(_M_X64)
#define __i386__ 1
#define __x86_64__ 1
#elif defined(_M_X86)
#define __i386__ 1
#endif

#endif /* _MSC_VER */

#include <stdbool.h>
#include <inttypes.h>
#include <sys/time.h>

#include <pthread.h>
#include <jansson.h>
#include <curl/curl.h>

#include "stratum_transport_guard.h"

#ifdef STDC_HEADERS
# include <stdlib.h>
# include <stddef.h>
#else
# ifdef HAVE_STDLIB_H
#  include <stdlib.h>
# endif
#endif

#ifdef HAVE_ALLOCA_H
# include <alloca.h>
#elif !defined alloca
# ifdef __GNUC__
#  define alloca __builtin_alloca
# elif defined _AIX
#  define alloca __alloca
# elif defined _MSC_VER
#  include <malloc.h>
#  define alloca _alloca
# elif !defined HAVE_ALLOCA
#  ifdef  __cplusplus
extern "C"
#  endif
void *alloca (size_t);
# endif
#endif

#ifdef HAVE_SYSLOG_H
#include <syslog.h>
#define LOG_BLUE 0x10 /* unique value */
#else
enum {
	LOG_ERR,
	LOG_WARNING,
	LOG_NOTICE,
	LOG_INFO,
	LOG_DEBUG,
	/* custom notices */
	LOG_BLUE = 0x10,
};
#endif

#include "compat.h"

#ifndef ARRAY_SIZE
#define ARRAY_SIZE(arr) (sizeof(arr) / sizeof((arr)[0]))
#endif

#if ((__GNUC__ > 4) || (__GNUC__ == 4 && __GNUC_MINOR__ >= 3))
#define WANT_BUILTIN_BSWAP
#else
#define bswap_32(x) ((((x) << 24) & 0xff000000u) | (((x) << 8) & 0x00ff0000u) \
                   | (((x) >> 8) & 0x0000ff00u) | (((x) >> 24) & 0x000000ffu))
#endif

static inline uint32_t swab32(uint32_t v)
{
#ifdef WANT_BUILTIN_BSWAP
	return __builtin_bswap32(v);
#else
	return bswap_32(v);
#endif
}

#ifdef HAVE_SYS_ENDIAN_H
#include <sys/endian.h>
#endif

typedef unsigned char uchar;

#if !HAVE_DECL_BE32DEC
static inline uint32_t be32dec(const void *pp)
{
	const uint8_t *p = (uint8_t const *)pp;
	return ((uint32_t)(p[3]) + ((uint32_t)(p[2]) << 8) +
	    ((uint32_t)(p[1]) << 16) + ((uint32_t)(p[0]) << 24));
}
#endif

#if !HAVE_DECL_LE32DEC
static inline uint32_t le32dec(const void *pp)
{
	const uint8_t *p = (uint8_t const *)pp;
	return ((uint32_t)(p[0]) + ((uint32_t)(p[1]) << 8) +
	    ((uint32_t)(p[2]) << 16) + ((uint32_t)(p[3]) << 24));
}
#endif

#if !HAVE_DECL_BE32ENC
static inline void be32enc(void *pp, uint32_t x)
{
	uint8_t *p = (uint8_t *)pp;
	p[3] = x & 0xff;
	p[2] = (x >> 8) & 0xff;
	p[1] = (x >> 16) & 0xff;
	p[0] = (x >> 24) & 0xff;
}
#endif

#if !HAVE_DECL_LE32ENC
static inline void le32enc(void *pp, uint32_t x)
{
	uint8_t *p = (uint8_t *)pp;
	p[0] = x & 0xff;
	p[1] = (x >> 8) & 0xff;
	p[2] = (x >> 16) & 0xff;
	p[3] = (x >> 24) & 0xff;
}
#endif

#if !HAVE_DECL_LE16DEC
static inline uint16_t le16dec(const void *pp)
{
	const uint8_t *p = (uint8_t const *)pp;
	return ((uint16_t)(p[0]) + ((uint16_t)(p[1]) << 8));
}
#endif

#if !HAVE_DECL_LE16ENC
static inline void le16enc(void *pp, uint16_t x)
{
	uint8_t *p = (uint8_t *)pp;
	p[0] = x & 0xff;
	p[1] = (x >> 8) & 0xff;
}
#endif




//
// Begin FPGA
//

#include "libztex.h"
#include <libusb.h>

// Function Prototypes
static bool get_serial_fpga_list(char *arg);
static bool detect_fpga(void);
static bool initialize_serial_miner(void *thr, int serial_fpga_num);
static bool initialize_ztex_miner(void *thr, int ztex_num);
static void *serial_miner_thread(void *userdata);
static uint32_t ztex_checkNonce(unsigned char* data);
static void *ztex_miner_thread(void *userdata);
static void *key_monitor_thread(void *userdata);
static double ConvertBitsToDouble(unsigned int nBits);
extern void calc_hash(unsigned char *data, unsigned char *hash);
extern void calc_midstate(unsigned char *data, unsigned char *midstate);

#define MAX_FPGA_DEVICES 100
#define MAX_SERIAL_DEVICES 10

#define FPGA_SERIAL 1
#define FPGA_ZTEX 2

struct ztex_stats {
	bool enabled;
	int freq;                  /* legacy programmable-clock M index only */
	double hash_clock_mhz;     /* actual fixed-image clock for display */
	double hashrate;         /* raw instantaneous (delta-nonce), spiky under work churn */
	double hashrate_smooth;  /* median-filtered hashrate — for display (spike-robust) */
	double hr_hist[25];      /* ring buffer of recent raw samples for the median filter */
	int hr_idx;
	int hr_count;
	int submitted;
	int hw_errors;
	int readback_resync;           /* shared-bus zero-readback resyncs (silent share-loss fix) */
	uint64_t rb_polls;             /* opt-in typed readback instrumentation */
	uint64_t rb_select_fail;
	uint64_t rb_work_attempts;
	uint64_t rb_work_retries;
	uint64_t rb_work_errors;
	uint64_t rb_work_short;
	uint64_t rb_short;
	uint64_t rb_usb_error;
	uint64_t rb_zero;
	uint64_t rb_jump;
	uint64_t rb_noise;
	uint64_t rb_retry_attempts;
	uint64_t rb_retry_recovered;
	uint64_t rb_dropped;
	uint64_t rb_episodes;
	uint64_t rb_preclean_bad;
	uint64_t rb_postclean_bad;
	uint64_t rb_match_current;
	uint64_t rb_match_previous;
	uint64_t rb_match_both;
	uint64_t rb_match_neither;
	uint64_t v2_status_reads;       /* exact typed status transactions */
	uint64_t v2_io_errors;          /* select/USB/positive-short failures */
	uint64_t v2_decode_errors;      /* complete frames failing CRC/typing */
	uint64_t v2_work_attempts;      /* immutable two-fragment attempts */
	uint64_t v2_work_retries;
	uint64_t v2_ack_attempts;
	uint64_t v2_ack_retries;
	uint64_t v2_pause_attempts;
	uint64_t v2_pause_retries;
	int hash_checks;               /* checkNonce validations (cur_nonce/cur_hash7 recompute) */
	int hash_errors;               /* validations that MISMATCHED = real hash errors (timing) */
	uint32_t last_checked_nonce;   /* work-local diagnostic-pair dedup (any core) */

	/* Frequency governor (ported from cgminer driver-ztex / btcminer):
	 * per-M error ledger fed by checkNonce; freq = 4*(M+1) MHz.
	 * Only effective with the rev11 programmable-clock bitstream. */
	int    gov_m;                  /* current fixed-image rung or legacy M index */
	int    vg_snap_checks;         /* checkNonce snapshot at last governor window */
	int    vg_snap_errors;
	unsigned vg_clean_wins;       /* consecutive clean windows (for probe-up) */
	uint32_t vg_tainted_mask;     /* session-local fixed-image failure latch */
	bool vg_reconfig_pending;     /* image loaded but clean progress unproven */
	bool vg_reconfig_recovery_attempted; /* one bounded fallback reload used */
	int vg_reconfig_fallback_rung; /* known-safe rung, or same rung for retry */
	uint64_t vg_reconfig_started_us; /* monotonic time work reached new image */
	double gov_errorCount[32];
	double gov_errorWeight[32];
	double gov_errorRate[32];
	double gov_maxErrorRate[32];
	int accepted;                  /* per-FPGA accepted shares (for TUI) */
	int rejected;                  /* per-FPGA rejected shares (for TUI) */
	struct timeval last_share_tv;  /* time of last accepted/rejected share */
	int freq_check_errors;
	struct timeval freq_check_tv;
	bool max_freq_found;
} ;

struct fpga_info {
	char name[20];
	char short_name[10];
	int board_idx;      /* index into ztex_info[] / TUI registry */
	int type;
	char * device_path;
	int device_fd;
	int timeout;
	double Hs;		// Estimated Seconds Per Hash For Serial FPGAs Only
	double hashrate;
	int submitted;
	int hw_errors;
	struct libztex_device *ztex_info;
	struct ztex_stats *ztex_stats;
} ;

static inline void swap_endian(void *dest_p, const void *src_p, int bytes)
{
	uint32_t *dest = dest_p;
	const uint32_t *src = src_p;
	int num = bytes / 4;
	int i;

	for (i = 0; i < num; i++)
		dest[i] = swab32(src[i]);
}
					
// The serial I/O speed - Linux uses a define 'B115200' in bits/termios.h
#define SERIAL_IO_SPEED 115200

// The size of a successful nonce read
#define SERIAL_READ_SIZE 4

// 10ths of a second to wait for each serial byte read
#define SERIAL_READ_TIMEOUT 1


//
// End FPGA
//



#if JANSSON_MAJOR_VERSION >= 2
#define JSON_LOADS(str, err_ptr) json_loads(str, 0, err_ptr)
#define JSON_LOAD_FILE(path, err_ptr) json_load_file(path, 0, err_ptr)
#else
#define JSON_LOADS(str, err_ptr) json_loads(str, err_ptr)
#define JSON_LOAD_FILE(path, err_ptr) json_load_file(path, err_ptr)
#endif

/* api related */
void *api_thread(void *userdata);

struct cpu_info {
	int thr_id;
	int accepted;
	int rejected;
	double khashes;
	bool has_monitoring;
	float cpu_temp;
	int cpu_fan;
	uint32_t cpu_clock;
};

struct thr_api {
	int id;
	pthread_t pth;
	struct thread_q	*q;
};
/* end of api */

struct work_restart {
	volatile uint8_t restart;
	char padding[128 - sizeof(uint8_t)];
};

extern bool opt_debug;
extern bool opt_benchmark;
extern bool opt_protocol;
extern bool opt_quiet;
extern bool opt_redirect;
extern int opt_timeout;
extern bool want_longpoll;
extern bool have_longpoll;
extern bool have_gbt;
extern bool allow_getwork;
extern bool want_stratum;
extern bool have_stratum;
extern char *opt_cert;
extern char *opt_proxy;
extern long opt_proxy_type;
extern bool use_syslog;
extern bool use_colors;
extern pthread_mutex_t applog_lock;
extern struct thr_info *thr_info;
extern int longpoll_thr_id;
extern int stratum_thr_id;
extern int api_thr_id;
extern int opt_n_threads;
extern struct work_restart *work_restart;
extern uint32_t opt_work_size;
extern double *thr_hashrates;
extern uint64_t global_hashrate;
extern double stratum_diff;
extern double net_diff;
extern double net_hashrate;

#define JSON_RPC_LONGPOLL	(1 << 0)
#define JSON_RPC_QUIET_404	(1 << 1)
#define JSON_RPC_IGNOREERR  (1 << 2)

#define JSON_BUF_LEN 512

#define CL_N    "\x1B[0m"
#define CL_RED  "\x1B[31m"
#define CL_GRN  "\x1B[32m"
#define CL_YLW  "\x1B[33m"
#define CL_BLU  "\x1B[34m"
#define CL_MAG  "\x1B[35m"
#define CL_CYN  "\x1B[36m"

#define CL_BLK  "\x1B[22;30m" /* black */
#define CL_RD2  "\x1B[22;31m" /* red */
#define CL_GR2  "\x1B[22;32m" /* green */
#define CL_BRW  "\x1B[22;33m" /* brown */
#define CL_BL2  "\x1B[22;34m" /* blue */
#define CL_MA2  "\x1B[22;35m" /* magenta */
#define CL_CY2  "\x1B[22;36m" /* cyan */
#define CL_SIL  "\x1B[22;37m" /* gray */

#ifdef WIN32
#define CL_GRY  "\x1B[01;30m" /* dark gray */
#else
#define CL_GRY  "\x1B[90m"    /* dark gray selectable in putty */
#endif
#define CL_LRD  "\x1B[01;31m" /* light red */
#define CL_LGR  "\x1B[01;32m" /* light green */
#define CL_YL2  "\x1B[01;33m" /* yellow */
#define CL_LBL  "\x1B[01;34m" /* light blue */
#define CL_LMA  "\x1B[01;35m" /* light magenta */
#define CL_LCY  "\x1B[01;36m" /* light cyan */

#define CL_WHT  "\x1B[01;37m" /* white */

void applog(int prio, const char *fmt, ...);
void restart_threads(void);
void stratum_work_invalidated(void);
extern json_t *json_rpc_call(CURL *curl, const char *url, const char *userpass,	const char *rpc_req, int *curl_err, int flags);
void bin2hex(char *s, const unsigned char *p, size_t len);
char *abin2hex(const unsigned char *p, size_t len);
bool hex2bin(unsigned char *p, const char *hexstr, size_t len);
bool jobj_binary(const json_t *obj, const char *key, void *buf, size_t buflen);
int varint_encode(unsigned char *p, uint64_t n);
size_t address_to_script(unsigned char *out, size_t outsz, const char *addr);
int timeval_subtract(struct timeval *result, struct timeval *x, struct timeval *y);
void nmsleep(unsigned int msecs);
bool fulltest(const uint32_t *hash, const uint32_t *target);
void diff_to_target(uint32_t *target, double diff);
bool diff_to_target_checked(uint32_t *target, double diff);
void get_currentalgo(char* buf, int sz);
bool has_aes_ni(void);

#define NOID_DOMAIN_MAX 128           /* longest accepted work_domain_id */

struct work {
	uint32_t data[48];  /* 48 words = 192 bytes, enough for Decred 180-byte header */
	uint32_t target[8];
	uint32_t block_target[8];

	int height;
	char *txs;
	char *workid;

	char *job_id;
	size_t xnonce2_len;
	unsigned char *xnonce2;
	/* A Stratum work item may only be submitted on the authenticated
	 * connection generation that created it.  Zero denotes non-Stratum or
	 * otherwise unbound work. */
	uint64_t connection_generation;
	uint64_t job_epoch;

	int dev_board;   /* originating board index, or -1 (CPU/unknown) */
	int dev_fpga;    /* originating FPGA index within the board */

	/* Proxima (txid-blake2b) stratum dialect: the message is prefix || xnonce1 || xnonce2 and
	 * the share carries the full 32-byte hash.  proxi_prefix is owned (work_clone_checked.h). */
	unsigned char *proxi_prefix;
	size_t proxi_prefix_len;
	unsigned char xnonce1[16];
	size_t xnonce1_len;
	double proxi_ttl;            /* seconds the pool keeps the job valid */
	struct timeval proxi_t0;     /* receipt time */
	int proxi_k;                 /* required trailing zero bits (-1 unknown) */
	uint32_t proxi_slot;
	bool proxi_clean;
	unsigned char proxi_hash[32];

	/* NOID (parano1d-stratum-v1): fixed-size job data, copied with the work.  proxi_ttl/proxi_t0
	 * carry the pool's expires_in_seconds; xnonce1 holds the 8-byte nonce prefix. */
	unsigned char noid_fields[256];       /* 16 PoW fields, field 10 = {0 x 8, nonce prefix} */
	unsigned char noid_share_target[32];  /* little-endian 256-bit */
	unsigned char noid_block_target[32];
	unsigned char noid_nonce[16];         /* solution: the full field 10 */
	char noid_domain[129];                /* work_domain_id, at most NOID_DOMAIN_MAX characters */
};
#define WORK_HAS_PROXI_PREFIX 1

struct thr_info {
	int id;
	pthread_t pth;
	pthread_attr_t attr;
	struct thread_q	*q;
	struct cpu_info cpu;
	struct fpga_info *fpga;
	int vu9p_card;   /* index into g_vu9p_cards for vu9p_miner_thread; unused otherwise */
//	struct work work;
};

struct stratum_job {
	char *job_id;
	unsigned char prevhash[32];
	size_t coinbase_size;
	unsigned char *coinbase;
	size_t xnonce2_offset;
	size_t xnonce2_size;
	size_t merkle_count;
	unsigned char **merkle;
	unsigned char version[4];
	unsigned char nbits[4];
	unsigned char ntime[4];
	bool clean;
	double diff;
	uint64_t connection_generation;
	uint64_t job_epoch;

	/* Proxima dialect */
	unsigned char *proxi_prefix;
	size_t proxi_prefix_len;
	uint32_t proxi_slot;
	double proxi_ttl;
	struct timeval proxi_t0;
	int proxi_k;

	/* NOID dialect */
	unsigned char noid_fields[256];
	unsigned char noid_share_target[32];
	unsigned char noid_block_target[32];
	char noid_domain[129];                /* work_domain_id, at most NOID_DOMAIN_MAX characters */
	uint64_t noid_height;
	bool noid_paused;            /* mining.pause: no work until the next mining.notify */
};

struct stratum_ctx {
	char *url;

	CURL *curl;
	char *curl_url;
	char curl_err_str[CURL_ERROR_SIZE];
	curl_socket_t sock;
	size_t sockbuf_size;
	size_t sockbuf_used;
	char *sockbuf;
	pthread_mutex_t sock_lock;
	struct stratum_transport_state transport;

	double next_diff;
	int proxi_k_next;            /* Proxima: k from the last mining.set_difficulty, -1 none */

	char *session_id;
	size_t xnonce1_size;
	unsigned char *xnonce1;
	size_t xnonce2_size;
	struct stratum_job job;
	struct work work;
	pthread_mutex_t work_lock;
	uint64_t job_epoch_counter;
	uint64_t minimum_valid_job_epoch;

	uint32_t bloc_height;
};

enum stratum_method_result {
	STRATUM_METHOD_FATAL = -1,
	STRATUM_METHOD_UNHANDLED = 0,
	STRATUM_METHOD_HANDLED = 1
};

bool stratum_socket_full(struct stratum_ctx *sctx, int timeout);
bool stratum_send_line(struct stratum_ctx *sctx, const char *s,
	uint64_t connection_generation, uint64_t job_epoch);
char *stratum_recv_line(struct stratum_ctx *sctx,
	uint64_t *received_generation);
bool stratum_connect(struct stratum_ctx *sctx, const char *url);
void stratum_disconnect(struct stratum_ctx *sctx);
bool stratum_is_authenticated(struct stratum_ctx *sctx);
bool stratum_is_work_current(struct stratum_ctx *sctx,
	uint64_t connection_generation);
bool stratum_is_share_current(struct stratum_ctx *sctx,
	uint64_t connection_generation, uint64_t job_epoch);
void stratum_request_reconnect(struct stratum_ctx *sctx,
	uint64_t connection_generation);
bool stratum_subscribe(struct stratum_ctx *sctx);
bool stratum_authorize(struct stratum_ctx *sctx, const char *user, const char *pass);
/* Set from the algorithm table in main(): how the pool talks (enum stratum_dialect). */
extern int stratum_dialect;
/* User agent sent in mining.subscribe (some pools gate on it); default USER_AGENT. */
extern const char *stratum_user_agent;
/* Proxima: request proxima.aligned-tail.v1 with mining.configure before subscribe (--proxima-aligned-tail).
 * Jobs are still classified by their bytes; the acknowledgement only means the pool may send that layout. */
extern int stratum_proxima_aligned_tail;

enum stratum_method_result stratum_handle_method(struct stratum_ctx *sctx,
	const char *s);

/* rpc 2.0 (xmr) */
extern bool jsonrpc_2;
extern bool aes_ni_supported;
extern char rpc2_id[64];
extern pthread_mutex_t rpc2_login_lock;
extern char *rpc2_blob;
extern size_t rpc2_bloblen;
extern uint32_t rpc2_target;
extern char *rpc2_job_id;

json_t *json_rpc2_call(CURL *curl, const char *url, const char *userpass, const char *rpc_req, int *curl_err, int flags);
bool rpc2_login(CURL *curl);
bool rpc2_login_decode(const json_t *val);
bool rpc2_id_copy(char *dst, size_t dst_size);
bool rpc2_workio_login(CURL *curl);
bool rpc2_stratum_job(struct stratum_ctx *sctx, json_t *params);
bool rpc2_job_decode(const json_t *job, struct work *work);

struct thread_q;

struct thread_q *tq_new(void);
void tq_free(struct thread_q *tq);
bool tq_push(struct thread_q *tq, void *data);
void *tq_pop(struct thread_q *tq, const struct timespec *abstime);
void tq_freeze(struct thread_q *tq);
void tq_thaw(struct thread_q *tq);

void parse_arg(int key, char *arg);
void parse_config(json_t *config, char *ref);
void proper_exit(int reason);

void applog_hash(void *hash);
void format_hashrate(double hashrate, char *output);
void print_hash_tests(void);

void groestlhash(void *output, const void *input);
void sha3256t_hash(void *output, const void *input);
int scanhash_sha3t(int thr_id, uint32_t *pdata, const uint32_t *ptarget, uint32_t max_nonce, uint64_t *hashes_done);
void blake3_hash_180(const void *input, void *output);
int scanhash_groestl(int thr_id, uint32_t *pdata, const uint32_t *ptarget, uint32_t max_nonce, uint64_t *hashes_done);

void myriadhash(void *output, const void *input);
int scanhash_myriad(int thr_id, uint32_t *pdata, const uint32_t *ptarget, uint32_t max_nonce, uint64_t *hashes_done);

void sha256(const unsigned char *message, unsigned int len, unsigned char *digest);
void sha256d(unsigned char *hash, const unsigned char *data, int len);

#endif /* __MINER_H__ */
