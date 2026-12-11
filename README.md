# suprminer-fpga

FPGA miner host software for ZTEX USB-FPGA 1.15y boards and BCU1525 VU9P cards.
The repository includes two BC3 (triple SHA3-256) proof-of-concept releases:

- [ZTEX 10-core / 90-MHz bitstream and RTL](proof_of_concept/README.md).
- [VU9P single-core / 300-MHz bitstream and reference RTL](proof_of_concept/vu9p/README.md).

ZTEX uses USB. VU9P uses an explicitly selected, loopback-only JTAG-AXI bridge.
A ZTEX Proxima (txid-blake2b) proof-of-concept bitstream is bundled; see
"Proxima on ZTEX 1.15y" below. Faster aligned-tail-only ZTEX images (up to 53 MH/s per FPGA) are bundled as well; they need `--proxima-aligned-tail`. Faster images for other platforms are available on request.
The host also contains Groestl, Myriad-Groestl, Blake256-8, BLAKE3,
txid-blake2b (Proxima) and Poseidon2b (NOID) algorithm support. A VU9P NOID
proof-of-concept bitstream is bundled (see "NOID (Parano1d, Poseidon2b) proof of
concept"); images for the other algorithms are not included.

One program, several board families and bitstreams: the board family is picked
with `--fpga`, the bitstream with `--bitstream`, the algorithm with `-a`. The
table in `algo_table.c` says which algorithm has a bitstream and a driver for
which platform; serials, ports and tool paths are command-line options, never
constants. See [Board platforms and bitstreams](#board-platforms-and-bitstreams).

## Build and test

On a Debian-family Linux system:

```sh
sudo apt-get install build-essential cmake pkg-config libusb-1.0-0-dev \
  libcurl4-openssl-dev libncurses-dev python3
bash tools/build-host.sh /absolute/path/to/new-build-directory
```

Choose a new writable build directory outside the checkout. The helper compiles
the host and runs its regression tests without accessing hardware. The executable
is `bin/suprminer-fpga` under that build directory. Compile for the host CPU and
operating system on which it will run.

Use the relevant proof-of-concept guide for FPGA setup. Pool addresses, worker
names, passwords, device selections and local paths must be supplied by the
operator. Never copy a command without replacing its placeholders.

## General options

```text
-a, --algo ALGORITHM   Hash algorithm (BC3 uses sha3t)
-o, --url URL          Pool endpoint
-u, --user WORKER      Pool worker
-p, --pass PASSWORD    Pool password
--ztex                ZTEX USB backend
--vu9p ENDPOINTS       VU9P JTAG-AXI bridge backend (BS1 proof of concept)
--fpga PLATFORM        Register-bridge backend: ztex or vu9p
--bitstream FILE       Bitstream instead of the algorithm's default
--vu9p-mode MODE       bridge (default, vivado_lab bridge per board) or direct (FTDI cable driven by the miner)
--device LIST          VU9P boards: SERIAL[:port] per mode, or explicit ftdi:SERIAL, host:port, jtag:SERIAL[:port]
--program              VU9P: load the bitstream over JTAG before mining
--vu9p-voltage V       VU9P: core voltage (VCCINT) set through NextJTAG before programming, default 0.720, 0 = unchanged
--nextjtag PATH        NextJTAG executable (default: nextjtag in PATH); --nextjtag-license FILE sets NEXTJTAG_LICENSE
--selftest             Run the algorithm's known-answer test and exit
--api-bind 0          Disable the optional miner API
--tui                 Interactive device table (ZTEX, VU9P) and miner log
--help                Full command-line help
```

Do not combine the ZTEX and VU9P backends in one process. Use adequate cooling,
a suitable power supply and a single controller for each selected device.
Experimental features and reference RTL are not a long-term stability guarantee.
The optional image-frequency catalog is unbound; automatic frequency selection
is not enabled by this release.

## Board platforms and bitstreams

`--fpga vu9p` drives any VU9P bitstream that exposes one JTAG-AXI master
through the algorithm-agnostic register bridge `platform/vu9p_bridge.tcl`
(Vivado Lab Edition, free). A driver per bitstream family gives the registers
their meaning:

| Algorithm (`-a`) | Platform | Default bitstream | Driver |
|---|---|---|---|
| groestl, myr-gr, blakecoin, vcash, blake3, odo | ztex | see `bitstreams/README.md` | ZTEX USB backend |
| sha3t | ztex | `ztex_sha3.bit` | ZTEX USB backend |
| sha3t | vu9p | `vu9p_sha3t.bit` (not bundled) | `platform/vu9p_sha3t.c` (BS1 register map; the `--vu9p` backend remains for the published proof of concept) |
| proxima | ztex | `ztex_proxima.bit` (bundled proof of concept, 100 MHz) | `platform/ztex_proxima.c` |
| proxima | vu9p | `vu9p_proxima.bit` (bundled: 15 cores, 487.5 MHz, about 7 GH/s per board; faster images on request) | `platform/vu9p_proxima.c` |
| noid | vu9p | `vu9p_noid.bit` (bundled proof of concept, 72 step units) | `platform/vu9p_noid.c` |

Device specs are given on the command line only: `host:port` connects to a
bridge somebody already started, `jtag:SERIAL[:port]` makes the miner start one
`vivado_lab` bridge for that board (port 13400 + index by default). `--program`
loads the bitstream first; `--selftest` runs the algorithm's known-answer test
on every device and exits. Tool paths: `--vivado-lab`, `--hw-server`
(default 127.0.0.1:3121), `--tcl-dir`, `--log-dir`.

**Faster bitstreams are available.** The bundled VU9P images for Proxima and NOID are free entry-level
images, not the fastest ones that exist. Faster images for both are available on request: see the FPGA
section of the pool's Start Mining page, https://proxi.suprnova.cc/StartMining.html#fpga.

### VU9P modes: bridge or direct

`--vu9p-mode bridge` (default) talks to each board through a `vivado_lab`
JTAG-AXI bridge the miner starts for it; Vivado's `hw_server` keeps the cables,
so other tools (temperature guardians, programming scripts) keep working.
`--vu9p-mode direct` drives the FTDI cable itself. A bare serial in `--device`
follows the mode (`--device 214302895021A,21430289504CA`); explicit `jtag:`,
`ftdi:` and `host:port` entries override it.

### Direct mode (no Vivado at run time)

With `--vu9p-mode direct` (or `--device ftdi:SERIAL`) the miner drives the board's FTDI JTAG cable itself
(`platform/ftdi_mpsse.c`, libusb only) and talks to a BSCANE2 register bus in
the bitstream (`platform/vu9p_jtag.c`); `--program` loads the bitstream over
the same cable. No Vivado, hw_server, bridge process or helper script is
involved. The bitstream must contain the USER1 register bus (the b2b images
built with `JTAG_NATIVE=1`); the `jtag:SERIAL` / `host:port` specs keep working
for bitstreams that carry the Xilinx JTAG-to-AXI core. The cable must not be
held by another program (stop Vivado's `hw_server` first). `--tck-khz` sets the
JTAG clock (default 15000). Qualified on a BCU-1525 (XCVU9P): programming a
64 MB image takes about 40 s at 15 MHz, the built-in Proxima test passes, and a
mainnet run accepted 48 of 48 shares at the full core rate with 0 hardware
errors. The XCVU9P exposes an 18-bit instruction register (6 bits per SLR); the
driver addresses the configuration master field and finds the register bus on
whichever SLR holds it.

```sh
./suprminer-fpga -a proxima --fpga vu9p --device ftdi:SERIALA --bitstream /path/to/proxima.bit --program --selftest
```

### Core voltage (VCCINT)

When it programs a VU9P board (`--program`, `--program-only`), the miner first sets the core voltage
through [NextJTAG](https://github.com/NextDesignSolutions/NextJtag) and the board BMC
(BCU-1525 and similar): `--vu9p-voltage 0.720` is the default, `0` leaves the voltage alone.
Both regulator phases must read back within 5 mV, otherwise the miner stops before programming.
0.720 V is AMD's low-voltage operating point (VCCINT 0.698-0.742 V); check that your image
meets timing there.

The board keeps the setpoint until it is power cycled, so the miner writes it once per boot and
records that in `$XDG_RUNTIME_DIR/suprminer-fpga/` (or `/run/user/<uid>/suprminer-fpga/`). NextJTAG's
BMC setup may load a helper image, which is why the voltage is set right before the bitstream.

NextJTAG needs the board's cable to itself. In bridge mode a running Xilinx `hw_server` holds every
cable, so set the voltage in direct mode with `hw_server` stopped, then start mining in bridge mode:

```sh
./suprminer-fpga -a proxima --fpga vu9p --vu9p-mode direct --device SERIALA --bitstream proxima.bit --program-only --vu9p-voltage 0.720
```

Without NextJTAG, or with the cable held by another program, the default is skipped with a warning;
an explicit `--vu9p-voltage` stops instead.

### Run-time core clock and autotune (tunable images)

Images built with a tunable core clock (FEATURES register bit 1) expose their MMCM through two registers, so the
miner can change the core frequency without a new bitstream, in steps of a few MHz:

```sh
--vu9p-clock-table FILE   # MMCM register values per frequency step (generated for the image's clocking)
--vu9p-clock MHZ          # run at this frequency (nearest table step at or below)
--vu9p-autotune           # at start: two clean self-tests per step upwards, then run --vu9p-tune-margin
                          # steps (default 1) below the highest clean one; while mining, 2 hardware errors
                          # within 10 minutes lower the clock one step
--vu9p-clock-max MHZ      # autotune ceiling
```

Table lines are `<core_khz> <mult_x1000> <bandwidth> <n> <addr>:<mask>:<value> ...` (hex, mask = bits kept).
Before changing anything the miner reads the MMCM back and requires an exact match with a table line, so a table
that does not belong to the loaded image is never applied; on a mismatch it logs the read-back next to the
nominal table line. `<n>` must equal the number of register entries (a line with more is rejected). Table generators:
for a fractional CLKFBOUT_MULT_F, Vivado takes the lock and filter settings of the rounded multiplier. Images without the feature ignore these options.

### Proxima (txid-blake2b)

The Proxima pool protocol is a stratum dialect: `mining.notify` carries the
transaction prefix and a ttl, a share is `[worker, job_id, extranonce2, hash]`,
the difficulty is `2^k`. The FPGA enumerates the 48-bit extranonce2 itself; the
host computes the per-job BLAKE2b constants, verifies every reported hit with
its own BLAKE2b before submitting, and counts a mismatch as a hardware error.
The miner never submits before the pool has sent a difficulty.

```sh
# program one board and run the built-in test (29 known-answer vectors plus a search check)
./suprminer-fpga -a proxima --fpga vu9p --device jtag:SERIAL --bitstream /path/to/proxima.bit \
    --program --selftest

# mine; the pool login comes from a JSON file {"user": ..., "token": ..., "stratum": "..."}
./suprminer-fpga -a proxima --fpga vu9p --device jtag:SERIAL \
    --account my-account.json --worker rig1 --user-agent ProxiChorizo/2.0.0-fpga \
    -o stratum+tcp://POOL:PORT

# or without an account file: worker name (or ADDRESS.worker) as user, the pool token as password
./suprminer-fpga -a proxima --fpga vu9p --device jtag:SERIAL \
    -u rig1 -p YOUR_TOKEN --user-agent ProxiChorizo/2.0.0-fpga \
    -o stratum+tcp://POOL:PORT

# several boards in one instance, comma separated (each board searches its own extranonce2
# range: gid = board index * 16 + core for images with up to 16 cores, so up to 16 boards);
# a running bridge by host:port
./suprminer-fpga -a proxima --fpga vu9p --device jtag:SERIAL0,jtag:SERIAL1,127.0.0.1:13402 ...
```

The bundled VU9P image `bitstreams/vu9p_proxima.bit` (build id `0x50B2B087`, XCVU9P-2L, SHA-256
`48e3ee1914ed9f42c5e5411988ca902a35eb6c00b82af84c2ea42a99bcb0e7e7`) has 15 BLAKE2b cores at a fixed
487.5 MHz: **about 7 GH/s per board**. It was qualified at a core voltage of **0.785 V** (see "Core voltage
(VCCINT)"); if the self-test fails, the voltage is the first thing to check. It works in bridge and in direct mode and mines
ordinary and aligned-tail jobs. Faster images (about 10 GH/s per board) are available on request.

#### Mining on the pool (proxi.suprnova.cc)

The login is the same as for a GPU miner. There is no registration and no token: the user is your PROX
address, a dot and a worker name (`YOUR_ADDRESS.rig1`), the password is `x`, and the pool opens the account on
the first connection. The address is your wallet's holder ID (64 hex characters, the `a/` in front is optional)
or your SafeTrade PROX deposit address. A token from an earlier registration still works as the password.
Use the plain stratum port 3355 (suprminer-fpga does not speak SSL); servers and regions are listed on
https://proxi.suprnova.cc/StartMining.html.

```sh
# VU9P / BCU1525, bundled image, direct mode (SERIALA = cable serial plus channel letter A):
# program and self-test, then mine
./suprminer-fpga -a proxima --fpga vu9p --vu9p-mode direct --device SERIALA \
    --bitstream bitstreams/vu9p_proxima.bit --program --selftest --vu9p-voltage 0
./suprminer-fpga -a proxima --fpga vu9p --vu9p-mode direct --device SERIALA \
    -u YOUR_ADDRESS.rig1 -p x --user-agent ProxiChorizo/2.0.0-fpga --proxima-aligned-tail --tmax 75 \
    -o stratum+tcp://proxi.suprnova.cc:3355

# ZTEX USB-FPGA 1.15y, bundled image: program and self-test every FPGA, then mine
./suprminer-fpga -a proxima --fpga ztex --program --selftest
./suprminer-fpga -a proxima --fpga ztex -u YOUR_ADDRESS.rig1 -p x \
    -o stratum+tcp://proxi.suprnova.cc:3355
```

Do not mine before the self-test has passed. `hw_errors` in the status lines must stay at 0.

`--kmin` limits the hit rate the board reports (default 2^27 per hit), `--tmax`
is the thermal stop (default 85 C, resume 5 C lower). The miner prints the
measured counter rate, verified hits and hardware errors every 30 seconds.
#### Aligned-tail jobs (proxima.aligned-tail.v1)

With `--proxima-aligned-tail` the miner asks the pool for `proxima.aligned-tail.v1` jobs (`mining.configure` before
`mining.subscribe`). In that layout the prefix length is 120 modulo 128 and the last 120 prefix bytes are zero, so the
final BLAKE2b block holds only the 8-byte nonce. Jobs are classified from their bytes, never from the pool's answer;
a pool that closes the connection on `mining.configure` is retried with the plain handshake. Images that report
FEATURES bit 2 contain aligned-tail-only cores: they mine these jobs only and skip any other layout (start them with
`--proxima-aligned-tail`). The self-test then runs the 8 aligned-tail vectors only.

### Proxima on ZTEX 1.15y (Spartan-6) boards

`bitstreams/ztex_proxima.bit` is a **proof of concept** for the ZTEX USB-FPGA 1.15y (4 x XC6SLX150-3): one
quarter-rate BLAKE2b-256 search core per FPGA at 100 MHz, 25 MH/s per FPGA (0.1 GH/s per quad board). It uses the
same FX2 USB protocol as the other ZTEX images (job frame via vendor request 0x80, 16-byte hit/status records via
0x81); `platform/ztex_proxima.c` is its driver and plugs into the same algorithm-driver interface as the VU9P
drivers, so stratum handling, share verification and statistics are shared.

```sh
# program all FPGAs of all attached boards, run the known-answer self-test on each, exit
./suprminer-fpga -a proxima --fpga ztex --program --selftest

# mine on every attached board (restrict with --device SERIAL1,SERIAL2 and/or FPGA_ONLY=0123)
./suprminer-fpga -a proxima --fpga ztex --account my-account.json --worker rig1 \
    --user-agent ProxiChorizo/2.0.1-fpga -o stratum+tcp://POOL:PORT
```

The host paces the FX2 control-endpoint traffic of each board to one transaction per millisecond; without that the
FX2 occasionally answers a readback with a short packet after the FPGA has already popped the record, and the
hit is lost. Every reported hit is re-hashed on the host before it is submitted. The 100 MHz image is the ceiling
of this particular quarter-rate core on the LX150 (102 and 104 MHz failed timing; denser cores do not route).

#### Faster ZTEX images: aligned-tail only (`--proxima-aligned-tail` required)

Two faster images mine **only** `proxima.aligned-tail.v1` jobs. The host sends the BLAKE2b state that enters the first
nonce-dependent step (`proxi_job_zt_state`), so the core skips the all-zero tail words and the constant part of round 0.

| File | Build id | Cores x clock | Rate per FPGA | Per quad board |
|---|---|---|---|---|
| `bitstreams/ztex_proxima_zt.bit` | `0x5B2E0300` | 2 x 80 MHz | 53 MH/s | about 212 MH/s |
| `bitstreams/ztex_proxima_zt_1core.bit` | `0x5B2E0200` | 1 x 100 MHz | 33 MH/s | about 132 MH/s |
| `bitstreams/ztex_proxima.bit` (above, all job layouts) | | 1 x 100 MHz | 25 MH/s | about 100 MH/s |

**You must start the miner with `--proxima-aligned-tail`** when one of these images is loaded. Without the flag the
pool sends ordinary jobs, the board skips them and idles (the driver prints a warning). Use the pool port that serves
aligned-tail jobs (proxi.suprnova.cc does). Self-test first, then mine:

```
./suprminer-fpga -a proxima --fpga ztex --bitstream ztex_proxima_zt.bit --program --selftest
./suprminer-fpga -a proxima --fpga ztex --bitstream ztex_proxima_zt.bit --program --proxima-aligned-tail \
    --account my-account.json --worker rig1 --user-agent ProxiChorizo/2.0.1-fpga -o stratum+tcp://proxi.suprnova.cc:3355
```

The self-test checks the 8 aligned-tail vectors only; it must report PASS on every FPGA and `hw_errors` must stay at 0.
`--program` is needed whenever the boards hold a different image (for example when switching from `ztex_proxima.bit`).
The dual-core image draws more power than the single-core ones; if a board fails the self-test or produces hardware
errors with it, use `ztex_proxima_zt_1core.bit`. Both were tested on 25 quad boards (100 FPGAs) without hardware errors.

Faster bitstreams for other platforms (VU9P/BCU-1525 and others) are available on request. Contact the repository owner.

### NOID (Parano1d, Poseidon2b) proof of concept

NOID's proof of work hashes 16 GF(2^128) field elements with the Poseidon2b sponge (Poseidon2 over
GF(2^128), x^7 S-box, 8 full and 58 partial rounds); field 10 is the 128-bit nonce. `algo/noid.c` is a
reference in the coin's tower basis, checked by `noid_test` against the reference permutation and sponge
vectors and against real mainnet blocks. Only fields 10 to 15 depend on the nonce, so the host computes
the state after the first five permutations once per job and the FPGA runs the last three per nonce.

The bundled VU9P proof-of-concept image `bitstreams/vu9p_noid.bit` (build id `0x40ED0005`, XCVU9P-2L,
SHA-256 `e8d05f4aef9a0f3973ab52be2ce75445430ba9e887c887fc64b2248765e7a13a`) has 6 search rings with
72 pipelined step units in total (one x^7 S-box each; the rings differ in length). A nonce needs 270
unit steps, so the rate is 72 / 270 x f: **106.7 MH/s at the 400 MHz default clock**. On the one
BCU1525 card it was tested on (VCCINT 0.785 V) autotune settled at 458 MHz, **about 122 MH/s**
by the clock, with no hardware errors, and the pool accepted all 93 shares of a 20-minute run. That
is a single short test on one card: other cards, voltages and cooling will tune differently, so run the
self-test first and let `--vu9p-autotune` find the clock. It uses the same JTAG-AXI bridge,
direct mode and tunable-clock registers as the Proxima images (`--vu9p-clock-table`, `--vu9p-clock`,
`--vu9p-autotune`).

The pool protocol is `parano1d-stratum-v1` (newline-delimited JSON-RPC): `mining.subscribe` returns a
session namespace (the high 8 bytes of field 10), `mining.authorize` takes `o1<address>.<worker>`,
`mining.notify` carries one object with the 16 fields, the per-job share target and a work domain id
(there is no `mining.set_difficulty`), a share is `[job_id, nonce, work_domain_id]` with the full
16-byte field 10, and `mining.pause` idles the miner until the next job. The FPGA enumerates the low
40 bits of field 10 (ring r starts at counter r x 2^32); the host sets bits 40 to 63 (restart
sequence and board index) and restarts each ring before its 2^32 counters run out. Every hit is
recomputed on the host before it is submitted; a mismatch counts as a hardware error.

```sh
# program card 0 and run the built-in test: CPU known answers, the FPGA re-finding three real
# mainnet block nonces (target 2^250, every hit and the ring-0 window checked against the host),
# and a 2^240 batch on all rings with the measured rate
./suprminer-fpga -a noid --fpga vu9p --device jtag:SERIAL --bitstream bitstreams/vu9p_noid.bit \
    --program --selftest

# mine (the address is the payout address; the worker name is free)
./suprminer-fpga -a noid --fpga vu9p --device jtag:SERIAL \
    -o stratum+tcp://noid.suprnova.cc:3337 -u o1YOURADDRESS.worker -p x
```

The 30-second status line shows the counter rate, verified hits, submitted shares, hardware errors and
the image's drop counter (hits lost because the hit FIFO was full). `--tmax` is the thermal stop as for
Proxima.

### SHA3-256t (BC3) through the register bridge

```sh
./suprminer-fpga -a sha3t --fpga vu9p --device jtag:SERIAL --bitstream /path/to/sha3t.bit --program \
    -o stratum+tcp://POOL:PORT -u WORKER -p x
```

The sha3t driver speaks the register map of the BS1 bitstream family. It has
not been qualified on hardware in this release; the published proof of concept
keeps using `--vu9p` and `proof_of_concept/vu9p/vu9p_bs1_bridge.tcl`.

### Adding a bitstream family

1. Pure hash code goes to `algo/`.
2. A VU9P driver implements `struct vu9p_algo_driver` (`platform/vu9p_driver.h`):
   open, start, stop, poll, hashes, work_expired, exhausted, selftest, status.
   The miner thread, the stratum handling and the statistics are shared.
3. One line in `algo_table.c` connects the algorithm name, the stratum dialect,
   the default bitstreams per platform and the driver.

## Run in a persistent terminal

The miner runs as an ordinary foreground program; no mining service is required.
To keep its terminal available after disconnecting, open a tmux shell:

```sh
tmux new-session -s fpgaminer
```

Run the complete miner command from the appropriate proof-of-concept guide
inside that shell. Press **Ctrl-B, then D** to detach while mining continues.
To return to its output:

```sh
tmux attach -t fpgaminer
```

Press **Ctrl-C** in the miner's terminal to stop the program, then rerun your
command when ready. For VU9P, confirm the bridge's successful owner STOP before
closing the bridge or reprogramming a card, as described in its guide. Detaching
tmux does not stop mining, and tmux does not restart a miner that exits.

Add `--tui` to show the device table above the live log; **Q** exits and
**PgUp/PgDn** scroll the device table. It requires a terminal; add
`--log-file <file>` to keep the log on disk as well. VU9P boards and ZTEX b2b
FPGAs get one row per device with image, cores, clock, GH/s, temperature,
VCCINT, hits, accepted and rejected shares, hardware errors, state and the
time since the last share. Site-specific launchers and dashboards are not
included in this repository.

For contributions and releases, follow the [public release boundary](PUBLICATION.md)
and audit the staged files and outgoing commit history before pushing.

## Source and license

Derived from cpuminer by Jeff Garzik, pooler and other contributors, with
third-party notices retained in the source. The miner is distributed under
GPLv2; individual bundled components retain their source-file license notices.
