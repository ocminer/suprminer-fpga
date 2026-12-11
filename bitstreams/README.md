# Bitstreams

Apart from the bundled proof-of-concept images, bitstream files are not committed (see .gitignore). Default names per algorithm and platform
are listed in `algo_table.c`; any file can be used with `--bitstream <path>`.

| Platform | Algorithm | Default file | Notes |
|---|---|---|---|
| ztex | groestl / dmd-gr | ztex_groestl.bit | |
| ztex | myr-gr | ztex_myr_groestl.bit | |
| ztex | blakecoin / vcash | ztex_blake256_8.bit | |
| ztex | blake3 | blake3_dcr.bit | |
| ztex | odo | odo_dgb.bit | |
| ztex | sha3t | ztex_sha3.bit | variant ladder ztex_sha3_<MHz>.bit optional |
| ztex | proxima | ztex_proxima.bit | bundled proof of concept: XC6SLX150, 1 core, 100 MHz, 25 MH/s per FPGA (see README) |
| ztex | proxima | ztex_proxima_zt.bit | aligned-tail only, **needs `--proxima-aligned-tail`**: XC6SLX150, 2 cores, 80 MHz, build id 0x5B2E0300, 53 MH/s per FPGA (see README) |
| ztex | proxima | ztex_proxima_zt_1core.bit | aligned-tail only, **needs `--proxima-aligned-tail`**: XC6SLX150, 1 core, 100 MHz, build id 0x5B2E0200, 33 MH/s per FPGA |
| vu9p | proxima | vu9p_proxima.bit | bundled: XCVU9P, 15 cores, 487.5 MHz fixed, build id 0x50B2B087, about 7 GH/s per board at VCCINT 0.785 V; faster images on request (see README) |
| vu9p | sha3t | vu9p_sha3t.bit | not bundled |
| vu9p | noid | vu9p_noid.bit | bundled proof of concept: XCVU9P, 72 step units, build id 0x40ED0005, 106.7 MH/s at the 400 MHz default clock, about 120 MH/s tuned (see README) |

A VU9P bitstream must expose one JTAG-AXI master (hw_axi) with the register map its driver in
`platform/` expects; the build id register identifies the family (proxima: 0x50B2Bxxx at 0x220, noid: 0x40EDxxxx at 0x220).
