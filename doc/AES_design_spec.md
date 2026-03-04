# AES Cryptographic Engine — Design Specification & Test Plan

**Document Version:** 1.0  
**Date:** 2025-06-10  
**Status:** Draft for Review  
**Reference Standards:** NIST FIPS-197, SP800-38A/B/C/D/E  

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Terminology & Abbreviations](#2-terminology--abbreviations)
3. [Architecture Overview](#3-architecture-overview)
4. [Feature Specifications](#4-feature-specifications)
   - 4.1 AES Core (FIPS-197)
   - 4.2 Cipher Modes (SP800-38A)
   - 4.3 CMAC (SP800-38B)
   - 4.4 CCM (SP800-38C)
   - 4.5 GCM / GMAC (SP800-38D)
   - 4.6 XTS (SP800-38E)
   - 4.7 Key Management
   - 4.8 Context Switching
   - 4.9 Lockstep Mode
   - 4.10 AHB-Lite Slave Interface
   - 4.11 AHB-Lite DMA Master Interface
   - 4.12 Interrupt
   - 4.13 Clock, Reset & Low Power
   - 4.14 Side-Channel Protection
5. [Register Map](#5-register-map)
6. [Top-Level Port List](#6-top-level-port-list)
7. [Parameterization](#7-parameterization)
8. [Performance Model](#8-performance-model)
9. [Test Plan](#9-test-plan)
10. [Open Issues](#10-open-issues)

---

## 1. Introduction

This document describes the micro-architecture and verification plan for the **AES Cryptographic Engine IP** (hereinafter "AES Engine" or "the module"). The module provides hardware-accelerated AES encryption and decryption with multiple key sizes, a comprehensive set of NIST-standardized cipher modes, DMA capability, and security hardening features. It is intended for integration into SoC designs targeting 40 nm process at 250 MHz.

### 1.1 Scope

The AES Engine covers:
- Fully pipelined AES-128/192/256 encryption/decryption core
- Cipher modes: ECB, CBC, CFB, OFB, CTR, XTS, CCM, GCM/GMAC, CMAC
- AHB-Lite slave register interface (32-bit)
- AHB-Lite DMA master interface (32-bit, burst)
- On-the-fly key expansion
- Side-channel attack countermeasures (parameterized)
- Lockstep error detection
- Context save/restore

### 1.2 References

| Reference | Title |
|-----------|-------|
| NIST FIPS-197 | Advanced Encryption Standard |
| NIST SP800-38A | Recommendation for Block Cipher Modes of Operation |
| NIST SP800-38B | CMAC Mode |
| NIST SP800-38C | CCM Mode |
| NIST SP800-38D | GCM and GMAC |
| NIST SP800-38E | XTS-AES Mode |
| AMBA AHB-Lite Protocol Spec | ARM IHI0033 |

---

## 2. Terminology & Abbreviations

| Term | Definition |
|------|-----------|
| AES | Advanced Encryption Standard |
| ECB | Electronic Codebook |
| CBC | Cipher Block Chaining |
| CFB | Cipher Feedback |
| OFB | Output Feedback |
| CTR | Counter Mode |
| XTS | XEX-based Tweaked-codebook mode with ciphertext Stealing |
| CMAC | Cipher-based Message Authentication Code |
| CCM | Counter with CBC-MAC |
| GCM | Galois/Counter Mode |
| GMAC | Galois Message Authentication Code |
| IV | Initialization Vector |
| TAG | Authentication Tag |
| CTS | Ciphertext Stealing |
| KAT | Known Answer Test |
| MCT | Monte Carlo Test |
| SW KEY | Key loaded via register interface by software |
| HW KEY | Key loaded via dedicated hardware port (secure) |
| AHB | Advanced High-performance Bus |
| DMA | Direct Memory Access |
| LSM | Lockstep Mode |

---

## 3. Architecture Overview

```
 ┌─────────────────────────────────────────────────────────────────┐
 │                        AES Engine Top                           │
 │                                                                 │
 │  ┌──────────────┐   ┌─────────────────────────────────────┐    │
 │  │  AHB Slave   │   │           Control & Sequencer        │    │
 │  │  Register IF │──▶│  Mode FSM | Key Sched | IV/CTR Mgr  │    │
 │  └──────────────┘   └──────────────┬──────────────────────┘    │
 │                                    │                            │
 │  ┌──────────────┐   ┌──────────────▼──────────────────────┐    │
 │  │  HW Key Port │──▶│           AES Core                   │    │
 │  └──────────────┘   │  ┌────────┐  ┌────────┐             │    │
 │                      │  │ AES    │  │ AES    │  (Lockstep) │    │
 │                      │  │ Core 0 │  │ Core 1 │             │    │
 │                      │  └────────┘  └────────┘             │    │
 │                      │    Key Expansion (On-the-fly)        │    │
 │                      │    SCA Countermeasures (param.)      │    │
 │                      └──────────────┬──────────────────────┘    │
 │                                    │                            │
 │  ┌──────────────┐   ┌──────────────▼──────────────────────┐    │
 │  │  AHB Master  │◀──│      Mode Wrapper / GF Multiplier   │    │
 │  │  DMA IF      │   │  (GCM GHASH, CCM CBC-MAC, CMAC)     │    │
 │  └──────────────┘   └─────────────────────────────────────┘    │
 │                                                                 │
 │  ┌────────────────────────────────────────────────────────┐    │
 │  │    Context RAM  |  Interrupt Gen  |  Clock Gate Cells  │    │
 │  └────────────────────────────────────────────────────────┘    │
 └─────────────────────────────────────────────────────────────────┘
```

### 3.1 Data Path Width

- Internal data path: 128 bits (one AES block)
- AHB interfaces: 32-bit word bus

### 3.2 Pipeline Stages

- AES-128: 10 rounds, each round takes 1 cycle → 10 cycles/block (+ 1 key expansion latency)
- AES-192: 12 rounds → 12 cycles/block
- AES-256: 14 rounds → 14 cycles/block
- Key expansion runs in parallel (on-the-fly), adds 0 extra latency after first block

---

## 4. Feature Specifications

### 4.1 AES Core (FIPS-197)

#### 4.1.1 Description
The AES core implements the FIPS-197 SubBytes, ShiftRows, MixColumns, and AddRoundKey transformations. Both encryption and decryption are supported. The round function is fully unrolled to achieve 1 round per clock cycle.

#### 4.1.2 Requirements

| ID | Requirement |
|----|-------------|
| AES-CORE-01 | Shall implement AES-128 (10 rounds), AES-192 (12 rounds), AES-256 (14 rounds) |
| AES-CORE-02 | Shall support both encryption (Enc) and decryption (Dec) |
| AES-CORE-03 | Shall achieve 1 cycle per round throughput |
| AES-CORE-04 | Shall implement all SubBytes using S-box (can be composite field or LUT, parameterized) |
| AES-CORE-05 | Shall produce correct output per FIPS-197 Appendix B known-answer vectors |

#### 4.1.3 Key Sizes

| Mode | Key Bits | Nr (rounds) | Nk (key words) |
|------|----------|-------------|----------------|
| AES-128 | 128 | 10 | 4 |
| AES-192 | 192 | 12 | 6 |
| AES-256 | 256 | 14 | 8 |

### 4.2 Cipher Modes (SP800-38A)

All modes below operate on 128-bit AES blocks. CTS (ciphertext stealing) is supported for non-block-aligned data in CBC and ECB modes.

| Mode | Enc/Dec | IV | Parallelizable | CTS |
|------|---------|----|----------------|-----|
| ECB  | Both    | No  | Yes            | Yes |
| CBC  | Both    | Yes | Dec only       | Yes |
| CFB  | Both    | Yes | No             | No  |
| OFB  | Both    | Yes | No             | No  |
| CTR  | Both    | Yes | Yes            | No  |

#### 4.2.1 Requirements

| ID | Requirement |
|----|-------------|
| MODE-01 | ECB shall encrypt/decrypt each block independently |
| MODE-02 | CBC shall XOR plaintext with previous ciphertext block (IV for first block) |
| MODE-03 | CFB shall feed ciphertext back through AES for keystream generation |
| MODE-04 | OFB shall feed output back through AES for keystream generation |
| MODE-05 | CTR shall increment counter (big-endian, lower 32 bits) for each block |
| MODE-06 | CTS shall handle last two partial/full blocks per SP800-38A Appendix B |
| MODE-07 | IV shall be programmable via register interface |
| MODE-08 | All modes shall be independently enable/disable via parameter |

### 4.3 CMAC (SP800-38B)

#### 4.3.1 Description
CMAC generates a message authentication code using the AES block cipher. Subkey derivation (K1, K2) is performed automatically from the encryption key.

#### 4.3.2 Requirements

| ID | Requirement |
|----|-------------|
| CMAC-01 | Shall derive K1 and K2 subkeys from AES key per SP800-38B Section 6.1 |
| CMAC-02 | Shall support variable-length messages (including zero-length) |
| CMAC-03 | Shall produce 128-bit MAC tag |
| CMAC-04 | Shall support all three key sizes |

### 4.4 CCM (SP800-38C)

#### 4.4.1 Description
CCM combines CTR mode for confidentiality with CBC-MAC for authentication. Supports variable nonce length (7–13 bytes) and tag length (4, 6, 8, 10, 12, 14, 16 bytes).

#### 4.4.2 Requirements

| ID | Requirement |
|----|-------------|
| CCM-01 | Shall implement two-pass: CBC-MAC for tag then CTR for encryption |
| CCM-02 | Shall support nonce length q: 7 to 13 bytes |
| CCM-03 | Shall support tag length t: 4, 6, 8, 10, 12, 14, 16 bytes |
| CCM-04 | Shall support additional authenticated data (AAD) |
| CCM-05 | Shall verify tag on decryption and report failure via status register |

### 4.5 GCM / GMAC (SP800-38D)

#### 4.5.1 Description
GCM provides authenticated encryption using CTR mode plus GHASH (Galois field multiplication over GF(2^128)). GMAC is GCM without plaintext encryption.

#### 4.5.2 Requirements

| ID | Requirement |
|----|-------------|
| GCM-01 | Shall implement GHASH using GF(2^128) multiplier with irreducible polynomial x^128+x^7+x^2+x+1 |
| GCM-02 | Shall support 96-bit IV (standard) and arbitrary IV length (processed through GHASH) |
| GCM-03 | Shall support AAD |
| GCM-04 | Shall generate 128-bit authentication tag |
| GCM-05 | Shall support GMAC (encryption disabled, only authentication) |
| GCM-06 | Shall verify tag on decryption and report failure |

### 4.6 XTS (SP800-38E)

#### 4.6.1 Description
XTS uses two independent AES keys (key1 for data, key2 for tweak). Designed for disk sector encryption. Total key size is doubled (256-bit for AES-128-XTS, 512-bit for AES-256-XTS).

#### 4.6.2 Requirements

| ID | Requirement |
|----|-------------|
| XTS-01 | Shall use two AES keys: Key1 (data) and Key2 (tweak) |
| XTS-02 | Shall compute tweak: T = AES_K2(tweak_value) then multiply by alpha (GF(2^128)) per block |
| XTS-03 | Shall support CTS for partial last sector block |
| XTS-04 | Shall support sector size of 512B to 4096B (configurable) |

### 4.7 Key Management

#### 4.7.1 Software Key Mode
The AES key is written by software to the KEY registers via the AHB slave interface.

#### 4.7.2 Hardware Key Mode
The AES key is supplied via dedicated hardware input ports (e.g., from a key manager or OTP). Software cannot read the key. HW key port is separate from register interface.

#### 4.7.3 On-the-Fly Key Expansion
Key schedule (round key generation) runs in parallel with the first block encryption/decryption. All subsequent blocks use the pre-expanded round keys stored in internal round key registers.

#### 4.7.4 Requirements

| ID | Requirement |
|----|-------------|
| KEY-01 | Shall support 128/192/256-bit keys |
| KEY-02 | Shall support SW key mode (written via AHB registers) |
| KEY-03 | Shall support HW key mode (dedicated input port, not readable by SW) |
| KEY-04 | Key mode selection shall be controlled by a register bit |
| KEY-05 | On-the-fly key expansion shall complete within first block latency |
| KEY-06 | In HW key mode, KEY registers shall be read-as-zero |
| KEY-07 | XTS mode shall accept double-width key (Key1 + Key2) |

### 4.8 Context Switching

The AES Engine supports saving and restoring the cipher state (IV/counter, partial block, mode, key) to allow preemption of an in-progress operation and resumption later.

| ID | Requirement |
|----|-------------|
| CTX-01 | Shall provide context save registers for: current IV/CTR, partial block buffer, mode config, key |
| CTX-02 | SW shall initiate context save/restore via CTRL register |
| CTX-03 | Context save shall complete within a bounded number of cycles (≤ 16) |
| CTX-04 | Context restore shall restore engine to identical operational state |

### 4.9 Lockstep Mode

Two identical AES core instances (Core 0 and Core 1) process the same inputs simultaneously. Their outputs are compared every cycle. A mismatch triggers a lockstep error interrupt and sets an error status bit.

| ID | Requirement |
|----|-------------|
| LSM-01 | Lockstep mode shall be enabled/disabled by a register bit (LOCKSTEP_EN) |
| LSM-02 | Both cores shall receive identical inputs |
| LSM-03 | Output mismatch shall assert lockstep_error interrupt within 1 cycle |
| LSM-04 | When lockstep is disabled, only Core 0 is active (Core 1 clock-gated) |
| LSM-05 | Lockstep error shall be a sticky status bit, cleared by SW write-1-to-clear |

### 4.10 AHB-Lite Slave Interface

The AHB-Lite slave provides register-level access for configuration, key loading, data input/output, and status polling.

| ID | Requirement |
|----|-------------|
| AHB-SLV-01 | Shall implement AHB-Lite protocol (no split/retry) |
| AHB-SLV-02 | Data bus width: 32 bits |
| AHB-SLV-03 | Shall support single transfer (HTRANS=NONSEQ) |
| AHB-SLV-04 | Shall insert HREADY=0 wait states when needed (register write takes 1 cycle) |
| AHB-SLV-05 | Shall support block process: SW writes 4×32b DIN, polls DONE, reads 4×32b DOUT |
| AHB-SLV-06 | Address map shall be 4KB aligned |

### 4.11 AHB-Lite DMA Master Interface

The DMA master fetches plaintext/ciphertext from memory and writes results back automatically, reducing CPU intervention.

| ID | Requirement |
|----|-------------|
| AHB-MST-01 | Shall implement AHB-Lite master protocol |
| AHB-MST-02 | Data bus width: 32 bits |
| AHB-MST-03 | Shall support INCR4, INCR8, INCR16 burst types |
| AHB-MST-04 | Shall support configurable burst length |
| AHB-MST-05 | DMA source and destination addresses shall be programmable via registers |
| AHB-MST-06 | DMA transfer length (in blocks) shall be programmable |
| AHB-MST-07 | DMA shall assert done interrupt on transfer completion |
| AHB-MST-08 | DMA master interface shall be parameterizable (can be excluded at synthesis) |
| AHB-MST-09 | Shall support block process mode for DMA |

### 4.12 Interrupt

| Interrupt | Source | Type |
|-----------|--------|------|
| aes_done_irq | AES block/DMA operation complete | Level, cleared by SW |
| lockstep_err_irq | Core 0 vs Core 1 output mismatch | Level, sticky |

| ID | Requirement |
|----|-------------|
| IRQ-01 | aes_done_irq shall assert when current encrypt/decrypt operation completes |
| IRQ-02 | lockstep_err_irq shall assert on lockstep mismatch |
| IRQ-03 | Each interrupt shall have an enable bit (mask) in INTR_EN register |
| IRQ-04 | Each interrupt shall have a status bit in INTR_STATUS register, W1C |

### 4.13 Clock, Reset & Low Power

| ID | Requirement |
|----|-------------|
| CLK-01 | Single clock domain: clk |
| CLK-02 | Reset: asynchronous assert, synchronous deassert (async reset, sync release) |
| CLK-03 | All flip-flops shall have asynchronous reset |
| CLK-04 | Clock gating shall be applied to: AES Core 1 (when lockstep disabled), DMA master (when DMA disabled), round key storage (when not processing) |
| CLK-05 | Clock gating shall use integrated clock gate (ICG) cells |
| CLK-06 | Target frequency: 250 MHz at 40 nm process corner TT/25°C |

### 4.14 Side-Channel Protection

| ID | Requirement |
|----|-------------|
| SCA-01 | S-box implementation shall be selectable: LUT or composite-field (via parameter `SCA_PROT`) |
| SCA-02 | When SCA_PROT=1, random masking shall be applied to S-box inputs/outputs |
| SCA-03 | Masking requires external TRNG input (trng_data, trng_valid) |
| SCA-04 | SCA protection logic shall be fully removable at synthesis when SCA_PROT=0 |
| SCA-05 | Shall support first-order DPA masking countermeasure |

---

## 5. Register Map

Base address: configurable (parameter). Register width: 32 bits. All reserved bits read as 0, writes ignored.

| Offset | Name | R/W | Description |
|--------|------|-----|-------------|
| 0x000 | CTRL | R/W | Control register |
| 0x004 | STATUS | RO | Status register |
| 0x008 | MODE | R/W | Cipher mode and key size |
| 0x00C | INTR_EN | R/W | Interrupt enable |
| 0x010 | INTR_STATUS | R/W1C | Interrupt status |
| 0x014 | IV_0 | R/W | IV word 0 (bits 31:0) |
| 0x018 | IV_1 | R/W | IV word 1 (bits 63:32) |
| 0x01C | IV_2 | R/W | IV word 2 (bits 95:64) |
| 0x020 | IV_3 | R/W | IV word 3 (bits 127:96) |
| 0x024 | KEY_0 | W | Key word 0 (bits 31:0) |
| 0x028 | KEY_1 | W | Key word 1 |
| 0x02C | KEY_2 | W | Key word 2 |
| 0x030 | KEY_3 | W | Key word 3 |
| 0x034 | KEY_4 | W | Key word 4 (192/256 only) |
| 0x038 | KEY_5 | W | Key word 5 (192/256 only) |
| 0x03C | KEY_6 | W | Key word 6 (256 only) |
| 0x040 | KEY_7 | W | Key word 7 (256 only) |
| 0x044 | DIN_0 | W | Data input word 0 |
| 0x048 | DIN_1 | W | Data input word 1 |
| 0x04C | DIN_2 | W | Data input word 2 |
| 0x050 | DIN_3 | W | Data input word 3 (triggers operation) |
| 0x054 | DOUT_0 | RO | Data output word 0 |
| 0x058 | DOUT_1 | RO | Data output word 1 |
| 0x05C | DOUT_2 | RO | Data output word 2 |
| 0x060 | DOUT_3 | RO | Data output word 3 |
| 0x064 | DMA_SRC | R/W | DMA source address |
| 0x068 | DMA_DST | R/W | DMA destination address |
| 0x06C | DMA_LEN | R/W | DMA transfer length (in 128-bit blocks) |
| 0x070 | DMA_CTRL | R/W | DMA control (enable, burst size) |
| 0x074 | TAG_0 | RO | Auth tag word 0 (GCM/CCM/CMAC) |
| 0x078 | TAG_1 | RO | Auth tag word 1 |
| 0x07C | TAG_2 | RO | Auth tag word 2 |
| 0x080 | TAG_3 | RO | Auth tag word 3 |
| 0x084 | CTX_CTRL | R/W | Context save/restore control |
| 0x088 | LOCKSTEP | R/W | Lockstep enable and status |

### 5.1 CTRL Register (0x000)

| Bit | Name | Description |
|-----|------|-------------|
| 0 | ENC_DEC | 0=Encrypt, 1=Decrypt |
| 1 | START | Write 1 to start SW-mode operation |
| 2 | SWRST | Software reset (self-clearing) |
| 3 | KEY_MODE | 0=SW key, 1=HW key |
| 4 | CTS_EN | Enable ciphertext stealing |
| 7:5 | RSVD | Reserved |

### 5.2 STATUS Register (0x004)

| Bit | Name | Description |
|-----|------|-------------|
| 0 | BUSY | 1=Engine busy |
| 1 | DONE | 1=Operation complete (cleared on new start) |
| 2 | TAG_OK | 1=Auth tag verified OK (GCM/CCM/CMAC dec) |
| 3 | TAG_FAIL | 1=Auth tag mismatch on decryption |
| 4 | LSM_ERR | Lockstep error (W1C) |

### 5.3 MODE Register (0x008)

| Bit | Name | Description |
|-----|------|-------------|
| 2:0 | KEY_SIZE | 0=AES-128, 1=AES-192, 2=AES-256 |
| 6:3 | CIPHER_MODE | 0=ECB,1=CBC,2=CFB,3=OFB,4=CTR,5=XTS,6=CMAC,7=CCM,8=GCM,9=GMAC |
| 8:7 | RSVD | Reserved |

---

## 6. Top-Level Port List

```
module aes_engine #(
  parameter SBOX_IMPL    = "LUT",   // "LUT" or "COMPOSITE"
  parameter SCA_PROT     = 0,       // 1=enable masking
  parameter DMA_EN       = 1,       // 1=include DMA master
  parameter LOCKSTEP_EN  = 1,       // 1=include lockstep core
  parameter AES128_EN    = 1,
  parameter AES192_EN    = 1,
  parameter AES256_EN    = 1,
  parameter ECB_EN       = 1,
  parameter CBC_EN       = 1,
  parameter CFB_EN       = 1,
  parameter OFB_EN       = 1,
  parameter CTR_EN       = 1,
  parameter XTS_EN       = 1,
  parameter CMAC_EN      = 1,
  parameter CCM_EN       = 1,
  parameter GCM_EN       = 1
) (
  // Clock & Reset
  input  wire        clk,
  input  wire        rst_n,          // async assert, sync deassert

  // AHB-Lite Slave
  input  wire [31:0] haddr_s,
  input  wire [1:0]  htrans_s,
  input  wire        hwrite_s,
  input  wire [2:0]  hsize_s,
  input  wire [2:0]  hburst_s,
  input  wire [31:0] hwdata_s,
  output wire [31:0] hrdata_s,
  output wire        hready_s,
  output wire [1:0]  hresp_s,

  // AHB-Lite DMA Master
  output wire [31:0] haddr_m,
  output wire [1:0]  htrans_m,
  output wire        hwrite_m,
  output wire [2:0]  hsize_m,
  output wire [2:0]  hburst_m,
  output wire [31:0] hwdata_m,
  input  wire [31:0] hrdata_m,
  input  wire        hready_m,
  input  wire [1:0]  hresp_m,

  // Hardware Key Input
  input  wire [255:0] hw_key,
  input  wire         hw_key_valid,

  // TRNG (for SCA masking)
  input  wire [127:0] trng_data,
  input  wire         trng_valid,

  // Interrupts
  output wire        aes_done_irq,
  output wire        lockstep_err_irq
);
```

---

## 7. Parameterization

All major features are compile-time parameters:

| Parameter | Default | Description |
|-----------|---------|-------------|
| SCA_PROT | 0 | Side-channel masking (0=off, 1=on) |
| SBOX_IMPL | "LUT" | S-box: "LUT" or "COMPOSITE" |
| DMA_EN | 1 | Include DMA master |
| LOCKSTEP_EN | 1 | Include lockstep core |
| AES128_EN | 1 | Include AES-128 |
| AES192_EN | 1 | Include AES-192 |
| AES256_EN | 1 | Include AES-256 |
| ECB_EN | 1 | Include ECB mode |
| CBC_EN | 1 | Include CBC mode |
| CFB_EN | 1 | Include CFB mode |
| OFB_EN | 1 | Include OFB mode |
| CTR_EN | 1 | Include CTR mode |
| XTS_EN | 1 | Include XTS mode |
| CMAC_EN | 1 | Include CMAC |
| CCM_EN | 1 | Include CCM |
| GCM_EN | 1 | Include GCM/GMAC |

When a feature is disabled (parameter=0), its logic shall be completely removed via `generate` blocks, reducing area.

---

## 8. Performance Model

| Key Size | Rounds | Encrypt Latency | Decrypt Latency | Throughput @250MHz |
|----------|--------|-----------------|-----------------|---------------------|
| AES-128 | 10 | 11 cycles | 11 cycles | 2.86 Gbps |
| AES-192 | 12 | 13 cycles | 13 cycles | 2.40 Gbps |
| AES-256 | 14 | 15 cycles | 15 cycles | 2.08 Gbps |

Notes:
- Latency includes 1 cycle pipeline fill + Nr round cycles
- Back-to-back block throughput: 1 block per Nr cycles
- Key expansion overlaps with first block: 0 extra latency after key load

---

## 9. Test Plan

### 9.1 Test Strategy

Verification uses iverilog/vvp simulation with self-checking testbenches. Coverage targets: **100% line, branch, and functional coverage**.

### 9.2 Test Case Structure

Each test case is an independent folder under `verification/tests/`:

```
verification/tests/
├── tc_001_aes128_ecb_enc/
├── tc_002_aes128_ecb_dec/
├── tc_003_aes192_ecb_enc/
├── tc_004_aes256_ecb_enc/
├── tc_005_aes128_cbc_enc/
├── tc_006_aes128_cbc_dec/
├── tc_007_aes128_cfb_enc/
├── tc_008_aes128_ofb_enc/
├── tc_009_aes128_ctr_enc/
├── tc_010_aes128_cmac/
├── tc_011_aes128_ccm_enc/
├── tc_012_aes128_gcm_enc/
├── tc_013_aes128_gmac/
├── tc_014_aes128_xts_enc/
├── tc_015_aes128_cbc_cts/
├── tc_016_sw_key_load/
├── tc_017_hw_key_mode/
├── tc_018_context_switch/
├── tc_019_lockstep_normal/
├── tc_020_lockstep_error/
├── tc_021_dma_basic/
├── tc_022_dma_burst/
├── tc_023_interrupt/
├── tc_024_aes256_gcm_enc/
├── tc_025_reset_test/
└── tc_026_clock_gate/
```

### 9.3 Test Case Descriptions

| TC | Name | Description | Pass Criteria | NIST Vector |
|----|------|-------------|---------------|-------------|
| TC-001 | AES-128 ECB Encrypt | Encrypt FIPS-197 App B plaintext | Output matches known ciphertext | FIPS-197 App B |
| TC-002 | AES-128 ECB Decrypt | Decrypt TC-001 ciphertext | Recovered plaintext matches | FIPS-197 App B |
| TC-003 | AES-192 ECB Encrypt | AES-192 key encrypt | Output matches NIST KAT | SP800-38A |
| TC-004 | AES-256 ECB Encrypt | AES-256 key encrypt | Output matches NIST KAT | SP800-38A |
| TC-005 | AES-128 CBC Encrypt | CBC with known IV | Matches SP800-38A F.2.1 | SP800-38A F.2.1 |
| TC-006 | AES-128 CBC Decrypt | Decrypt TC-005 output | Recovered plaintext matches | SP800-38A F.2.2 |
| TC-007 | AES-128 CFB Encrypt | CFB-128 encrypt | Matches SP800-38A F.3.13 | SP800-38A F.3 |
| TC-008 | AES-128 OFB Encrypt | OFB encrypt | Matches SP800-38A F.4.1 | SP800-38A F.4 |
| TC-009 | AES-128 CTR Encrypt | CTR encrypt | Matches SP800-38A F.5.1 | SP800-38A F.5 |
| TC-010 | CMAC-AES-128 | Generate MAC for known message | Matches SP800-38B Appendix D | SP800-38B App D |
| TC-011 | CCM Encrypt | CCM with known nonce/AAD | Tag and ciphertext match SP800-38C | SP800-38C App C |
| TC-012 | GCM Encrypt | GCM with 96-bit IV | Tag and ciphertext match SP800-38D | SP800-38D App B |
| TC-013 | GMAC | Auth only (no plaintext) | Tag matches SP800-38D | SP800-38D App B |
| TC-014 | XTS Encrypt | Sector encrypt | Matches SP800-38E vector | SP800-38E App B |
| TC-015 | CBC-CTS | Non-block-aligned CBC | Correct CTS output | SP800-38A App B |
| TC-016 | SW Key Load | Write key via registers | Engine accepts key, encrypts correctly | — |
| TC-017 | HW Key Mode | Apply key on hw_key port | Correct encryption, KEY regs read 0 | — |
| TC-018 | Context Switch | Save/restore mid-stream | Resumed operation matches uninterrupted | — |
| TC-019 | Lockstep Normal | Lockstep enabled, no error | No lockstep_err_irq, correct output | — |
| TC-020 | Lockstep Error | Inject fault in Core 1 | lockstep_err_irq asserts within 1 cycle | — |
| TC-021 | DMA Basic | DMA single block | Correct data in memory, done IRQ | — |
| TC-022 | DMA Burst | DMA INCR4 burst, 8 blocks | All blocks correct, no AHB error | — |
| TC-023 | Interrupt | Enable/disable IRQ masks | IRQ asserts/deasserts correctly | — |
| TC-024 | AES-256 GCM | GCM with AES-256 key | Matches NIST test vector | SP800-38D |
| TC-025 | Reset Test | Assert rst_n mid-operation | Engine returns to idle, no corruption | — |
| TC-026 | Clock Gate | Disable lockstep, check power | Core 1 clock not toggling | — |

### 9.4 Coverage Plan

| Coverage Type | Target | Method |
|---------------|--------|--------|
| Line coverage | 100% | iverilog + coverage scripts |
| Branch coverage | 100% | All if/else, case branches exercised |
| Mode coverage | 100% | All cipher modes tested |
| Key size coverage | 100% | 128, 192, 256 each exercised |
| Enc/Dec coverage | 100% | Both directions per mode |
| IRQ coverage | 100% | Both IRQs asserted and cleared |
| Reset coverage | 100% | Async reset during operation |

### 9.5 Regression

All test cases run via `verification/flow/run_sim.sh`. A PASS/FAIL summary is generated. Any test failure blocks sign-off.

---

## 10. Open Issues

| ID | Issue | Owner | Status |
|----|-------|-------|--------|
| OI-01 | GF multiplier latency for GCM GHASH: single-cycle or pipelined? | Design | Open |
| OI-02 | CCM: dual-pass vs interleaved CBC-MAC + CTR implementation | Design | Open |
| OI-03 | Context RAM: flip-flops or SRAM? (depth = 1 context for now) | Design | Open |
| OI-04 | TRNG interface: synchronous or async FIFO required? | Integration | Open |
| OI-05 | DMA: support scatter-gather? (not in feature list, assume no) | PM | Open |
