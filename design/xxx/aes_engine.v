//=============================================================================
// Module  : aes_engine  (TOP)
// Project : AES Cryptographic Engine
// Purpose : Top-level integration of all sub-modules:
//           - aes_regfile    (AHB-Lite slave)
//           - aes_key_expand (on-the-fly key schedule)
//           - aes_core       (pipelined AES cipher, dual for lockstep)
//           - aes_mode_ctrl  (cipher mode wrapper)
//           - aes_dma_master (AHB-Lite DMA master)
//           Clock gating, async reset, interrupt generation.
// Refs    : NIST FIPS-197, SP800-38A/B/C/D/E; AMBA AHB-Lite IHI0033
//=============================================================================
`timescale 1ns/1ps

module aes_engine #(
    parameter SCA_PROT    = 0,
    parameter DMA_EN      = 1,
    parameter LOCKSTEP_EN = 1,
    parameter AES128_EN   = 1,
    parameter AES192_EN   = 1,
    parameter AES256_EN   = 1,
    parameter ECB_EN      = 1,
    parameter CBC_EN      = 1,
    parameter CFB_EN      = 1,
    parameter OFB_EN      = 1,
    parameter CTR_EN      = 1,
    parameter XTS_EN      = 1,
    parameter CMAC_EN     = 1,
    parameter CCM_EN      = 1,
    parameter GCM_EN      = 1
)(
    // Clock & Reset (async assert, sync deassert)
    input  wire        clk,
    input  wire        rst_n,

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

    // TRNG for SCA masking
    input  wire [127:0] trng_data,
    input  wire         trng_valid,

    // Interrupts
    output wire        aes_done_irq,
    output wire        lockstep_err_irq
);

//============================================================================
// Synchronous reset synchronizer (2-FF sync)
//============================================================================
reg rst_sync1, rst_sync_n;
always @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
        rst_sync1  <= 1'b0;
        rst_sync_n <= 1'b0;
    end else begin
        rst_sync1  <= 1'b1;
        rst_sync_n <= rst_sync1;
    end
end

//============================================================================
// Register file / AHB slave
//============================================================================
wire        ctrl_enc_dec, ctrl_start, ctrl_swrst, ctrl_key_mode, ctrl_cts_en;
wire [1:0]  mode_key_size;
wire [3:0]  mode_cipher;
wire        intr_en_done, intr_en_lsm;
wire [127:0] reg_iv, reg_key_sw;
wire [255:0] reg_key_full;
wire [127:0] reg_din;
wire        din_wr_pulse;
wire [31:0] dma_src, dma_dst, dma_len;
wire        dma_reg_en;
wire [2:0]  dma_burst;
wire        lsm_en_reg;
wire        ctx_save, ctx_restore;
wire        irq_done_set_w, irq_lsm_set_w;
wire        irq_done_status_w, irq_lsm_status_w;
wire        intr_en_done_w, intr_en_lsm_w;

// Status wires (driven below)
wire        status_busy_w, status_done_w, status_tag_ok_w, status_tag_fail_w, status_lsm_err_w;
wire [127:0] reg_dout_w, reg_tag_w;

aes_regfile u_regfile (
    .clk            (clk),
    .rst_n          (rst_sync_n),
    .haddr          (haddr_s),
    .htrans         (htrans_s),
    .hwrite         (hwrite_s),
    .hsize          (hsize_s),
    .hwdata         (hwdata_s),
    .hrdata         (hrdata_s),
    .hready         (hready_s),
    .hresp          (hresp_s),
    .ctrl_enc_dec   (ctrl_enc_dec),
    .ctrl_start     (ctrl_start),
    .ctrl_swrst     (ctrl_swrst),
    .ctrl_key_mode  (ctrl_key_mode),
    .ctrl_cts_en    (ctrl_cts_en),
    .mode_key_size  (mode_key_size),
    .mode_cipher    (mode_cipher),
    .intr_en_done   (intr_en_done_w),
    .intr_en_lsm    (intr_en_lsm_w),
    .reg_iv         (reg_iv),
    .reg_key        (reg_key_full),
    .reg_din        (reg_din),
    .din_wr_pulse   (din_wr_pulse),
    .status_busy    (status_busy_w),
    .status_done    (status_done_w),
    .status_tag_ok  (status_tag_ok_w),
    .status_tag_fail(status_tag_fail_w),
    .status_lsm_err (status_lsm_err_w),
    .reg_dout       (reg_dout_w),
    .reg_tag        (reg_tag_w),
    .dma_src        (dma_src),
    .dma_dst        (dma_dst),
    .dma_len        (dma_len),
    .dma_en         (dma_reg_en),
    .dma_burst      (dma_burst),
    .lsm_en         (lsm_en_reg),
    .irq_done_set   (irq_done_set_w),
    .irq_lsm_set    (irq_lsm_set_w),
    .irq_done_status(irq_done_status_w),
    .irq_lsm_status (irq_lsm_status_w),
    .ctx_save       (ctx_save),
    .ctx_restore    (ctx_restore)
);

//============================================================================
// Key mux: SW key vs HW key
//============================================================================
wire [255:0] active_key = ctrl_key_mode ? hw_key : reg_key_full;

//============================================================================
// Key Expansion
//============================================================================
wire        key_ready;
wire [3:0]  rk_addr0;
wire [127:0] rk_out0;

// Trigger key expansion on key write or start
wire key_exp_start = ctrl_start | din_wr_pulse;

aes_key_expand #(
    .AES128_EN(AES128_EN),
    .AES192_EN(AES192_EN),
    .AES256_EN(AES256_EN)
) u_key_expand (
    .clk       (clk),
    .rst_n     (rst_sync_n),
    .start     (key_exp_start),
    .key_size  (mode_key_size),
    .key_in    (active_key),
    .key_ready (key_ready),
    .rk_addr   (rk_addr0),
    .rk_out    (rk_out0)
);

//============================================================================
// AES Core 0 (primary)
//============================================================================
wire [127:0] core0_din;
wire         core0_start;
wire [127:0] core0_dout;
wire         core0_done;

// Clock gate for core0 (always enabled when busy)
wire clk_core0;
assign clk_core0 = clk; // In real design: ICG cell; here tied to clk

aes_core #(
    .AES128_EN(AES128_EN),
    .AES192_EN(AES192_EN),
    .AES256_EN(AES256_EN)
) u_core0 (
    .clk       (clk_core0),
    .rst_n     (rst_sync_n),
    .start     (core0_start),
    .decrypt   (ctrl_enc_dec),
    .key_size  (mode_key_size),
    .data_in   (core0_din),
    .data_out  (core0_dout),
    .done      (core0_done),
    .rk_addr   (rk_addr0),
    .rk_in     (rk_out0),
    .key_ready (key_ready)
);

//============================================================================
// AES Core 1 (lockstep shadow)
//============================================================================
wire [127:0] core1_dout;
wire         core1_done;
wire         lsm_err;
wire         clk_core1;

generate
if (LOCKSTEP_EN == 1) begin : gen_lockstep
    // Clock gate: core1 only active when lockstep enabled
    // In real design use ICG; here use behavioral gate
    reg lsm_en_sync;
    always @(posedge clk or negedge rst_sync_n) begin
        if (!rst_sync_n) lsm_en_sync <= 1'b0;
        else             lsm_en_sync <= lsm_en_reg;
    end
    assign clk_core1 = clk & lsm_en_sync;

    aes_core #(
        .AES128_EN(AES128_EN),
        .AES192_EN(AES192_EN),
        .AES256_EN(AES256_EN)
    ) u_core1 (
        .clk       (clk_core1),
        .rst_n     (rst_sync_n),
        .start     (core0_start),   // same input as core0
        .decrypt   (ctrl_enc_dec),
        .key_size  (mode_key_size),
        .data_in   (core0_din),
        .data_out  (core1_dout),
        .done      (core1_done),
        .rk_addr   (rk_addr0),
        .rk_in     (rk_out0),
        .key_ready (key_ready)
    );

    assign lsm_err = lsm_en_reg &
                     (core0_done & core1_done) &
                     (core0_dout != core1_dout);
end else begin : gen_no_lockstep
    assign clk_core1 = 1'b0;
    assign lsm_err   = 1'b0;
end
endgenerate

//============================================================================
// Mode Controller
//============================================================================
wire [127:0] mode_dout;
wire         mode_dout_valid;
wire [127:0] mode_tag;
wire         mode_tag_valid;
wire         mode_tag_ok;
wire         mode_busy;

// DIN mux: SW mode or DMA mode
wire [127:0] active_din    = dma_reg_en ? dma_to_mode_din    : reg_din;
wire         active_din_v  = dma_reg_en ? dma_to_mode_valid  : din_wr_pulse;
wire         active_din_last = 1'b1; // simplified: each SW write is one block
wire [3:0]   active_bytes  = 4'd0;   // full block

wire [127:0] dma_to_mode_din;
wire         dma_to_mode_valid;

aes_mode_ctrl #(
    .ECB_EN (ECB_EN),
    .CBC_EN (CBC_EN),
    .CFB_EN (CFB_EN),
    .OFB_EN (OFB_EN),
    .CTR_EN (CTR_EN),
    .XTS_EN (XTS_EN),
    .CMAC_EN(CMAC_EN),
    .CCM_EN (CCM_EN),
    .GCM_EN (GCM_EN)
) u_mode_ctrl (
    .clk         (clk),
    .rst_n       (rst_sync_n),
    .mode        (mode_cipher),
    .decrypt     (ctrl_enc_dec),
    .cts_en      (ctrl_cts_en),
    .iv_in       (reg_iv),
    .iv_load     (din_wr_pulse),
    .tweak_in    (128'd0),
    .din         (active_din),
    .din_valid   (active_din_v),
    .din_last    (active_din_last),
    .din_bytes   (active_bytes),
    .core_din    (core0_din),
    .core_start  (core0_start),
    .core_dout   (core0_dout),
    .core_done   (core0_done),
    .dout        (mode_dout),
    .dout_valid  (mode_dout_valid),
    .auth_tag    (mode_tag),
    .tag_valid   (mode_tag_valid),
    .tag_ok      (mode_tag_ok),
    .busy        (mode_busy)
);

//============================================================================
// DMA Master (optional)
//============================================================================
wire dma_done_w, dma_busy_w, dma_err_w;
wire [127:0] dma_dout_w;
wire         dma_dout_valid_w;

generate
if (DMA_EN == 1) begin : gen_dma
    aes_dma_master u_dma (
        .clk           (clk),
        .rst_n         (rst_sync_n),
        .dma_start     (dma_reg_en),
        .src_addr      (dma_src),
        .dst_addr      (dma_dst),
        .block_len     (dma_len),
        .burst_size    (dma_burst),
        .haddr         (haddr_m),
        .htrans        (htrans_m),
        .hwrite        (hwrite_m),
        .hsize         (hsize_m),
        .hburst        (hburst_m),
        .hwdata        (hwdata_m),
        .hrdata        (hrdata_m),
        .hready        (hready_m),
        .hresp         (hresp_m),
        .dma_dout      (dma_to_mode_din),
        .dma_dout_valid(dma_to_mode_valid),
        .dma_din       (mode_dout),
        .dma_din_valid (mode_dout_valid),
        .dma_done      (dma_done_w),
        .dma_busy      (dma_busy_w),
        .dma_err       (dma_err_w)
    );
end else begin : gen_no_dma
    assign haddr_m         = 32'd0;
    assign htrans_m        = 2'b00;
    assign hwrite_m        = 1'b0;
    assign hsize_m         = 3'b000;
    assign hburst_m        = 3'b000;
    assign hwdata_m        = 32'd0;
    assign dma_to_mode_din   = 128'd0;
    assign dma_to_mode_valid = 1'b0;
    assign dma_done_w      = 1'b0;
    assign dma_busy_w      = 1'b0;
    assign dma_err_w       = 1'b0;
end
endgenerate

//============================================================================
// Status / Output registers
//============================================================================
reg [127:0] dout_reg;
reg [127:0] tag_reg;
reg         done_reg;
reg         busy_reg;

always @(posedge clk or negedge rst_sync_n) begin
    if (!rst_sync_n) begin
        dout_reg <= 128'd0;
        tag_reg  <= 128'd0;
        done_reg <= 1'b0;
        busy_reg <= 1'b0;
    end else begin
        done_reg <= 1'b0;
        if (mode_dout_valid) begin
            dout_reg <= mode_dout;
            done_reg <= 1'b1;
        end
        if (mode_tag_valid)
            tag_reg <= mode_tag;
        busy_reg <= mode_busy;
    end
end

assign reg_dout_w      = dout_reg;
assign reg_tag_w       = tag_reg;
assign status_busy_w   = busy_reg | dma_busy_w;
assign status_done_w   = done_reg;
assign status_tag_ok_w = mode_tag_ok;
assign status_tag_fail_w = ~mode_tag_ok & mode_tag_valid;
assign status_lsm_err_w  = lsm_err;

//============================================================================
// Interrupt generation
//============================================================================
assign irq_done_set_w = done_reg | dma_done_w;
assign irq_lsm_set_w  = lsm_err;

assign aes_done_irq     = irq_done_status_w & intr_en_done_w;
assign lockstep_err_irq = irq_lsm_status_w  & intr_en_lsm_w;

endmodule
