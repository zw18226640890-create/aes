//=============================================================================
// Module  : aes_regfile
// Project : AES Cryptographic Engine
// Purpose : AHB-Lite slave register interface
//           32-bit bus, provides configuration, key, IV, data I/O, status
// Refs    : AMBA AHB-Lite Protocol IHI0033
//=============================================================================
`timescale 1ns/1ps

module aes_regfile (
    input  wire        clk,
    input  wire        rst_n,

    // AHB-Lite Slave
    input  wire [31:0] haddr,
    input  wire [1:0]  htrans,      // 2'b10=NONSEQ, 2'b00=IDLE
    input  wire        hwrite,
    input  wire [2:0]  hsize,
    input  wire [31:0] hwdata,
    output reg  [31:0] hrdata,
    output wire        hready,
    output wire [1:0]  hresp,

    // Register outputs to engine
    output reg         ctrl_enc_dec,
    output reg         ctrl_start,
    output reg         ctrl_swrst,
    output reg         ctrl_key_mode,   // 0=SW,1=HW
    output reg         ctrl_cts_en,
    output reg [1:0]   mode_key_size,
    output reg [3:0]   mode_cipher,
    output reg         intr_en_done,
    output reg         intr_en_lsm,
    output reg [127:0] reg_iv,
    output reg [255:0] reg_key,
    output reg [127:0] reg_din,
    output reg         din_wr_pulse,    // pulses when DIN_3 written

    // Register inputs from engine
    input  wire        status_busy,
    input  wire        status_done,
    input  wire        status_tag_ok,
    input  wire        status_tag_fail,
    input  wire        status_lsm_err,
    input  wire [127:0] reg_dout,
    input  wire [127:0] reg_tag,

    // DMA registers
    output reg [31:0]  dma_src,
    output reg [31:0]  dma_dst,
    output reg [31:0]  dma_len,
    output reg         dma_en,
    output reg [2:0]   dma_burst,

    // Lockstep
    output reg         lsm_en,

    // Interrupt status (W1C)
    input  wire        irq_done_set,
    input  wire        irq_lsm_set,
    output reg         irq_done_status,
    output reg         irq_lsm_status,

    // Context
    output reg         ctx_save,
    output reg         ctx_restore
);

assign hready = 1'b1;   // no wait states (single-cycle register access)
assign hresp  = 2'b00;  // OKAY

// AHB address phase register
reg [31:0] haddr_lat;
reg        hwrite_lat;
reg        htrans_lat;

always @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
        haddr_lat  <= 32'd0;
        hwrite_lat <= 1'b0;
        htrans_lat <= 1'b0;
    end else begin
        haddr_lat  <= haddr;
        hwrite_lat <= hwrite;
        htrans_lat <= (htrans == 2'b10) || (htrans == 2'b11);
    end
end

// Default register outputs after reset
always @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
        ctrl_enc_dec   <= 1'b0;
        ctrl_start     <= 1'b0;
        ctrl_swrst     <= 1'b0;
        ctrl_key_mode  <= 1'b0;
        ctrl_cts_en    <= 1'b0;
        mode_key_size  <= 2'd0;
        mode_cipher    <= 4'd0;
        intr_en_done   <= 1'b0;
        intr_en_lsm    <= 1'b0;
        reg_iv         <= 128'd0;
        reg_key        <= 256'd0;
        reg_din        <= 128'd0;
        din_wr_pulse   <= 1'b0;
        dma_src        <= 32'd0;
        dma_dst        <= 32'd0;
        dma_len        <= 32'd0;
        dma_en         <= 1'b0;
        dma_burst      <= 3'd2; // default INCR4
        lsm_en         <= 1'b0;
        irq_done_status<= 1'b0;
        irq_lsm_status <= 1'b0;
        ctx_save       <= 1'b0;
        ctx_restore    <= 1'b0;
        hrdata         <= 32'd0;
    end else begin
        ctrl_start   <= 1'b0;
        ctrl_swrst   <= 1'b0;
        din_wr_pulse <= 1'b0;
        ctx_save     <= 1'b0;
        ctx_restore  <= 1'b0;

        // IRQ set
        if (irq_done_set) irq_done_status <= 1'b1;
        if (irq_lsm_set)  irq_lsm_status  <= 1'b1;

        // Register write
        if (htrans_lat && hwrite_lat) begin
            case (haddr_lat[7:0])
                8'h00: begin // CTRL
                    ctrl_enc_dec  <= hwdata[0];
                    ctrl_start    <= hwdata[1];
                    ctrl_swrst    <= hwdata[2];
                    ctrl_key_mode <= hwdata[3];
                    ctrl_cts_en   <= hwdata[4];
                end
                8'h08: begin // MODE
                    mode_key_size <= hwdata[1:0];
                    mode_cipher   <= hwdata[5:2];
                end
                8'h0C: begin // INTR_EN
                    intr_en_done <= hwdata[0];
                    intr_en_lsm  <= hwdata[1];
                end
                8'h10: begin // INTR_STATUS W1C
                    if (hwdata[0]) irq_done_status <= 1'b0;
                    if (hwdata[1]) irq_lsm_status  <= 1'b0;
                end
                8'h14: reg_iv[31:0]    <= hwdata; // IV_0
                8'h18: reg_iv[63:32]   <= hwdata; // IV_1
                8'h1C: reg_iv[95:64]   <= hwdata; // IV_2
                8'h20: reg_iv[127:96]  <= hwdata; // IV_3
                8'h24: reg_key[255:224] <= hwdata; // KEY_0
                8'h28: reg_key[223:192] <= hwdata; // KEY_1
                8'h2C: reg_key[191:160] <= hwdata; // KEY_2
                8'h30: reg_key[159:128] <= hwdata; // KEY_3
                8'h34: reg_key[127:96]  <= hwdata; // KEY_4
                8'h38: reg_key[95:64]   <= hwdata; // KEY_5
                8'h3C: reg_key[63:32]   <= hwdata; // KEY_6
                8'h40: reg_key[31:0]    <= hwdata; // KEY_7
                8'h44: reg_din[31:0]    <= hwdata; // DIN_0
                8'h48: reg_din[63:32]   <= hwdata; // DIN_1
                8'h4C: reg_din[95:64]   <= hwdata; // DIN_2
                8'h50: begin // DIN_3 — trigger operation
                    reg_din[127:96] <= hwdata;
                    din_wr_pulse    <= 1'b1;
                end
                8'h64: dma_src   <= hwdata;  // DMA_SRC
                8'h68: dma_dst   <= hwdata;  // DMA_DST
                8'h6C: dma_len   <= hwdata;  // DMA_LEN
                8'h70: begin                 // DMA_CTRL
                    dma_en    <= hwdata[0];
                    dma_burst <= hwdata[3:1];
                end
                8'h84: begin // CTX_CTRL
                    ctx_save    <= hwdata[0];
                    ctx_restore <= hwdata[1];
                end
                8'h88: lsm_en <= hwdata[0]; // LOCKSTEP
                default: ;
            endcase
        end

        // Register read
        if (htrans_lat && !hwrite_lat) begin
            case (haddr_lat[7:0])
                8'h00: hrdata <= {27'd0, ctrl_cts_en, ctrl_key_mode, ctrl_swrst, ctrl_enc_dec, 1'b0};
                8'h04: hrdata <= {27'd0, status_lsm_err, status_tag_fail, status_tag_ok, status_done, status_busy};
                8'h08: hrdata <= {26'd0, mode_cipher, mode_key_size};
                8'h0C: hrdata <= {30'd0, intr_en_lsm, intr_en_done};
                8'h10: hrdata <= {30'd0, irq_lsm_status, irq_done_status};
                8'h14: hrdata <= reg_iv[31:0];
                8'h18: hrdata <= reg_iv[63:32];
                8'h1C: hrdata <= reg_iv[95:64];
                8'h20: hrdata <= reg_iv[127:96];
                // KEY registers read-as-zero in HW key mode
                8'h24: hrdata <= ctrl_key_mode ? 32'd0 : reg_key[255:224];
                8'h28: hrdata <= ctrl_key_mode ? 32'd0 : reg_key[223:192];
                8'h2C: hrdata <= ctrl_key_mode ? 32'd0 : reg_key[191:160];
                8'h30: hrdata <= ctrl_key_mode ? 32'd0 : reg_key[159:128];
                8'h34: hrdata <= ctrl_key_mode ? 32'd0 : reg_key[127:96];
                8'h38: hrdata <= ctrl_key_mode ? 32'd0 : reg_key[95:64];
                8'h3C: hrdata <= ctrl_key_mode ? 32'd0 : reg_key[63:32];
                8'h40: hrdata <= ctrl_key_mode ? 32'd0 : reg_key[31:0];
                8'h54: hrdata <= reg_dout[31:0];
                8'h58: hrdata <= reg_dout[63:32];
                8'h5C: hrdata <= reg_dout[95:64];
                8'h60: hrdata <= reg_dout[127:96];
                8'h64: hrdata <= dma_src;
                8'h68: hrdata <= dma_dst;
                8'h6C: hrdata <= dma_len;
                8'h70: hrdata <= {28'd0, dma_burst, dma_en};
                8'h74: hrdata <= reg_tag[31:0];
                8'h78: hrdata <= reg_tag[63:32];
                8'h7C: hrdata <= reg_tag[95:64];
                8'h80: hrdata <= reg_tag[127:96];
                8'h88: hrdata <= {31'd0, lsm_en};
                default: hrdata <= 32'd0;
            endcase
        end
    end
end

endmodule
