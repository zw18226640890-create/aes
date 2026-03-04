//=============================================================================
// Module  : aes_dma_master
// Project : AES Cryptographic Engine
// Purpose : AHB-Lite DMA master — fetches source data and writes dest data
//           Supports INCR4/INCR8/INCR16 bursts, 32-bit bus
// Refs    : AMBA AHB-Lite IHI0033
//=============================================================================
`timescale 1ns/1ps

module aes_dma_master (
    input  wire        clk,
    input  wire        rst_n,

    // Control from register file
    input  wire        dma_start,    // level: start transfer
    input  wire [31:0] src_addr,
    input  wire [31:0] dst_addr,
    input  wire [31:0] block_len,    // number of 128-bit blocks
    input  wire [2:0]  burst_size,   // 0=SINGLE,1=INCR4,2=INCR8,3=INCR16

    // AHB-Lite Master
    output reg  [31:0] haddr,
    output reg  [1:0]  htrans,
    output reg         hwrite,
    output reg  [2:0]  hsize,
    output reg  [2:0]  hburst,
    output reg  [31:0] hwdata,
    input  wire [31:0] hrdata,
    input  wire        hready,
    input  wire [1:0]  hresp,

    // Interface to AES core (source data out)
    output reg  [127:0] dma_dout,    // 128-bit block to AES
    output reg          dma_dout_valid,
    input  wire [127:0] dma_din,     // 128-bit block from AES output
    input  wire         dma_din_valid,

    // Status
    output reg          dma_done,
    output reg          dma_busy,
    output reg          dma_err
);

localparam  ST_IDLE      = 3'd0,
            ST_RD_ADDR   = 3'd1,
            ST_RD_DATA   = 3'd2,
            ST_WAIT_AES  = 3'd3,
            ST_WR_ADDR   = 3'd4,
            ST_WR_DATA   = 3'd5,
            ST_DONE      = 3'd6;

reg [2:0]  state;
reg [31:0] rd_addr;
reg [31:0] wr_addr;
reg [31:0] blocks_rem;
reg [3:0]  word_cnt;    // word counter within a 128-bit block (0..3)
reg [127:0] rd_buf;     // collect 4 x 32-bit reads into 128-bit block
reg [127:0] wr_buf;     // 128-bit block to write
reg [3:0]  burst_words; // number of 32-bit words per burst

always @(*) begin
    case (burst_size)
        3'd1:    burst_words = 4'd4;   // INCR4
        3'd2:    burst_words = 4'd8;   // INCR8
        3'd3:    burst_words = 4'd16;  // INCR16
        default: burst_words = 4'd4;
    endcase
end

always @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
        state          <= ST_IDLE;
        haddr          <= 32'd0;
        htrans         <= 2'b00;
        hwrite         <= 1'b0;
        hsize          <= 3'b010; // 32-bit
        hburst         <= 3'b011; // INCR4
        hwdata         <= 32'd0;
        dma_dout       <= 128'd0;
        dma_dout_valid <= 1'b0;
        dma_done       <= 1'b0;
        dma_busy       <= 1'b0;
        dma_err        <= 1'b0;
        rd_addr        <= 32'd0;
        wr_addr        <= 32'd0;
        blocks_rem     <= 32'd0;
        word_cnt       <= 4'd0;
        rd_buf         <= 128'd0;
        wr_buf         <= 128'd0;
    end else begin
        dma_dout_valid <= 1'b0;
        dma_done       <= 1'b0;

        case (state)
        ST_IDLE: begin
            dma_busy <= 1'b0;
            if (dma_start && block_len != 32'd0) begin
                rd_addr    <= src_addr;
                wr_addr    <= dst_addr;
                blocks_rem <= block_len;
                word_cnt   <= 4'd0;
                dma_busy   <= 1'b1;
                dma_err    <= 1'b0;
                state      <= ST_RD_ADDR;
            end
        end

        ST_RD_ADDR: begin
            // Issue read address phase
            haddr  <= rd_addr;
            htrans <= 2'b10; // NONSEQ
            hwrite <= 1'b0;
            hsize  <= 3'b010;
            hburst <= (burst_size==3'd1) ? 3'b011 :
                      (burst_size==3'd2) ? 3'b101 :
                      (burst_size==3'd3) ? 3'b111 : 3'b011;
            if (hready) state <= ST_RD_DATA;
        end

        ST_RD_DATA: begin
            if (hready) begin
                if (hresp != 2'b00) begin
                    dma_err <= 1'b1;
                    state   <= ST_DONE;
                end else begin
                    // Collect 32-bit word into 128-bit buffer
                    case (word_cnt)
                        4'd0: rd_buf[127:96] <= hrdata;
                        4'd1: rd_buf[95:64]  <= hrdata;
                        4'd2: rd_buf[63:32]  <= hrdata;
                        4'd3: rd_buf[31:0]   <= hrdata;
                        default: ;
                    endcase

                    if (word_cnt == 4'd3) begin
                        // Full block collected
                        word_cnt       <= 4'd0;
                        dma_dout_valid <= 1'b1;
                        htrans         <= 2'b00; // IDLE
                        state          <= ST_WAIT_AES;
                        rd_addr        <= rd_addr + 32'd16;
                    end else begin
                        word_cnt <= word_cnt + 4'd1;
                        haddr    <= rd_addr + {28'd0, (word_cnt+4'd1), 2'b00};
                        htrans   <= 2'b11; // SEQ
                    end
                end
            end
        end

        ST_WAIT_AES: begin
            dma_dout <= rd_buf;
            if (dma_din_valid) begin
                wr_buf   <= dma_din;
                word_cnt <= 4'd0;
                state    <= ST_WR_ADDR;
            end
        end

        ST_WR_ADDR: begin
            haddr  <= wr_addr;
            htrans <= 2'b10;
            hwrite <= 1'b1;
            hsize  <= 3'b010;
            hburst <= 3'b011; // INCR4
            if (hready) state <= ST_WR_DATA;
        end

        ST_WR_DATA: begin
            if (hready) begin
                case (word_cnt)
                    4'd0: hwdata <= wr_buf[127:96];
                    4'd1: hwdata <= wr_buf[95:64];
                    4'd2: hwdata <= wr_buf[63:32];
                    4'd3: hwdata <= wr_buf[31:0];
                    default: hwdata <= 32'd0;
                endcase

                if (word_cnt == 4'd3) begin
                    word_cnt <= 4'd0;
                    wr_addr  <= wr_addr + 32'd16;
                    htrans   <= 2'b00;
                    blocks_rem <= blocks_rem - 32'd1;
                    if (blocks_rem == 32'd1)
                        state <= ST_DONE;
                    else
                        state <= ST_RD_ADDR;
                end else begin
                    word_cnt <= word_cnt + 4'd1;
                    haddr    <= wr_addr + {28'd0, (word_cnt+4'd1), 2'b00};
                    htrans   <= 2'b11;
                end
            end
        end

        ST_DONE: begin
            htrans   <= 2'b00;
            hwrite   <= 1'b0;
            dma_done <= 1'b1;
            dma_busy <= 1'b0;
            state    <= ST_IDLE;
        end

        default: state <= ST_IDLE;
        endcase
    end
end

endmodule
