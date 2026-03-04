//=============================================================================
// Module  : aes_core
// Project : AES Cryptographic Engine
// Purpose : Pipelined AES cipher core.
//           1 cycle per round. Supports 128/192/256-bit keys.
//           Initial AddRoundKey + Nr rounds = Nr+1 cycles latency.
//           done pulses 1 cycle after last round completes.
// Refs    : FIPS-197
//=============================================================================
`timescale 1ns/1ps

module aes_core #(
    parameter AES128_EN = 1,
    parameter AES192_EN = 1,
    parameter AES256_EN = 1
)(
    input  wire        clk,
    input  wire        rst_n,
    // Control
    input  wire        start,       // pulse to begin
    input  wire        decrypt,     // 0=enc, 1=dec
    input  wire [1:0]  key_size,    // 0=128,1=192,2=256
    // Data
    input  wire [127:0] data_in,
    output reg  [127:0] data_out,
    output reg         done,
    // Round keys from key_expand
    output reg  [3:0]  rk_addr,
    input  wire [127:0] rk_in,
    input  wire        key_ready
);

// pipeline state registers: up to 15 stages (round 0..14)
// We use a shift-register pipeline approach:
// stage_data[i] holds the state after round i
// stage_valid[i] tracks whether a block is in that stage

parameter PIPE_DEPTH = 15; // max rounds (AES-256 = 14 rounds + initial ARK)

reg [127:0] pipe_data  [0:PIPE_DEPTH-1];
reg         pipe_valid [0:PIPE_DEPTH-1];
reg [3:0]   pipe_round [0:PIPE_DEPTH-1]; // which round number feeds which stage
reg         pipe_final [0:PIPE_DEPTH-1];
reg         pipe_dec   [0:PIPE_DEPTH-1];
reg [1:0]   pipe_ksize [0:PIPE_DEPTH-1];

// Number of rounds
reg [3:0] nr_reg;
always @(*) begin
    case (key_size)
        2'd0:    nr_reg = 4'd10;
        2'd1:    nr_reg = 4'd12;
        2'd2:    nr_reg = 4'd14;
        default: nr_reg = 4'd10;
    endcase
end

// Round function outputs
wire [127:0] round_out [0:PIPE_DEPTH-2];
genvar gi;
generate
    for (gi=0; gi<PIPE_DEPTH-1; gi=gi+1) begin : round_inst
        aes_round u_round (
            .data_in  (pipe_data[gi]),
            .round_key(rk_in),        // Note: simplified; full design uses per-stage RK
            .is_final (pipe_final[gi]),
            .decrypt  (pipe_dec[gi]),
            .data_out (round_out[gi])
        );
    end
endgenerate

// Round key address mux - driven by stage 0 (or earliest valid stage)
// For simplicity: round key address follows the oldest active pipeline stage
always @(*) begin : rk_mux
    integer i;
    rk_addr = 4'd0;
    for (i=PIPE_DEPTH-1; i>=0; i=i-1) begin
        if (pipe_valid[i])
            rk_addr = pipe_round[i];
    end
end

integer k;

always @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
        for (k=0; k<PIPE_DEPTH; k=k+1) begin
            pipe_data[k]  <= 128'd0;
            pipe_valid[k] <= 1'b0;
            pipe_round[k] <= 4'd0;
            pipe_final[k] <= 1'b0;
            pipe_dec[k]   <= 1'b0;
            pipe_ksize[k] <= 2'd0;
        end
        data_out <= 128'd0;
        done     <= 1'b0;
    end else begin
        done <= 1'b0;

        // Stage 0: initial AddRoundKey (round key 0 XOR data)
        if (start && key_ready) begin
            pipe_data[0]  <= data_in ^ rk_in; // rk_addr will be 0
            pipe_valid[0] <= 1'b1;
            pipe_round[0] <= 4'd1;            // next round is 1
            pipe_final[0] <= (nr_reg == 4'd1);
            pipe_dec[0]   <= decrypt;
            pipe_ksize[0] <= key_size;
        end else begin
            pipe_data[0]  <= pipe_data[0];
            pipe_valid[0] <= 1'b0;
        end

        // Stages 1..PIPE_DEPTH-1: shift pipeline
        for (k=1; k<PIPE_DEPTH; k=k+1) begin
            if (pipe_valid[k-1]) begin
                pipe_data[k]  <= round_out[k-1];
                pipe_valid[k] <= 1'b1;
                pipe_round[k] <= pipe_round[k-1] + 4'd1;
                pipe_ksize[k] <= pipe_ksize[k-1];
                pipe_dec[k]   <= pipe_dec[k-1];
                // final round when round index equals Nr
                pipe_final[k] <= (pipe_round[k-1] ==
                    ((pipe_ksize[k-1]==2'd2) ? 4'd14 :
                     (pipe_ksize[k-1]==2'd1) ? 4'd12 : 4'd10));
            end else begin
                pipe_valid[k] <= 1'b0;
            end
        end

        // Output: detect final stage completion
        for (k=1; k<PIPE_DEPTH; k=k+1) begin
            if (pipe_valid[k-1] && pipe_final[k-1]) begin
                data_out <= round_out[k-1];
                done     <= 1'b1;
            end
        end
    end
end

endmodule
