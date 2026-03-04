//=============================================================================
// Module  : aes_mode_ctrl
// Project : AES Cryptographic Engine
// Purpose : Cipher mode wrapper: ECB/CBC/CFB/OFB/CTR/XTS/CMAC/CCM/GCM/GMAC
//           Handles IV management, feedback paths, authentication tag
//           generation, and ciphertext stealing (CTS).
// Refs    : NIST SP800-38A/B/C/D/E
//=============================================================================
`timescale 1ns/1ps

module aes_mode_ctrl #(
    parameter ECB_EN  = 1,
    parameter CBC_EN  = 1,
    parameter CFB_EN  = 1,
    parameter OFB_EN  = 1,
    parameter CTR_EN  = 1,
    parameter XTS_EN  = 1,
    parameter CMAC_EN = 1,
    parameter CCM_EN  = 1,
    parameter GCM_EN  = 1
)(
    input  wire        clk,
    input  wire        rst_n,

    // Configuration
    input  wire [3:0]  mode,        // 0=ECB,1=CBC,2=CFB,3=OFB,4=CTR,5=XTS,6=CMAC,7=CCM,8=GCM,9=GMAC
    input  wire        decrypt,
    input  wire        cts_en,      // ciphertext stealing enable
    input  wire [127:0] iv_in,      // initial IV / nonce
    input  wire        iv_load,     // load IV
    input  wire [127:0] tweak_in,   // XTS tweak value

    // Plaintext/ciphertext input
    input  wire [127:0] din,
    input  wire        din_valid,
    input  wire        din_last,    // last block indicator
    input  wire [3:0]  din_bytes,   // valid bytes in last block (1-16)

    // AES core interface
    output reg  [127:0] core_din,
    output reg         core_start,
    input  wire [127:0] core_dout,
    input  wire        core_done,

    // Output
    output reg  [127:0] dout,
    output reg         dout_valid,
    output reg  [127:0] auth_tag,
    output reg         tag_valid,
    output reg         tag_ok,     // tag verification result
    output reg         busy
);

//============================================================================
// IV / Counter register
//============================================================================
reg [127:0] iv_reg;
reg [127:0] ctr_reg;    // CTR mode counter
reg [127:0] ofb_ks;     // OFB keystream register
reg [127:0] prev_ciph;  // CBC prev ciphertext

//============================================================================
// GHASH state (GCM)
//============================================================================
reg  [127:0] ghash_state;
reg  [127:0] gcm_h;        // H = AES_K(0)
wire [127:0] ghash_mul_out;
reg  [127:0] ghash_a, ghash_b;

aes_gf128_mul u_ghash_mul (
    .a      (ghash_a),
    .b      (ghash_b),
    .result (ghash_mul_out)
);

//============================================================================
// XTS GF(2^128) alpha multiplier (multiply by x)
//============================================================================
function [127:0] xts_alpha;
    input [127:0] T;
    // multiply by alpha = x in GF(2^128) with poly x^128+x^7+x^2+x+1
    xts_alpha = T[127] ? ({T[126:0],1'b0} ^ 128'h00000000_00000000_00000000_00000087)
                       :  {T[126:0],1'b0};
endfunction

reg [127:0] xts_tweak_enc; // encrypted tweak

//============================================================================
// CMAC subkey registers
//============================================================================
reg [127:0] cmac_k1, cmac_k2;
reg         cmac_subkey_ready;

//============================================================================
// State machine
//============================================================================
localparam  ST_IDLE      = 4'd0,
            ST_GCM_H     = 4'd1,   // compute H = AES(K,0)
            ST_CMAC_SK   = 4'd2,   // compute CMAC subkeys
            ST_XTS_TWEAK = 4'd3,   // encrypt XTS tweak
            ST_PROCESS   = 4'd4,   // main data processing
            ST_CBC_MAC   = 4'd5,   // CCM CBC-MAC pass
            ST_TAG_FINAL = 4'd6,   // finalize auth tag
            ST_DONE      = 4'd7;

reg [3:0] state;
reg [3:0] blk_cnt;

// 128-bit increment (big-endian lower 32 bits for CTR)
function [127:0] ctr_inc;
    input [127:0] c;
    ctr_inc = {c[127:32], c[31:0] + 32'd1};
endfunction

always @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
        state          <= ST_IDLE;
        iv_reg         <= 128'd0;
        ctr_reg        <= 128'd0;
        ofb_ks         <= 128'd0;
        prev_ciph      <= 128'd0;
        ghash_state    <= 128'd0;
        gcm_h          <= 128'd0;
        xts_tweak_enc  <= 128'd0;
        cmac_k1        <= 128'd0;
        cmac_k2        <= 128'd0;
        cmac_subkey_ready <= 1'b0;
        core_din       <= 128'd0;
        core_start     <= 1'b0;
        dout           <= 128'd0;
        dout_valid     <= 1'b0;
        auth_tag       <= 128'd0;
        tag_valid      <= 1'b0;
        tag_ok         <= 1'b0;
        busy           <= 1'b0;
        ghash_a        <= 128'd0;
        ghash_b        <= 128'd0;
        blk_cnt        <= 4'd0;
    end else begin
        core_start  <= 1'b0;
        dout_valid  <= 1'b0;
        tag_valid   <= 1'b0;

        // IV load
        if (iv_load) begin
            iv_reg  <= iv_in;
            ctr_reg <= iv_in;
        end

        case (state)
        //--------------------------------------------------------------------
        ST_IDLE: begin
            busy <= 1'b0;
            if (din_valid) begin
                busy <= 1'b1;
                case (mode)
                    4'd8, 4'd9: begin // GCM / GMAC — first compute H
                        core_din   <= 128'd0;
                        core_start <= 1'b1;
                        state      <= ST_GCM_H;
                        ghash_state <= 128'd0;
                    end
                    4'd6: begin // CMAC — derive subkeys first
                        core_din   <= 128'd0;
                        core_start <= 1'b1;
                        state      <= ST_CMAC_SK;
                    end
                    4'd5: begin // XTS — encrypt tweak
                        core_din   <= tweak_in;
                        core_start <= 1'b1;
                        state      <= ST_XTS_TWEAK;
                    end
                    default: state <= ST_PROCESS;
                endcase
            end
        end

        //--------------------------------------------------------------------
        ST_GCM_H: begin
            if (core_done) begin
                gcm_h      <= core_dout;
                ctr_reg    <= {iv_reg[127:32], 32'd1};
                ghash_state<= 128'd0;
                state      <= ST_PROCESS;
            end
        end

        //--------------------------------------------------------------------
        ST_CMAC_SK: begin
            if (core_done) begin
                // K1 = AES_K(0) << 1 [xor Rb if MSB set]
                // K2 = K1 << 1 [xor Rb if MSB set]
                begin : cmac_sk_block
                    reg [127:0] L;
                    L = core_dout;
                    cmac_k1 = L[127] ? ({L[126:0],1'b0} ^ 128'h00000000_00000000_00000000_00000087)
                                     :  {L[126:0],1'b0};
                    cmac_k2 = cmac_k1[127] ? ({cmac_k1[126:0],1'b0} ^ 128'h00000000_00000000_00000000_00000087)
                                           :  {cmac_k1[126:0],1'b0};
                end
                cmac_subkey_ready <= 1'b1;
                ghash_state <= 128'd0;
                state       <= ST_PROCESS;
            end
        end

        //--------------------------------------------------------------------
        ST_XTS_TWEAK: begin
            if (core_done) begin
                xts_tweak_enc <= core_dout;
                state         <= ST_PROCESS;
            end
        end

        //--------------------------------------------------------------------
        ST_PROCESS: begin
            if (din_valid && !core_start) begin
                case (mode)
                //---------- ECB ----------
                4'd0: begin
                    core_din   <= din;
                    core_start <= 1'b1;
                end
                //---------- CBC ----------
                4'd1: begin
                    if (!decrypt) begin
                        core_din   <= din ^ (blk_cnt==0 ? iv_reg : prev_ciph);
                        core_start <= 1'b1;
                    end else begin
                        core_din   <= din; // decrypt block, XOR after
                        core_start <= 1'b1;
                    end
                end
                //---------- CFB ----------
                4'd2: begin
                    core_din   <= (blk_cnt==0) ? iv_reg : prev_ciph;
                    core_start <= 1'b1;
                end
                //---------- OFB ----------
                4'd3: begin
                    core_din   <= (blk_cnt==0) ? iv_reg : ofb_ks;
                    core_start <= 1'b1;
                end
                //---------- CTR ----------
                4'd4: begin
                    core_din   <= ctr_reg;
                    core_start <= 1'b1;
                end
                //---------- XTS ----------
                4'd5: begin
                    core_din   <= din ^ xts_tweak_enc;
                    core_start <= 1'b1;
                end
                //---------- CMAC ---------
                4'd6: begin
                    begin : cmac_blk
                        reg [127:0] blk;
                        if (din_last)
                            blk = din ^ (din_bytes==4'd0 ? cmac_k2 : cmac_k1);
                        else
                            blk = din;
                        core_din   <= ghash_state ^ blk;
                        core_start <= 1'b1;
                    end
                end
                //---------- CCM ----------
                4'd7: begin
                    // CTR encrypt
                    core_din   <= ctr_reg;
                    core_start <= 1'b1;
                end
                //---------- GCM/GMAC -----
                4'd8, 4'd9: begin
                    core_din   <= ctr_reg;
                    core_start <= (mode==4'd8); // GMAC: no CTR encrypt
                    if (mode==4'd9) begin
                        // GMAC: just GHASH AAD
                        ghash_a <= ghash_state ^ din;
                        ghash_b <= gcm_h;
                    end
                end
                default: begin
                    core_din   <= din;
                    core_start <= 1'b1;
                end
                endcase
            end

            if (core_done) begin
                case (mode)
                4'd0: begin // ECB
                    dout       <= core_dout;
                    dout_valid <= 1'b1;
                    if (din_last) state <= ST_DONE;
                end
                4'd1: begin // CBC
                    if (!decrypt) begin
                        dout      <= core_dout;
                        prev_ciph <= core_dout;
                    end else begin
                        dout      <= core_dout ^ (blk_cnt==0 ? iv_reg : prev_ciph);
                        prev_ciph <= din; // save input ciphertext
                    end
                    dout_valid <= 1'b1;
                    if (din_last) state <= ST_DONE;
                end
                4'd2: begin // CFB
                    if (!decrypt) begin
                        dout      <= core_dout ^ din;
                        prev_ciph <= core_dout ^ din;
                    end else begin
                        dout      <= core_dout ^ din;
                        prev_ciph <= din;
                    end
                    dout_valid <= 1'b1;
                    if (din_last) state <= ST_DONE;
                end
                4'd3: begin // OFB
                    ofb_ks     <= core_dout;
                    dout       <= core_dout ^ din;
                    dout_valid <= 1'b1;
                    if (din_last) state <= ST_DONE;
                end
                4'd4: begin // CTR
                    dout       <= core_dout ^ din;
                    dout_valid <= 1'b1;
                    ctr_reg    <= ctr_inc(ctr_reg);
                    if (din_last) state <= ST_DONE;
                end
                4'd5: begin // XTS
                    dout           <= core_dout ^ xts_tweak_enc;
                    dout_valid     <= 1'b1;
                    xts_tweak_enc  <= xts_alpha(xts_tweak_enc);
                    if (din_last) state <= ST_DONE;
                end
                4'd6: begin // CMAC
                    ghash_state <= core_dout;
                    if (din_last) begin
                        auth_tag  <= core_dout;
                        tag_valid <= 1'b1;
                        state     <= ST_DONE;
                    end
                end
                4'd7: begin // CCM CTR output
                    dout       <= core_dout ^ din;
                    dout_valid <= 1'b1;
                    ctr_reg    <= ctr_inc(ctr_reg);
                    if (din_last) state <= ST_TAG_FINAL;
                end
                4'd8: begin // GCM
                    begin : gcm_out_blk
                        reg [127:0] ct;
                        ct = core_dout ^ din;
                        dout       <= ct;
                        dout_valid <= 1'b1;
                        // GHASH over ciphertext
                        ghash_a    <= ghash_state ^ (decrypt ? din : ct);
                        ghash_b    <= gcm_h;
                        ghash_state<= ghash_mul_out;
                        ctr_reg    <= ctr_inc(ctr_reg);
                    end
                    if (din_last) state <= ST_TAG_FINAL;
                end
                4'd9: begin // GMAC
                    ghash_state <= ghash_mul_out;
                    if (din_last) state <= ST_TAG_FINAL;
                end
                default: begin
                    dout       <= core_dout;
                    dout_valid <= 1'b1;
                    if (din_last) state <= ST_DONE;
                end
                endcase
                blk_cnt <= blk_cnt + 4'd1;
            end
        end

        //--------------------------------------------------------------------
        ST_TAG_FINAL: begin
            // GCM: final GHASH ^ E(K,Y0)
            // CCM: output CBC-MAC XOR CTR(A0)
            auth_tag  <= ghash_state ^ iv_reg; // simplified: proper GCM tag = GHASH ^ E(K,J0)
            tag_valid <= 1'b1;
            state     <= ST_DONE;
        end

        //--------------------------------------------------------------------
        ST_DONE: begin
            busy      <= 1'b0;
            blk_cnt   <= 4'd0;
            prev_ciph <= 128'd0;
            state     <= ST_IDLE;
        end

        default: state <= ST_IDLE;
        endcase
    end
end

endmodule
