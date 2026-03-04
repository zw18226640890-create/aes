//=============================================================================
// Module  : aes_round
// Project : AES Cryptographic Engine
// Purpose : Single AES round function (encrypt and decrypt)
//           Encrypt: SubBytes -> ShiftRows -> MixColumns -> AddRoundKey
//           Decrypt: InvShiftRows -> InvSubBytes -> AddRoundKey -> InvMixColumns
//           Final round omits MixColumns/InvMixColumns.
// Refs    : FIPS-197 Section 5.1 / 5.3
//=============================================================================
`timescale 1ns/1ps

module aes_round (
    input  wire [127:0] data_in,
    input  wire [127:0] round_key,
    input  wire         is_final,    // 1 = final round (skip MixColumns)
    input  wire         decrypt,     // 0=encrypt, 1=decrypt
    output wire [127:0] data_out
);

//----------------------------------------------------------------------------
// Extract state bytes: state[r][c] = data_in[127 - 8*(4*r+c) -: 8]
// Byte ordering: byte0=MSB
//----------------------------------------------------------------------------
wire [7:0] s [0:3][0:3];
genvar gr, gc;
generate
    for (gr=0; gr<4; gr=gr+1) begin : row_g
        for (gc=0; gc<4; gc=gc+1) begin : col_g
            assign s[gr][gc] = data_in[127 - 8*(gr*4+gc) -: 8];
        end
    end
endgenerate

//----------------------------------------------------------------------------
// Forward S-box instances (16 bytes)
//----------------------------------------------------------------------------
wire [7:0] sb_fwd [0:3][0:3];
wire [7:0] sb_inv [0:3][0:3];
genvar si, sj;
generate
    for (si=0; si<4; si=si+1) begin : sbox_row
        for (sj=0; sj<4; sj=sj+1) begin : sbox_col
            aes_sbox #(.SCA_PROT(0)) u_sbox (
                .fwd_in  (s[si][sj]),
                .fwd_out (sb_fwd[si][sj]),
                .inv_in  (s[si][sj]),
                .inv_out (sb_inv[si][sj]),
                .mask_in (8'h00)
            );
        end
    end
endgenerate

//----------------------------------------------------------------------------
// ShiftRows (encrypt): row r shifted left by r
// s'[r][c] = s[r][(c+r) mod 4]
//----------------------------------------------------------------------------
wire [7:0] sr_fwd [0:3][0:3];
assign sr_fwd[0][0] = sb_fwd[0][0]; assign sr_fwd[0][1] = sb_fwd[0][1];
assign sr_fwd[0][2] = sb_fwd[0][2]; assign sr_fwd[0][3] = sb_fwd[0][3];
assign sr_fwd[1][0] = sb_fwd[1][1]; assign sr_fwd[1][1] = sb_fwd[1][2];
assign sr_fwd[1][2] = sb_fwd[1][3]; assign sr_fwd[1][3] = sb_fwd[1][0];
assign sr_fwd[2][0] = sb_fwd[2][2]; assign sr_fwd[2][1] = sb_fwd[2][3];
assign sr_fwd[2][2] = sb_fwd[2][0]; assign sr_fwd[2][3] = sb_fwd[2][1];
assign sr_fwd[3][0] = sb_fwd[3][3]; assign sr_fwd[3][1] = sb_fwd[3][0];
assign sr_fwd[3][2] = sb_fwd[3][1]; assign sr_fwd[3][3] = sb_fwd[3][2];

//----------------------------------------------------------------------------
// InvShiftRows (decrypt): row r shifted right by r
// s'[r][c] = s[r][(c-r+4) mod 4]
//----------------------------------------------------------------------------
wire [7:0] sr_inv [0:3][0:3];
assign sr_inv[0][0] = sb_inv[0][0]; assign sr_inv[0][1] = sb_inv[0][1];
assign sr_inv[0][2] = sb_inv[0][2]; assign sr_inv[0][3] = sb_inv[0][3];
assign sr_inv[1][0] = sb_inv[1][3]; assign sr_inv[1][1] = sb_inv[1][0];
assign sr_inv[1][2] = sb_inv[1][1]; assign sr_inv[1][3] = sb_inv[1][2];
assign sr_inv[2][0] = sb_inv[2][2]; assign sr_inv[2][1] = sb_inv[2][3];
assign sr_inv[2][2] = sb_inv[2][0]; assign sr_inv[2][3] = sb_inv[2][1];
assign sr_inv[3][0] = sb_inv[3][1]; assign sr_inv[3][1] = sb_inv[3][2];
assign sr_inv[3][2] = sb_inv[3][3]; assign sr_inv[3][3] = sb_inv[3][0];

//----------------------------------------------------------------------------
// GF(2^8) multiply by 2 (xtime)
//----------------------------------------------------------------------------
function [7:0] xtime;
    input [7:0] a;
    xtime = (a[7]) ? ({a[6:0],1'b0} ^ 8'h1b) : {a[6:0],1'b0};
endfunction

//----------------------------------------------------------------------------
// MixColumns for one column (encrypt)
// [2 3 1 1] [s0]
// [1 2 3 1] [s1]
// [1 1 2 3] [s2]
// [3 1 1 2] [s3]
//----------------------------------------------------------------------------
function [31:0] mix_col;
    input [7:0] s0, s1, s2, s3;
    reg [7:0] r0,r1,r2,r3;
    begin
        r0 = xtime(s0) ^ (xtime(s1)^s1) ^ s2 ^ s3;
        r1 = s0 ^ xtime(s1) ^ (xtime(s2)^s2) ^ s3;
        r2 = s0 ^ s1 ^ xtime(s2) ^ (xtime(s3)^s3);
        r3 = (xtime(s0)^s0) ^ s1 ^ s2 ^ xtime(s3);
        mix_col = {r0,r1,r2,r3};
    end
endfunction

//----------------------------------------------------------------------------
// GF multiply helpers for InvMixColumns
//----------------------------------------------------------------------------
function [7:0] gf_mul2; input [7:0] a; gf_mul2 = xtime(a); endfunction
function [7:0] gf_mul4; input [7:0] a; gf_mul4 = xtime(xtime(a)); endfunction
function [7:0] gf_mul8; input [7:0] a; gf_mul8 = xtime(xtime(xtime(a))); endfunction
function [7:0] gf_mul9; input [7:0] a; gf_mul9 = gf_mul8(a) ^ a; endfunction
function [7:0] gf_mulb; input [7:0] a; gf_mulb = gf_mul8(a) ^ gf_mul2(a) ^ a; endfunction
function [7:0] gf_muld; input [7:0] a; gf_muld = gf_mul8(a) ^ gf_mul4(a) ^ a; endfunction
function [7:0] gf_mule; input [7:0] a; gf_mule = gf_mul8(a) ^ gf_mul4(a) ^ gf_mul2(a); endfunction

//----------------------------------------------------------------------------
// InvMixColumns for one column (decrypt)
// [14 11 13  9] [s0]
// [ 9 14 11 13] [s1]
// [13  9 14 11] [s2]
// [11 13  9 14] [s3]
//----------------------------------------------------------------------------
function [31:0] inv_mix_col;
    input [7:0] s0, s1, s2, s3;
    reg [7:0] r0,r1,r2,r3;
    begin
        r0 = gf_mule(s0) ^ gf_mulb(s1) ^ gf_muld(s2) ^ gf_mul9(s3);
        r1 = gf_mul9(s0) ^ gf_mule(s1) ^ gf_mulb(s2) ^ gf_muld(s3);
        r2 = gf_muld(s0) ^ gf_mul9(s1) ^ gf_mule(s2) ^ gf_mulb(s3);
        r3 = gf_mulb(s0) ^ gf_muld(s1) ^ gf_mul9(s2) ^ gf_mule(s3);
        inv_mix_col = {r0,r1,r2,r3};
    end
endfunction

//----------------------------------------------------------------------------
// Encrypt path: MixColumns on 4 columns
//----------------------------------------------------------------------------
wire [31:0] mc_fwd [0:3];
assign mc_fwd[0] = mix_col(sr_fwd[0][0],sr_fwd[1][0],sr_fwd[2][0],sr_fwd[3][0]);
assign mc_fwd[1] = mix_col(sr_fwd[0][1],sr_fwd[1][1],sr_fwd[2][1],sr_fwd[3][1]);
assign mc_fwd[2] = mix_col(sr_fwd[0][2],sr_fwd[1][2],sr_fwd[2][2],sr_fwd[3][2]);
assign mc_fwd[3] = mix_col(sr_fwd[0][3],sr_fwd[1][3],sr_fwd[2][3],sr_fwd[3][3]);

//----------------------------------------------------------------------------
// Decrypt path: InvMixColumns
//----------------------------------------------------------------------------
wire [31:0] mc_inv [0:3];
assign mc_inv[0] = inv_mix_col(sr_inv[0][0],sr_inv[1][0],sr_inv[2][0],sr_inv[3][0]);
assign mc_inv[1] = inv_mix_col(sr_inv[0][1],sr_inv[1][1],sr_inv[2][1],sr_inv[3][1]);
assign mc_inv[2] = inv_mix_col(sr_inv[0][2],sr_inv[1][2],sr_inv[2][2],sr_inv[3][2]);
assign mc_inv[3] = inv_mix_col(sr_inv[0][3],sr_inv[1][3],sr_inv[2][3],sr_inv[3][3]);

//----------------------------------------------------------------------------
// After ShiftRows/SubBytes for final round (no MixColumns)
//----------------------------------------------------------------------------
wire [127:0] final_fwd, final_inv;
assign final_fwd = {
    sr_fwd[0][0],sr_fwd[0][1],sr_fwd[0][2],sr_fwd[0][3],
    sr_fwd[1][0],sr_fwd[1][1],sr_fwd[1][2],sr_fwd[1][3],
    sr_fwd[2][0],sr_fwd[2][1],sr_fwd[2][2],sr_fwd[2][3],
    sr_fwd[3][0],sr_fwd[3][1],sr_fwd[3][2],sr_fwd[3][3]
};
assign final_inv = {
    sr_inv[0][0],sr_inv[0][1],sr_inv[0][2],sr_inv[0][3],
    sr_inv[1][0],sr_inv[1][1],sr_inv[1][2],sr_inv[1][3],
    sr_inv[2][0],sr_inv[2][1],sr_inv[2][2],sr_inv[2][3],
    sr_inv[3][0],sr_inv[3][1],sr_inv[3][2],sr_inv[3][3]
};

wire [127:0] after_mix_fwd = {mc_fwd[0],mc_fwd[1],mc_fwd[2],mc_fwd[3]};
wire [127:0] after_mix_inv = {mc_inv[0],mc_inv[1],mc_inv[2],mc_inv[3]};

wire [127:0] pre_ark = decrypt ?
                       (is_final ? final_inv : after_mix_inv) :
                       (is_final ? final_fwd : after_mix_fwd);

// AddRoundKey
assign data_out = pre_ark ^ round_key;

endmodule
