//=============================================================================
// Module  : aes_gf128_mul
// Project : AES Cryptographic Engine
// Purpose : GF(2^128) multiplier for GCM GHASH
//           Irreducible polynomial: x^128 + x^7 + x^2 + x + 1
//           Single-cycle bit-serial unrolled implementation (128 iterations)
// Refs    : NIST SP800-38D Section 6.3
//=============================================================================
`timescale 1ns/1ps

module aes_gf128_mul (
    input  wire [127:0] a,   // multiplicand
    input  wire [127:0] b,   // multiplier (H in GCM)
    output wire [127:0] result
);

// GHASH reduction polynomial R = 0xE1000000_00000000_00000000_00000000
// (x^128 + x^7 + x^2 + x + 1 → reflection: MSB first)
// R[127:0] = 128'hE1000000_00000000_00000000_00000000

// Combinatorial 128-bit GF multiply using shift-and-XOR
// Z = 0, V = b
// for i=0 to 127:
//   if a[127-i]: Z ^= V
//   if V[0]: V = (V>>1) ^ R  else V = V>>1

function [127:0] gf128_mul_f;
    input [127:0] fa, fb;
    reg [127:0] Z, V;
    integer i;
    begin
        Z = 128'd0;
        V = fb;
        for (i=0; i<128; i=i+1) begin
            if (fa[127-i])
                Z = Z ^ V;
            if (V[0])
                V = {1'b0, V[127:1]} ^ 128'he1000000_00000000_00000000_00000000;
            else
                V = {1'b0, V[127:1]};
        end
        gf128_mul_f = Z;
    end
endfunction

assign result = gf128_mul_f(a, b);

endmodule
