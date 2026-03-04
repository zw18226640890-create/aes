//=============================================================================
// Module  : aes_key_expand
// Project : AES Cryptographic Engine
// Purpose : On-the-fly AES key schedule for 128/192/256-bit keys
//           Generates all round keys sequentially, 1 round key per cycle.
//           Stores expanded round keys in internal registers for reuse.
// Refs    : FIPS-197 Section 5.2
//=============================================================================
`timescale 1ns/1ps

module aes_key_expand #(
    parameter AES128_EN = 1,
    parameter AES192_EN = 1,
    parameter AES256_EN = 1
)(
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,        // pulse: begin key expansion
    input  wire [1:0]  key_size,     // 0=128, 1=192, 2=256
    input  wire [255:0] key_in,      // key input (lower bits used for 128/192)
    output reg         key_ready,    // all round keys computed
    // Round key output: addressed by round number
    input  wire [3:0]  rk_addr,      // round index 0..14
    output reg  [127:0] rk_out       // 128-bit round key
);

// Round constants (rcon), one per round 1..10
function [7:0] rcon;
    input [3:0] i;
    case (i)
        4'd1:  rcon = 8'h01; 4'd2:  rcon = 8'h02; 4'd3:  rcon = 8'h04;
        4'd4:  rcon = 8'h08; 4'd5:  rcon = 8'h10; 4'd6:  rcon = 8'h20;
        4'd7:  rcon = 8'h40; 4'd8:  rcon = 8'h80; 4'd9:  rcon = 8'h1b;
        4'd10: rcon = 8'h36;
        default: rcon = 8'h00;
    endcase
endfunction

// S-box lookup (forward only)
function [7:0] sb;
    input [7:0] x;
    case (x)
        8'h00:sb=8'h63; 8'h01:sb=8'h7c; 8'h02:sb=8'h77; 8'h03:sb=8'h7b;
        8'h04:sb=8'hf2; 8'h05:sb=8'h6b; 8'h06:sb=8'h6f; 8'h07:sb=8'hc5;
        8'h08:sb=8'h30; 8'h09:sb=8'h01; 8'h0a:sb=8'h67; 8'h0b:sb=8'h2b;
        8'h0c:sb=8'hfe; 8'h0d:sb=8'hd7; 8'h0e:sb=8'hab; 8'h0f:sb=8'h76;
        8'h10:sb=8'hca; 8'h11:sb=8'h82; 8'h12:sb=8'hc9; 8'h13:sb=8'h7d;
        8'h14:sb=8'hfa; 8'h15:sb=8'h59; 8'h16:sb=8'h47; 8'h17:sb=8'hf0;
        8'h18:sb=8'had; 8'h19:sb=8'hd4; 8'h1a:sb=8'ha2; 8'h1b:sb=8'haf;
        8'h1c:sb=8'h9c; 8'h1d:sb=8'ha4; 8'h1e:sb=8'h72; 8'h1f:sb=8'hc0;
        8'h20:sb=8'hb7; 8'h21:sb=8'hfd; 8'h22:sb=8'h93; 8'h23:sb=8'h26;
        8'h24:sb=8'h36; 8'h25:sb=8'h3f; 8'h26:sb=8'hf7; 8'h27:sb=8'hcc;
        8'h28:sb=8'h34; 8'h29:sb=8'ha5; 8'h2a:sb=8'he5; 8'h2b:sb=8'hf1;
        8'h2c:sb=8'h71; 8'h2d:sb=8'hd8; 8'h2e:sb=8'h31; 8'h2f:sb=8'h15;
        8'h30:sb=8'h04; 8'h31:sb=8'hc7; 8'h32:sb=8'h23; 8'h33:sb=8'hc3;
        8'h34:sb=8'h18; 8'h35:sb=8'h96; 8'h36:sb=8'h05; 8'h37:sb=8'h9a;
        8'h38:sb=8'h07; 8'h39:sb=8'h12; 8'h3a:sb=8'h80; 8'h3b:sb=8'he2;
        8'h3c:sb=8'heb; 8'h3d:sb=8'h27; 8'h3e:sb=8'hb2; 8'h3f:sb=8'h75;
        8'h40:sb=8'h09; 8'h41:sb=8'h83; 8'h42:sb=8'h2c; 8'h43:sb=8'h1a;
        8'h44:sb=8'h1b; 8'h45:sb=8'h6e; 8'h46:sb=8'h5a; 8'h47:sb=8'ha0;
        8'h48:sb=8'h52; 8'h49:sb=8'h3b; 8'h4a:sb=8'hd6; 8'h4b:sb=8'hb3;
        8'h4c:sb=8'h29; 8'h4d:sb=8'he3; 8'h4e:sb=8'h2f; 8'h4f:sb=8'h84;
        8'h50:sb=8'h53; 8'h51:sb=8'hd1; 8'h52:sb=8'h00; 8'h53:sb=8'hed;
        8'h54:sb=8'h20; 8'h55:sb=8'hfc; 8'h56:sb=8'hb1; 8'h57:sb=8'h5b;
        8'h58:sb=8'h6a; 8'h59:sb=8'hcb; 8'h5a:sb=8'hbe; 8'h5b:sb=8'h39;
        8'h5c:sb=8'h4a; 8'h5d:sb=8'h4c; 8'h5e:sb=8'h58; 8'h5f:sb=8'hcf;
        8'h60:sb=8'hd0; 8'h61:sb=8'hef; 8'h62:sb=8'haa; 8'h63:sb=8'hfb;
        8'h64:sb=8'h43; 8'h65:sb=8'h4d; 8'h66:sb=8'h33; 8'h67:sb=8'h85;
        8'h68:sb=8'h45; 8'h69:sb=8'hf9; 8'h6a:sb=8'h02; 8'h6b:sb=8'h7f;
        8'h6c:sb=8'h50; 8'h6d:sb=8'h3c; 8'h6e:sb=8'h9f; 8'h6f:sb=8'ha8;
        8'h70:sb=8'h51; 8'h71:sb=8'ha3; 8'h72:sb=8'h40; 8'h73:sb=8'h8f;
        8'h74:sb=8'h92; 8'h75:sb=8'h9d; 8'h76:sb=8'h38; 8'h77:sb=8'hf5;
        8'h78:sb=8'hbc; 8'h79:sb=8'hb6; 8'h7a:sb=8'hda; 8'h7b:sb=8'h21;
        8'h7c:sb=8'h10; 8'h7d:sb=8'hff; 8'h7e:sb=8'hf3; 8'h7f:sb=8'hd2;
        8'h80:sb=8'hcd; 8'h81:sb=8'h0c; 8'h82:sb=8'h13; 8'h83:sb=8'hec;
        8'h84:sb=8'h5f; 8'h85:sb=8'h97; 8'h86:sb=8'h44; 8'h87:sb=8'h17;
        8'h88:sb=8'hc4; 8'h89:sb=8'ha7; 8'h8a:sb=8'h7e; 8'h8b:sb=8'h3d;
        8'h8c:sb=8'h64; 8'h8d:sb=8'h5d; 8'h8e:sb=8'h19; 8'h8f:sb=8'h73;
        8'h90:sb=8'h60; 8'h91:sb=8'h81; 8'h92:sb=8'h4f; 8'h93:sb=8'hdc;
        8'h94:sb=8'h22; 8'h95:sb=8'h2a; 8'h96:sb=8'h90; 8'h97:sb=8'h88;
        8'h98:sb=8'h46; 8'h99:sb=8'hee; 8'h9a:sb=8'hb8; 8'h9b:sb=8'h14;
        8'h9c:sb=8'hde; 8'h9d:sb=8'h5e; 8'h9e:sb=8'h0b; 8'h9f:sb=8'hdb;
        8'ha0:sb=8'he0; 8'ha1:sb=8'h32; 8'ha2:sb=8'h3a; 8'ha3:sb=8'h0a;
        8'ha4:sb=8'h49; 8'ha5:sb=8'h06; 8'ha6:sb=8'h24; 8'ha7:sb=8'h5c;
        8'ha8:sb=8'hc2; 8'ha9:sb=8'hd3; 8'haa:sb=8'hac; 8'hab:sb=8'h62;
        8'hac:sb=8'h91; 8'had:sb=8'h95; 8'hae:sb=8'he4; 8'haf:sb=8'h79;
        8'hb0:sb=8'he7; 8'hb1:sb=8'hc8; 8'hb2:sb=8'h37; 8'hb3:sb=8'h6d;
        8'hb4:sb=8'h8d; 8'hb5:sb=8'hd5; 8'hb6:sb=8'h4e; 8'hb7:sb=8'ha9;
        8'hb8:sb=8'h6c; 8'hb9:sb=8'h56; 8'hba:sb=8'hf4; 8'hbb:sb=8'hea;
        8'hbc:sb=8'h65; 8'hbd:sb=8'h7a; 8'hbe:sb=8'hae; 8'hbf:sb=8'h08;
        8'hc0:sb=8'hba; 8'hc1:sb=8'h78; 8'hc2:sb=8'h25; 8'hc3:sb=8'h2e;
        8'hc4:sb=8'h1c; 8'hc5:sb=8'ha6; 8'hc6:sb=8'hb4; 8'hc7:sb=8'hc6;
        8'hc8:sb=8'he8; 8'hc9:sb=8'hdd; 8'hca:sb=8'h74; 8'hcb:sb=8'h1f;
        8'hcc:sb=8'h4b; 8'hcd:sb=8'hbd; 8'hce:sb=8'h8b; 8'hcf:sb=8'h8a;
        8'hd0:sb=8'h70; 8'hd1:sb=8'h3e; 8'hd2:sb=8'hb5; 8'hd3:sb=8'h66;
        8'hd4:sb=8'h48; 8'hd5:sb=8'h03; 8'hd6:sb=8'hf6; 8'hd7:sb=8'h0e;
        8'hd8:sb=8'h61; 8'hd9:sb=8'h35; 8'hda:sb=8'h57; 8'hdb:sb=8'hb9;
        8'hdc:sb=8'h86; 8'hdd:sb=8'hc1; 8'hde:sb=8'h1d; 8'hdf:sb=8'h9e;
        8'he0:sb=8'he1; 8'he1:sb=8'hf8; 8'he2:sb=8'h98; 8'he3:sb=8'h11;
        8'he4:sb=8'h69; 8'he5:sb=8'hd9; 8'he6:sb=8'h8e; 8'he7:sb=8'h94;
        8'he8:sb=8'h9b; 8'he9:sb=8'h1e; 8'hea:sb=8'h87; 8'heb:sb=8'he9;
        8'hec:sb=8'hce; 8'hed:sb=8'h55; 8'hee:sb=8'h28; 8'hef:sb=8'hdf;
        8'hf0:sb=8'h8c; 8'hf1:sb=8'ha1; 8'hf2:sb=8'h89; 8'hf3:sb=8'h0d;
        8'hf4:sb=8'hbf; 8'hf5:sb=8'he6; 8'hf6:sb=8'h42; 8'hf7:sb=8'h68;
        8'hf8:sb=8'h41; 8'hf9:sb=8'h99; 8'hfa:sb=8'h2d; 8'hfb:sb=8'h0f;
        8'hfc:sb=8'hb0; 8'hfd:sb=8'h54; 8'hfe:sb=8'hbb; 8'hff:sb=8'h16;
        default: sb = 8'h00;
    endcase
endfunction

// SubWord: apply S-box to each byte of a 32-bit word
function [31:0] subword;
    input [31:0] w;
    subword = {sb(w[31:24]), sb(w[23:16]), sb(w[15:8]), sb(w[7:0])};
endfunction

// RotWord: rotate left by 8
function [31:0] rotword;
    input [31:0] w;
    rotword = {w[23:0], w[31:24]};
endfunction

// Storage: up to 15 round keys x 128 bits
reg [127:0] rk_mem [0:14];

// Key expansion state
reg [3:0]  exp_state;
reg [3:0]  nr;          // number of rounds
reg [7:0]  total_words; // Nk*4 + 4*(Nr+1) total key schedule words
reg [7:0]  wi;          // current word index
reg [31:0] w [0:59];    // key schedule word array (max 60 words for AES-256)

integer idx;

// Determine Nr from key_size
always @(*) begin
    case (key_size)
        2'd0: nr = 4'd10;
        2'd1: nr = 4'd12;
        2'd2: nr = 4'd14;
        default: nr = 4'd10;
    endcase
end

// Key expansion FSM
always @(posedge clk or negedge rst_n) begin
    integer i;
    if (!rst_n) begin
        key_ready  <= 1'b0;
        exp_state  <= 4'd0;
        wi         <= 8'd0;
        for (i=0; i<60; i=i+1) w[i] <= 32'd0;
        for (i=0; i<15; i=i+1) rk_mem[i] <= 128'd0;
    end else begin
        case (exp_state)
            4'd0: begin // idle
                key_ready <= 1'b0;
                if (start) begin
                    // Load initial key words
                    case (key_size)
                        2'd0: begin // AES-128: Nk=4
                            w[0] <= key_in[255:224];
                            w[1] <= key_in[223:192];
                            w[2] <= key_in[191:160];
                            w[3] <= key_in[159:128];
                            wi   <= 8'd4;
                            total_words <= 8'd44; // 4*(10+1)
                        end
                        2'd1: begin // AES-192: Nk=6
                            w[0] <= key_in[255:224];
                            w[1] <= key_in[223:192];
                            w[2] <= key_in[191:160];
                            w[3] <= key_in[159:128];
                            w[4] <= key_in[127:96];
                            w[5] <= key_in[95:64];
                            wi   <= 8'd6;
                            total_words <= 8'd52; // 4*(12+1)
                        end
                        2'd2: begin // AES-256: Nk=8
                            w[0] <= key_in[255:224];
                            w[1] <= key_in[223:192];
                            w[2] <= key_in[191:160];
                            w[3] <= key_in[159:128];
                            w[4] <= key_in[127:96];
                            w[5] <= key_in[95:64];
                            w[6] <= key_in[63:32];
                            w[7] <= key_in[31:0];
                            wi   <= 8'd8;
                            total_words <= 8'd60; // 4*(14+1)
                        end
                        default: begin
                            w[0] <= key_in[255:224];
                            w[1] <= key_in[223:192];
                            w[2] <= key_in[191:160];
                            w[3] <= key_in[159:128];
                            wi   <= 8'd4;
                            total_words <= 8'd44;
                        end
                    endcase
                    exp_state <= 4'd1;
                end
            end

            4'd1: begin // expand one word per cycle
                if (wi < total_words) begin
                    begin : expand_block
                        reg [3:0]  nk;
                        reg [31:0] tmp;
                        nk = (key_size==2'd2) ? 4'd8 :
                             (key_size==2'd1) ? 4'd6 : 4'd4;
                        tmp = w[wi - 1];
                        if ((wi % nk) == 0)
                            tmp = subword(rotword(tmp)) ^ {rcon(wi/nk), 24'h0};
                        else if ((nk > 6) && ((wi % nk) == 4))
                            tmp = subword(tmp);
                        w[wi] <= tmp ^ w[wi - nk];
                        wi <= wi + 8'd1;
                    end
                end else begin
                    exp_state <= 4'd2;
                end
            end

            4'd2: begin // pack words into 128-bit round keys
                begin : pack_block
                    integer r;
                    for (r=0; r<=14; r=r+1) begin
                        rk_mem[r] <= {w[r*4], w[r*4+1], w[r*4+2], w[r*4+3]};
                    end
                end
                key_ready <= 1'b1;
                exp_state <= 4'd0;
            end

            default: exp_state <= 4'd0;
        endcase
    end
end

// Round key read port
always @(*) begin
    rk_out = rk_mem[rk_addr];
end

endmodule
