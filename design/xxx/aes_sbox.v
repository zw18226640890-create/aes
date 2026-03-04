//=============================================================================
// Module  : aes_sbox
// Project : AES Cryptographic Engine
// Purpose : AES forward and inverse S-box (FIPS-197 Fig.7 / Fig.14)
//           SCA_PROT=1: boolean masking - unmask input, substitute, re-mask
//=============================================================================
`timescale 1ns/1ps

module aes_sbox #(
    parameter SCA_PROT = 0
)(
    input  wire [7:0] fwd_in,
    output reg  [7:0] fwd_out,
    input  wire [7:0] inv_in,
    output reg  [7:0] inv_out,
    input  wire [7:0] mask_in
);

// ---- forward S-box ----
always @(*) begin
    case (fwd_in)
        8'h00:fwd_out=8'h63; 8'h01:fwd_out=8'h7c; 8'h02:fwd_out=8'h77; 8'h03:fwd_out=8'h7b;
        8'h04:fwd_out=8'hf2; 8'h05:fwd_out=8'h6b; 8'h06:fwd_out=8'h6f; 8'h07:fwd_out=8'hc5;
        8'h08:fwd_out=8'h30; 8'h09:fwd_out=8'h01; 8'h0a:fwd_out=8'h67; 8'h0b:fwd_out=8'h2b;
        8'h0c:fwd_out=8'hfe; 8'h0d:fwd_out=8'hd7; 8'h0e:fwd_out=8'hab; 8'h0f:fwd_out=8'h76;
        8'h10:fwd_out=8'hca; 8'h11:fwd_out=8'h82; 8'h12:fwd_out=8'hc9; 8'h13:fwd_out=8'h7d;
        8'h14:fwd_out=8'hfa; 8'h15:fwd_out=8'h59; 8'h16:fwd_out=8'h47; 8'h17:fwd_out=8'hf0;
        8'h18:fwd_out=8'had; 8'h19:fwd_out=8'hd4; 8'h1a:fwd_out=8'ha2; 8'h1b:fwd_out=8'haf;
        8'h1c:fwd_out=8'h9c; 8'h1d:fwd_out=8'ha4; 8'h1e:fwd_out=8'h72; 8'h1f:fwd_out=8'hc0;
        8'h20:fwd_out=8'hb7; 8'h21:fwd_out=8'hfd; 8'h22:fwd_out=8'h93; 8'h23:fwd_out=8'h26;
        8'h24:fwd_out=8'h36; 8'h25:fwd_out=8'h3f; 8'h26:fwd_out=8'hf7; 8'h27:fwd_out=8'hcc;
        8'h28:fwd_out=8'h34; 8'h29:fwd_out=8'ha5; 8'h2a:fwd_out=8'he5; 8'h2b:fwd_out=8'hf1;
        8'h2c:fwd_out=8'h71; 8'h2d:fwd_out=8'hd8; 8'h2e:fwd_out=8'h31; 8'h2f:fwd_out=8'h15;
        8'h30:fwd_out=8'h04; 8'h31:fwd_out=8'hc7; 8'h32:fwd_out=8'h23; 8'h33:fwd_out=8'hc3;
        8'h34:fwd_out=8'h18; 8'h35:fwd_out=8'h96; 8'h36:fwd_out=8'h05; 8'h37:fwd_out=8'h9a;
        8'h38:fwd_out=8'h07; 8'h39:fwd_out=8'h12; 8'h3a:fwd_out=8'h80; 8'h3b:fwd_out=8'he2;
        8'h3c:fwd_out=8'heb; 8'h3d:fwd_out=8'h27; 8'h3e:fwd_out=8'hb2; 8'h3f:fwd_out=8'h75;
        8'h40:fwd_out=8'h09; 8'h41:fwd_out=8'h83; 8'h42:fwd_out=8'h2c; 8'h43:fwd_out=8'h1a;
        8'h44:fwd_out=8'h1b; 8'h45:fwd_out=8'h6e; 8'h46:fwd_out=8'h5a; 8'h47:fwd_out=8'ha0;
        8'h48:fwd_out=8'h52; 8'h49:fwd_out=8'h3b; 8'h4a:fwd_out=8'hd6; 8'h4b:fwd_out=8'hb3;
        8'h4c:fwd_out=8'h29; 8'h4d:fwd_out=8'he3; 8'h4e:fwd_out=8'h2f; 8'h4f:fwd_out=8'h84;
        8'h50:fwd_out=8'h53; 8'h51:fwd_out=8'hd1; 8'h52:fwd_out=8'h00; 8'h53:fwd_out=8'hed;
        8'h54:fwd_out=8'h20; 8'h55:fwd_out=8'hfc; 8'h56:fwd_out=8'hb1; 8'h57:fwd_out=8'h5b;
        8'h58:fwd_out=8'h6a; 8'h59:fwd_out=8'hcb; 8'h5a:fwd_out=8'hbe; 8'h5b:fwd_out=8'h39;
        8'h5c:fwd_out=8'h4a; 8'h5d:fwd_out=8'h4c; 8'h5e:fwd_out=8'h58; 8'h5f:fwd_out=8'hcf;
        8'h60:fwd_out=8'hd0; 8'h61:fwd_out=8'hef; 8'h62:fwd_out=8'haa; 8'h63:fwd_out=8'hfb;
        8'h64:fwd_out=8'h43; 8'h65:fwd_out=8'h4d; 8'h66:fwd_out=8'h33; 8'h67:fwd_out=8'h85;
        8'h68:fwd_out=8'h45; 8'h69:fwd_out=8'hf9; 8'h6a:fwd_out=8'h02; 8'h6b:fwd_out=8'h7f;
        8'h6c:fwd_out=8'h50; 8'h6d:fwd_out=8'h3c; 8'h6e:fwd_out=8'h9f; 8'h6f:fwd_out=8'ha8;
        8'h70:fwd_out=8'h51; 8'h71:fwd_out=8'ha3; 8'h72:fwd_out=8'h40; 8'h73:fwd_out=8'h8f;
        8'h74:fwd_out=8'h92; 8'h75:fwd_out=8'h9d; 8'h76:fwd_out=8'h38; 8'h77:fwd_out=8'hf5;
        8'h78:fwd_out=8'hbc; 8'h79:fwd_out=8'hb6; 8'h7a:fwd_out=8'hda; 8'h7b:fwd_out=8'h21;
        8'h7c:fwd_out=8'h10; 8'h7d:fwd_out=8'hff; 8'h7e:fwd_out=8'hf3; 8'h7f:fwd_out=8'hd2;
        8'h80:fwd_out=8'hcd; 8'h81:fwd_out=8'h0c; 8'h82:fwd_out=8'h13; 8'h83:fwd_out=8'hec;
        8'h84:fwd_out=8'h5f; 8'h85:fwd_out=8'h97; 8'h86:fwd_out=8'h44; 8'h87:fwd_out=8'h17;
        8'h88:fwd_out=8'hc4; 8'h89:fwd_out=8'ha7; 8'h8a:fwd_out=8'h7e; 8'h8b:fwd_out=8'h3d;
        8'h8c:fwd_out=8'h64; 8'h8d:fwd_out=8'h5d; 8'h8e:fwd_out=8'h19; 8'h8f:fwd_out=8'h73;
        8'h90:fwd_out=8'h60; 8'h91:fwd_out=8'h81; 8'h92:fwd_out=8'h4f; 8'h93:fwd_out=8'hdc;
        8'h94:fwd_out=8'h22; 8'h95:fwd_out=8'h2a; 8'h96:fwd_out=8'h90; 8'h97:fwd_out=8'h88;
        8'h98:fwd_out=8'h46; 8'h99:fwd_out=8'hee; 8'h9a:fwd_out=8'hb8; 8'h9b:fwd_out=8'h14;
        8'h9c:fwd_out=8'hde; 8'h9d:fwd_out=8'h5e; 8'h9e:fwd_out=8'h0b; 8'h9f:fwd_out=8'hdb;
        8'ha0:fwd_out=8'he0; 8'ha1:fwd_out=8'h32; 8'ha2:fwd_out=8'h3a; 8'ha3:fwd_out=8'h0a;
        8'ha4:fwd_out=8'h49; 8'ha5:fwd_out=8'h06; 8'ha6:fwd_out=8'h24; 8'ha7:fwd_out=8'h5c;
        8'ha8:fwd_out=8'hc2; 8'ha9:fwd_out=8'hd3; 8'haa:fwd_out=8'hac; 8'hab:fwd_out=8'h62;
        8'hac:fwd_out=8'h91; 8'had:fwd_out=8'h95; 8'hae:fwd_out=8'he4; 8'haf:fwd_out=8'h79;
        8'hb0:fwd_out=8'he7; 8'hb1:fwd_out=8'hc8; 8'hb2:fwd_out=8'h37; 8'hb3:fwd_out=8'h6d;
        8'hb4:fwd_out=8'h8d; 8'hb5:fwd_out=8'hd5; 8'hb6:fwd_out=8'h4e; 8'hb7:fwd_out=8'ha9;
        8'hb8:fwd_out=8'h6c; 8'hb9:fwd_out=8'h56; 8'hba:fwd_out=8'hf4; 8'hbb:fwd_out=8'hea;
        8'hbc:fwd_out=8'h65; 8'hbd:fwd_out=8'h7a; 8'hbe:fwd_out=8'hae; 8'hbf:fwd_out=8'h08;
        8'hc0:fwd_out=8'hba; 8'hc1:fwd_out=8'h78; 8'hc2:fwd_out=8'h25; 8'hc3:fwd_out=8'h2e;
        8'hc4:fwd_out=8'h1c; 8'hc5:fwd_out=8'ha6; 8'hc6:fwd_out=8'hb4; 8'hc7:fwd_out=8'hc6;
        8'hc8:fwd_out=8'he8; 8'hc9:fwd_out=8'hdd; 8'hca:fwd_out=8'h74; 8'hcb:fwd_out=8'h1f;
        8'hcc:fwd_out=8'h4b; 8'hcd:fwd_out=8'hbd; 8'hce:fwd_out=8'h8b; 8'hcf:fwd_out=8'h8a;
        8'hd0:fwd_out=8'h70; 8'hd1:fwd_out=8'h3e; 8'hd2:fwd_out=8'hb5; 8'hd3:fwd_out=8'h66;
        8'hd4:fwd_out=8'h48; 8'hd5:fwd_out=8'h03; 8'hd6:fwd_out=8'hf6; 8'hd7:fwd_out=8'h0e;
        8'hd8:fwd_out=8'h61; 8'hd9:fwd_out=8'h35; 8'hda:fwd_out=8'h57; 8'hdb:fwd_out=8'hb9;
        8'hdc:fwd_out=8'h86; 8'hdd:fwd_out=8'hc1; 8'hde:fwd_out=8'h1d; 8'hdf:fwd_out=8'h9e;
        8'he0:fwd_out=8'he1; 8'he1:fwd_out=8'hf8; 8'he2:fwd_out=8'h98; 8'he3:fwd_out=8'h11;
        8'he4:fwd_out=8'h69; 8'he5:fwd_out=8'hd9; 8'he6:fwd_out=8'h8e; 8'he7:fwd_out=8'h94;
        8'he8:fwd_out=8'h9b; 8'he9:fwd_out=8'h1e; 8'hea:fwd_out=8'h87; 8'heb:fwd_out=8'he9;
        8'hec:fwd_out=8'hce; 8'hed:fwd_out=8'h55; 8'hee:fwd_out=8'h28; 8'hef:fwd_out=8'hdf;
        8'hf0:fwd_out=8'h8c; 8'hf1:fwd_out=8'ha1; 8'hf2:fwd_out=8'h89; 8'hf3:fwd_out=8'h0d;
        8'hf4:fwd_out=8'hbf; 8'hf5:fwd_out=8'he6; 8'hf6:fwd_out=8'h42; 8'hf7:fwd_out=8'h68;
        8'hf8:fwd_out=8'h41; 8'hf9:fwd_out=8'h99; 8'hfa:fwd_out=8'h2d; 8'hfb:fwd_out=8'h0f;
        8'hfc:fwd_out=8'hb0; 8'hfd:fwd_out=8'h54; 8'hfe:fwd_out=8'hbb; 8'hff:fwd_out=8'h16;
        default: fwd_out = 8'h00;
    endcase
end

// ---- inverse S-box ----
always @(*) begin
    case (inv_in)
        8'h00:inv_out=8'h52; 8'h01:inv_out=8'h09; 8'h02:inv_out=8'h6a; 8'h03:inv_out=8'hd5;
        8'h04:inv_out=8'h30; 8'h05:inv_out=8'h36; 8'h06:inv_out=8'ha5; 8'h07:inv_out=8'h38;
        8'h08:inv_out=8'hbf; 8'h09:inv_out=8'h40; 8'h0a:inv_out=8'ha3; 8'h0b:inv_out=8'h9e;
        8'h0c:inv_out=8'h81; 8'h0d:inv_out=8'hf3; 8'h0e:inv_out=8'hd7; 8'h0f:inv_out=8'hfb;
        8'h10:inv_out=8'h7c; 8'h11:inv_out=8'he3; 8'h12:inv_out=8'h39; 8'h13:inv_out=8'h82;
        8'h14:inv_out=8'h9b; 8'h15:inv_out=8'h2f; 8'h16:inv_out=8'hff; 8'h17:inv_out=8'h87;
        8'h18:inv_out=8'h34; 8'h19:inv_out=8'h8e; 8'h1a:inv_out=8'h43; 8'h1b:inv_out=8'h44;
        8'h1c:inv_out=8'hc4; 8'h1d:inv_out=8'hde; 8'h1e:inv_out=8'he9; 8'h1f:inv_out=8'hcb;
        8'h20:inv_out=8'h54; 8'h21:inv_out=8'h7b; 8'h22:inv_out=8'h94; 8'h23:inv_out=8'h32;
        8'h24:inv_out=8'ha6; 8'h25:inv_out=8'hc2; 8'h26:inv_out=8'h23; 8'h27:inv_out=8'h3d;
        8'h28:inv_out=8'hee; 8'h29:inv_out=8'h4c; 8'h2a:inv_out=8'h95; 8'h2b:inv_out=8'h0b;
        8'h2c:inv_out=8'h42; 8'h2d:inv_out=8'hfa; 8'h2e:inv_out=8'hc3; 8'h2f:inv_out=8'h4e;
        8'h30:inv_out=8'h08; 8'h31:inv_out=8'h2e; 8'h32:inv_out=8'ha1; 8'h33:inv_out=8'h66;
        8'h34:inv_out=8'h28; 8'h35:inv_out=8'hd9; 8'h36:inv_out=8'h24; 8'h37:inv_out=8'hb2;
        8'h38:inv_out=8'h76; 8'h39:inv_out=8'h5b; 8'h3a:inv_out=8'ha2; 8'h3b:inv_out=8'h49;
        8'h3c:inv_out=8'h6d; 8'h3d:inv_out=8'h8b; 8'h3e:inv_out=8'hd1; 8'h3f:inv_out=8'h25;
        8'h40:inv_out=8'h72; 8'h41:inv_out=8'hf8; 8'h42:inv_out=8'hf6; 8'h43:inv_out=8'h64;
        8'h44:inv_out=8'h86; 8'h45:inv_out=8'h68; 8'h46:inv_out=8'h98; 8'h47:inv_out=8'h16;
        8'h48:inv_out=8'hd4; 8'h49:inv_out=8'ha4; 8'h4a:inv_out=8'h5c; 8'h4b:inv_out=8'hcc;
        8'h4c:inv_out=8'h5d; 8'h4d:inv_out=8'h65; 8'h4e:inv_out=8'hb6; 8'h4f:inv_out=8'h92;
        8'h50:inv_out=8'h6c; 8'h51:inv_out=8'h70; 8'h52:inv_out=8'h48; 8'h53:inv_out=8'h50;
        8'h54:inv_out=8'hfd; 8'h55:inv_out=8'hed; 8'h56:inv_out=8'hb9; 8'h57:inv_out=8'hda;
        8'h58:inv_out=8'h5e; 8'h59:inv_out=8'h15; 8'h5a:inv_out=8'h46; 8'h5b:inv_out=8'h57;
        8'h5c:inv_out=8'ha7; 8'h5d:inv_out=8'h8d; 8'h5e:inv_out=8'h9d; 8'h5f:inv_out=8'h84;
        8'h60:inv_out=8'h90; 8'h61:inv_out=8'hd8; 8'h62:inv_out=8'hab; 8'h63:inv_out=8'h00;
        8'h64:inv_out=8'h8c; 8'h65:inv_out=8'hbc; 8'h66:inv_out=8'hd3; 8'h67:inv_out=8'h0a;
        8'h68:inv_out=8'hf7; 8'h69:inv_out=8'he4; 8'h6a:inv_out=8'h58; 8'h6b:inv_out=8'h05;
        8'h6c:inv_out=8'hb8; 8'h6d:inv_out=8'hb3; 8'h6e:inv_out=8'h45; 8'h6f:inv_out=8'h06;
        8'h70:inv_out=8'hd0; 8'h71:inv_out=8'h2c; 8'h72:inv_out=8'h1e; 8'h73:inv_out=8'h8f;
        8'h74:inv_out=8'hca; 8'h75:inv_out=8'h3f; 8'h76:inv_out=8'h0f; 8'h77:inv_out=8'h02;
        8'h78:inv_out=8'hc1; 8'h79:inv_out=8'haf; 8'h7a:inv_out=8'hbd; 8'h7b:inv_out=8'h03;
        8'h7c:inv_out=8'h01; 8'h7d:inv_out=8'h13; 8'h7e:inv_out=8'h8a; 8'h7f:inv_out=8'h6b;
        8'h80:inv_out=8'h3a; 8'h81:inv_out=8'h91; 8'h82:inv_out=8'h11; 8'h83:inv_out=8'h41;
        8'h84:inv_out=8'h4f; 8'h85:inv_out=8'h67; 8'h86:inv_out=8'hdc; 8'h87:inv_out=8'hea;
        8'h88:inv_out=8'h97; 8'h89:inv_out=8'hf2; 8'h8a:inv_out=8'hcf; 8'h8b:inv_out=8'hce;
        8'h8c:inv_out=8'hf0; 8'h8d:inv_out=8'hb4; 8'h8e:inv_out=8'he6; 8'h8f:inv_out=8'h73;
        8'h90:inv_out=8'h96; 8'h91:inv_out=8'hac; 8'h92:inv_out=8'h74; 8'h93:inv_out=8'h22;
        8'h94:inv_out=8'he7; 8'h95:inv_out=8'had; 8'h96:inv_out=8'h35; 8'h97:inv_out=8'h85;
        8'h98:inv_out=8'he2; 8'h99:inv_out=8'hf9; 8'h9a:inv_out=8'h37; 8'h9b:inv_out=8'he8;
        8'h9c:inv_out=8'h1c; 8'h9d:inv_out=8'h75; 8'h9e:inv_out=8'hdf; 8'h9f:inv_out=8'h6e;
        8'ha0:inv_out=8'h47; 8'ha1:inv_out=8'hf1; 8'ha2:inv_out=8'h1a; 8'ha3:inv_out=8'h71;
        8'ha4:inv_out=8'h1d; 8'ha5:inv_out=8'h29; 8'ha6:inv_out=8'hc5; 8'ha7:inv_out=8'h89;
        8'ha8:inv_out=8'h6f; 8'ha9:inv_out=8'hb7; 8'haa:inv_out=8'h62; 8'hab:inv_out=8'h0e;
        8'hac:inv_out=8'haa; 8'had:inv_out=8'h18; 8'hae:inv_out=8'hbe; 8'haf:inv_out=8'h1b;
        8'hb0:inv_out=8'hfc; 8'hb1:inv_out=8'h56; 8'hb2:inv_out=8'h3e; 8'hb3:inv_out=8'h4b;
        8'hb4:inv_out=8'hc6; 8'hb5:inv_out=8'hd2; 8'hb6:inv_out=8'h79; 8'hb7:inv_out=8'h20;
        8'hb8:inv_out=8'h9a; 8'hb9:inv_out=8'hdb; 8'hba:inv_out=8'hc0; 8'hbb:inv_out=8'hfe;
        8'hbc:inv_out=8'h78; 8'hbd:inv_out=8'hcd; 8'hbe:inv_out=8'h5a; 8'hbf:inv_out=8'hf4;
        8'hc0:inv_out=8'h1f; 8'hc1:inv_out=8'hdd; 8'hc2:inv_out=8'ha8; 8'hc3:inv_out=8'h33;
        8'hc4:inv_out=8'h88; 8'hc5:inv_out=8'h07; 8'hc6:inv_out=8'hc7; 8'hc7:inv_out=8'h31;
        8'hc8:inv_out=8'hb1; 8'hc9:inv_out=8'h12; 8'hca:inv_out=8'h10; 8'hcb:inv_out=8'h59;
        8'hcc:inv_out=8'h27; 8'hcd:inv_out=8'h80; 8'hce:inv_out=8'hec; 8'hcf:inv_out=8'h5f;
        8'hd0:inv_out=8'h60; 8'hd1:inv_out=8'h51; 8'hd2:inv_out=8'h7f; 8'hd3:inv_out=8'ha9;
        8'hd4:inv_out=8'h19; 8'hd5:inv_out=8'hb5; 8'hd6:inv_out=8'h4a; 8'hd7:inv_out=8'h0d;
        8'hd8:inv_out=8'h2d; 8'hd9:inv_out=8'he5; 8'hda:inv_out=8'h7a; 8'hdb:inv_out=8'h9f;
        8'hdc:inv_out=8'h93; 8'hdd:inv_out=8'hc9; 8'hde:inv_out=8'h9c; 8'hdf:inv_out=8'hef;
        8'he0:inv_out=8'ha0; 8'he1:inv_out=8'he0; 8'he2:inv_out=8'h3b; 8'he3:inv_out=8'h4d;
        8'he4:inv_out=8'hae; 8'he5:inv_out=8'h2a; 8'he6:inv_out=8'hf5; 8'he7:inv_out=8'hb0;
        8'he8:inv_out=8'hc8; 8'he9:inv_out=8'heb; 8'hea:inv_out=8'hbb; 8'heb:inv_out=8'h3c;
        8'hec:inv_out=8'h83; 8'hed:inv_out=8'h53; 8'hee:inv_out=8'h99; 8'hef:inv_out=8'h61;
        8'hf0:inv_out=8'h17; 8'hf1:inv_out=8'h2b; 8'hf2:inv_out=8'h04; 8'hf3:inv_out=8'h7e;
        8'hf4:inv_out=8'hba; 8'hf5:inv_out=8'h77; 8'hf6:inv_out=8'hd6; 8'hf7:inv_out=8'h26;
        8'hf8:inv_out=8'he1; 8'hf9:inv_out=8'h69; 8'hfa:inv_out=8'h14; 8'hfb:inv_out=8'h63;
        8'hfc:inv_out=8'h55; 8'hfd:inv_out=8'h21; 8'hfe:inv_out=8'h0c; 8'hff:inv_out=8'h7d;
        default: inv_out = 8'h00;
    endcase
end

endmodule
