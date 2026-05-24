/*
 *      Interactive disassembler (IDA).
 *
 */

#include "csky.hpp"

inline void jtype16(insn_t *insn, uint16_t code){
  insn->Op1.dtype = dt_code;
  insn->Op1.type = o_near;
  int offset = (code & 0x3ff)<<1;

  if (offset & 0b1000000000){
    offset = ((int)(offset << 21)) >> 21;
  }

  insn->Op1.addr = insn->ea+offset;
}

inline void itype3_16(insn_t *insn, uint16_t code){
  insn->Op1.dtype = dt_word;
  insn->Op1.type = o_reg;
  insn->Op1.reg = (code>>5) & 0b111;
  insn->Op2.dtype = dt_word;
  insn->Op2.type = o_reg;
  insn->Op2.reg = (code>>8) & 0b111;
  insn->Op3.dtype = dt_word;
  insn->Op3.type = o_imm;
  insn->Op3.value = (code>>2) & 0b111;
}
inline void itype5_1_16(insn_t *insn, uint16_t code){
  insn->Op1.dtype = dt_word;
  insn->Op1.type = o_reg;
  insn->Op1.reg = (code>>5) & 0b111;
  insn->Op2.dtype = dt_word;
  insn->Op2.type = o_reg;
  insn->Op2.reg = (code>>8) & 0b111;
  insn->Op3.dtype = dt_word;
  insn->Op3.type = o_imm;
  insn->Op3.value = code & 0b11111;
}

inline uint16_t itype5_2_16(insn_t *insn, uint16_t code){
  insn->Op1.dtype = dt_word;
  insn->Op1.type = o_reg;
  insn->Op1.reg = (code>>5) & 0b111;
  insn->Op2.dtype = dt_word;
  insn->Op2.type = o_reg;
  insn->Op2.reg = (code>>8) & 0b111;
  insn->Op3.dtype = dt_word;
  insn->Op3.type = o_imm;
  return (code & 0b11111);
}

inline uint16_t itype5_3_16(insn_t *insn, uint16_t code){
  insn->Op1.dtype = dt_word;
  insn->Op1.type = o_reg;
  insn->Op1.reg = (code>>8) & 0b111;
  insn->Op2.dtype = dt_word;
  insn->Op2.type = o_imm;
  return (code & 0b11111);
}

inline uint16_t itype7_16(insn_t *insn, uint16_t code){
  if (insn->itype == CSKY_lrw){
    insn->Op1.dtype = dt_word;
    insn->Op1.type = o_reg;
    insn->Op1.reg = (code>>5) & 0b111;
    insn->Op2.dtype = dt_word;
    insn->Op2.type = o_mem;
  } else { //adisp subisp
    insn->Op1.dtype = dt_word;
    insn->Op1.type = o_imm;
  }
  uint8_t imm2 = (code>>8) & 0b11;
  uint8_t imm5 = code & 0b11111;
  return (imm2<<5|imm5);
}

inline uint16_t itype8_1_16(insn_t *insn, uint16 code){
  insn->Op1.dtype = dt_word;
  insn->Op1.type = o_reg;
  insn->Op1.reg = (code>>8) & 0b111;
  insn->Op2.dtype = dt_word;
  insn->Op2.type = o_imm;
  return (code & 0xff);
}

inline void rtype3_16(insn_t *insn, uint16 code){
  insn->Op1.dtype = dt_word;
  insn->Op1.type = o_reg;
  insn->Op1.reg = (code>>8) & 0b111;
  insn->Op2.dtype = dt_word;
  insn->Op2.type = o_reg;
  insn->Op2.reg = (code>>5) & 0b111;
  insn->Op3.dtype = dt_word;
  insn->Op3.type = o_reg;
  insn->Op3.reg = (code>>2) & 0b111;
}

inline void rtype2_1_16(insn_t *insn, uint16_t code){
  insn->Op1.dtype = dt_word;
  insn->Op1.type = o_reg;
  insn->Op1.reg = (code>>2) & 0b1111;
  insn->Op2.dtype = dt_word;
  insn->Op2.type = o_reg;
  insn->Op2.reg = (code>>6) & 0b1111;
}

inline void rtype2_2_16(insn_t *insn, uint16_t code){
  insn->Op1.dtype = dt_word;
  insn->Op1.type = o_reg;
  insn->Op1.reg = (code>>6) & 0b1111;
  insn->Op2.dtype = dt_word;
  insn->Op2.type = o_reg;
  insn->Op2.reg = (code>>2) & 0b1111;
}

//----------------------------------------------------------------------
int csky_t::ana(insn_t *_insn)
{
  //uint8_t imm2 = 0;
  uint8_t imm3 = 0;
  uint8_t imm5 = 0;
  uint8_t list1 = 0;
  uint64_t imm = 0;
  int i = 0;
  if ( _insn == nullptr )
    return 0;
  insn_t &insn = *_insn;
  
  uint16 code = insn.get_next_word();

  uint8 op4 = ((uint8_t)(code >>10)) & 0b1111; //filter the 4-bit opcode itself
  /*printf("Ana: %x\n", code);
  printf("INSN.ea: %llx\n", insn.ea);*/

  //maybe rewrite code to have a function per instruction type aka jtype and so on

  switch (code>>14){
    case 0:
      switch (op4){
        case 0b0000:
          if (code == 0x0000){//BKPT 
            insn.itype = CSKY_bkpt;
            return 2;
          }
          insn.itype = CSKY_lrw;
          imm = itype7_16(&insn, code);
          insn.Op2.addr = (insn.ea+(1<<8|~(imm))<<2)&0xfffffffc;
          return 2;
        case 0b0001:
          //BR - unconditional jump
          insn.itype = CSKY_br;
          jtype16(&insn, code);
          return 2;
        case 0b0010:
          //BT - conditional jump
          insn.itype = CSKY_bt;
          jtype16(&insn, code);
          return 2;
        case 0b0011://BF - C=0 branch instruction
          insn.itype = CSKY_bf;
          jtype16(&insn, code);
          return 2;
        case 0b0100:
          insn.itype = CSKY_lrw;
          imm = itype7_16(&insn, code);
          insn.Op2.addr = (insn.ea+(imm<<2))&0xfffffffc;
          return 2;
        case 0b0101:
          switch ((code>>5) & 0b111){
            case 0b000://addisp16_2 //bit 7-5 == 0b000
              insn.itype = CSKY_adisp16_2;
              imm = itype7_16(&insn, code);
              insn.Op1.value = (imm)<<2;
              return 2;
            case 0b001://subisp16_2
              insn.itype = CSKY_subisp;
              imm = itype7_16(&insn, code);
              insn.Op1.value = (imm)<<2;
              return 2;
            case 0b011:
              switch (code &0b11){
                case 0b00:
                  insn.itype = CSKY_nie;
                case 0b01:
                  insn.itype = CSKY_nir;
                case 0b10:
                  insn.itype = CSKY_ipush;
                case 0b11:
                  insn.itype = CSKY_ipop;
              }
              return 2;
            case 0b100: //pop
              insn.itype = CSKY_pop;
              //calculate list
              list1 = code & 0b1111;
              if (list1>8){
                printf("csky ana pop too large list of registers");
                return 2;
              }
              // if list1 = 0 kein r4-r15
              if (list1>0){
                insn.ops[0].type = o_reg;
                insn.ops[0].reg = 4;
                i = 1;
                if(list1>1){
                  insn.ops[1].type = o_reg;
                  insn.ops[1].reg = list1-1;
                  i = 2;
                } 
              }

              if((code>>4)&1){
                insn.ops[i].type = o_reg;
                insn.ops[i].reg = 15;
              }
              return 2;
              
            case 0b101: //bpop.h & bpop.w
              if ((code & 0b11) == 0b00){ //bpop.h
                insn.itype = CSKY_bpoph;
                insn.Op1.type = o_reg;
                insn.Op1.reg = (code>>2)&0b111;
                return 2;
              } else if ((code & 0b11) == 0b10) { //bpop.w
                insn.itype = CSKY_bpopw;
                insn.Op1.type = o_reg;
                insn.Op1.reg = (code>>2)&0b111;
                return 2;
              }
            case 0b110:
              insn.itype = CSKY_push;
              //calculate list
              list1 = code & 0b1111;
              if (list1>8){
                printf("csky ana pop too large list of registers");
                return 2;
              }
              // if list1 = 0 kein r4-r15
              if (list1>0){
                insn.ops[0].type = o_reg;
                insn.ops[0].reg = 4;
                i = 1;
                if(list1>1){
                  insn.ops[1].type = o_reg;
                  insn.ops[1].reg = list1-1;
                  i = 2;
                } 
              }
              if((code>>4)&1){
                insn.ops[i].type = o_reg;
                insn.ops[i].reg = 15;
              }

              return 2;
            case 0b111: //push.h & push.w
              if ((code & 0b11) == 0b00){ //push.h
                insn.itype = CSKY_bpoph;
                insn.Op1.type = o_reg;
                insn.Op1.reg = (code>>2)&0b111;
                return 2;
              } else if ((code & 0b11) == 0b10) { //push.w
                insn.itype = CSKY_bpopw;
                insn.Op1.type = o_reg;
                insn.Op1.reg = (code>>2)&0b111;
                return 2;
              }
              

          }
        case 0b0110://3bit opcode to 4bit opcode hack
        case 0b0111://addisp16_1
          insn.itype = CSKY_adisp16_1;
          imm = itype8_1_16(&insn, code);
          insn.Op2.value = imm<<2;
          return 2;
        case 0b1000://3bit opcode to 4 bit-opcode hack
        case 0b1001: //adi16_1
          insn.itype = CSKY_adi16_1;
          imm = itype8_1_16(&insn, code);
          insn.Op2.value = imm+1;
          return 2;
        case 0b1010://3bit opcode to 4 bit-opcode hack
        case 0b1011: //subi
          insn.itype = CSKY_subi1;
          imm = itype8_1_16(&insn, code);
          insn.Op2.value = imm+1;
          return 2;
        case 0b1100://3bit opcode to 4 bit-opcode hack
        case 0b1101: 
          insn.itype = CSKY_movi;
          imm = itype8_1_16(&insn, code);
          insn.Op2.value = imm;
          return 2;

        case 0b1110://3bit opcode to 4 bit-opcode hack
        case 0b1111: 
          switch ((code>>5)&0b111){
            case 0b000://cmphsi
              insn.itype = CSKY_cmphsi;
              imm = itype5_3_16(&insn, code);
              insn.Op2.value = imm+1;
              return 2;
            case 0b001://cmplti
              insn.itype = CSKY_cmplti;
              imm = itype5_3_16(&insn, code);
              insn.Op2.value = imm+1;
              return 2;
            case 0b010://cmpnei
              insn.itype = CSKY_cmpnei;
              imm = itype5_3_16(&insn, code);
              insn.Op2.value = imm;
              return 2;
            case 0b100://bclri16
              insn.itype = CSKY_bclri16;
              imm = itype5_3_16(&insn, code);
              insn.Op2.value = imm;
              return 2;
            case 0b101://bseti
              insn.itype = CSKY_bseti;
              imm = itype5_3_16(&insn, code);
              insn.Op2.value = imm;
              return 2;
            case 0b110://btsti
              insn.itype = CSKY_btsti;
              imm = itype5_3_16(&insn, code);
              insn.Op2.value = imm;
              return 2;
            case 0b111: //jmpix 
              insn.itype = CSKY_btsti;
              imm = itype5_3_16(&insn, code);
              insn.Op2.value = ((code & 0b11)*8)+16;
              return 2;
          }
        default://switch op4 for the 00 case
          break;  

      }
      //Jtype
      //Itype5_3
      //Itype7
      //Itype8_1
    case 1:
      //Itype3
      //Rtype2
      //Rtype3
      //Itype5_1
      switch (op4){
        case 0b0000:
        case 0b0001:
          insn.itype = CSKY_lsli;
          itype5_1_16(&insn, code);
          return 2;
        case 0b0010:
        case 0b0011:
          insn.itype = CSKY_lsri;
          itype5_1_16(&insn, code);
          return 2;
        case 0b0100:
        case 0b0101:
          insn.itype = CSKY_asri16;
          itype5_1_16(&insn, code);
          return 2;
        case 0b0110:
        case 0b0111:
          switch(code & 0b11) { //Match SOP
            case 0b00: //adu16_2
              insn.itype = CSKY_adu16_2;
              rtype3_16(&insn, code);
              return 2;
            case 0b01:
              insn.itype = CSKY_subu2;
              rtype3_16(&insn, code);
              return 2;
            case 0b10: //adi16_2
              insn.itype = CSKY_adi16_2;
              itype3_16(&insn, code);
              return 2;
            case 0b11: //subi16_2
              insn.itype = CSKY_subi2;
              itype3_16(&insn, code);
              return 2;
          }
        case 0b1000:
          switch (code & 0b11) { //Match SOP
            case 0b00: // addu_1
              insn.itype = CSKY_adu16_1;
              rtype2_2_16(&insn, code);
              return 2;
            case 0b01: //ADDC RType 2
              insn.itype = CSKY_adc16;
              rtype2_2_16(&insn, code);
              return 2;
            case 0b10:
              insn.itype = CSKY_subu1;
              rtype2_2_16(&insn, code);
              return 2;
            case 0b11:
              insn.itype = CSKY_subc;
              rtype2_2_16(&insn, code);
              return 2;
          }
        case 0b1001:
          switch(code & 0b11) { //Match SOP
            case 0b00: //cmphs
              insn.itype = CSKY_cmphs;
              rtype2_1_16(&insn, code);
              return 2;
            case 0b01: //cmplt
              insn.itype = CSKY_cmplt;
              rtype2_1_16(&insn, code);
              return 2;
            case 0b10: //cmpne
              insn.itype = CSKY_cmpne;
              rtype2_1_16(&insn, code);
              return 2;
            case 0b11:
              insn.itype = CSKY_mvcv;
              rtype2_2_16(&insn, code);
              insn.Op2.type = o_void;
              return 2;
          }
        case 0b1010:
          switch(code & 0b11) { //Match SOP
            case 0b00:
              insn.itype = CSKY_and16;
              rtype2_2_16(&insn, code);
              return 2;
            case 0b01:
              insn.itype = CSKY_andn16;
              rtype2_2_16(&insn, code);
              return 2;
            case 0b10:
              insn.itype = CSKY_tst;
              rtype2_1_16(&insn, code);
              return 2;
            case 0b11:
              insn.itype = CSKY_tstnbz;
              rtype2_2_16(&insn, code);
              insn.Op2.type = o_void;
              return 2;
          }
        case 0b1011:
          switch(code & 0b11) { //Match SOP
            case 0b00:
              insn.itype = CSKY_or;
              rtype2_2_16(&insn, code);
              return 2;
            case 0b01:
              insn.itype = CSKY_xor;
              rtype2_2_16(&insn, code);
              return 2;
            case 0b10:
              insn.itype = CSKY_nor;
              rtype2_2_16(&insn, code);
              if (insn.Op1.reg == insn.Op2.reg){
                insn.itype = CSKY_not;
              }
              return 2;
            case 0b11:
              insn.itype = CSKY_mov;
              //imm2 = (code>>2) & 0b1111;
              rtype2_2_16(&insn, code);
              return 2;
          }
        case 0b1100:
          switch(code & 0b11) { //Match SOP
            case 0b00:
              insn.itype = CSKY_lsl;
              rtype2_2_16(&insn, code);
              return 2;
            case 0b01:
              insn.itype = CSKY_lsr;
              rtype2_2_16(&insn, code);
              return 2;
            case 0b10:
              insn.itype = CSKY_asr16;
              rtype2_2_16(&insn, code);
              return 2;
            case 0b11:
              insn.itype = CSKY_rotl;
              rtype2_2_16(&insn, code);
              return 2;
          }
        case 0b1101:
          switch(code & 0b11) { //Match SOP
            case 0b00:
              insn.itype = CSKY_zextb;
              rtype2_2_16(&insn, code);
              return 2;
            case 0b01:
              insn.itype = CSKY_zexth;
              rtype2_2_16(&insn, code);
              return 2;
            case 0b10:
              insn.itype = CSKY_sextb;
              rtype2_2_16(&insn, code);
              return 2;
            case 0b11:
              insn.itype = CSKY_sexth;
              rtype2_2_16(&insn, code);
              return 2;
          }
        case 0b1110:
          switch(code & 0b11) { //Match SOP
            case 0b00:
              insn.itype = CSKY_jmp;
              insn.Op1.dtype = dt_word;
              insn.Op1.type = o_reg;
              insn.Op1.reg = (code>>2) & 0b1111;
              if (insn.Op1.reg == 15){
                insn.itype = CSKY_rts;
                insn.Op1.type = o_void;
              }
              return 2;
            case 0b01:
              insn.itype = CSKY_jsr;
              insn.Op1.dtype = dt_word;
              insn.Op1.type = o_reg;
              insn.Op1.reg = (code>>2) & 0b1111;
              return 2;
            case 0b10:
              insn.itype = CSKY_revb;
              rtype2_2_16(&insn, code);
              return 2;
            case 0b11:
              insn.itype = CSKY_revh;
              rtype2_2_16(&insn, code);
              return 2;
          }
        case 0b1111:
          switch(code & 0b11) { //Match SOP
            case 0b00:
              insn.itype = CSKY_mult;
              rtype2_2_16(&insn, code);
              return 2;
            case 0b01:
              insn.itype = CSKY_mulsh;
              rtype2_2_16(&insn, code);
              return 2;
          }

        default://switch op4 for the 01 case
          break;  
      }
    case 2:
      switch (op4){
        case 0b0000:
        case 0b0001: // ld16.b
          insn.itype = CSKY_ldb;
          rtype3_16(&insn, code);
          return 2;
        case 0b0010:
        case 0b0011: // ld16.w
          insn.itype = CSKY_ldw;
          rtype3_16(&insn, code);
          return 2;
        case 0b0100://ldh16 with two registers one imm
        case 0b0101://ldh16 with two registers one imm
          insn.itype = CSKY_ldh;
          imm = itype5_2_16(&insn, code);
          insn.Op3.value = imm<<2;
          return 2;
        case 0b0110: // ldh with one register (sp) two immediates
        case 0b0111: // ldh with one register (sp) two immediates
          insn.itype = CSKY_ldh;
          insn.Op1.dtype = dt_word;
          insn.Op1.type = o_reg;
          insn.Op1.reg = (code>>5) & 0b111;
          insn.Op2.dtype = dt_word;
          insn.Op2.type = o_reg;
          insn.Op2.reg = R14;
          insn.Op3.dtype = dt_word;
          insn.Op3.type = o_mem;
          imm3 = (code>>8) & 0b111;
          imm5 = code & 0b11111;
          insn.Op3.addr = (imm3<<5|imm5)<<2;
          return 2;
        case 0b1000:
        case 0b1001:
          insn.itype = CSKY_stb;
          imm = itype5_2_16(&insn, code);
          insn.Op3.value = imm;
          return 2;
        case 0b1010:
        case 0b1011:
          insn.itype = CSKY_sth;
          imm = itype5_2_16(&insn, code);
          insn.Op3.value = imm<<1;
          return 2;
        case 0b1100:
        case 0b1101:
          insn.itype = CSKY_stw;
          imm = itype5_2_16(&insn, code);
          insn.Op3.value = imm<<2;
          return 2;
        case 0b1110:
        case 0b1111:
          insn.itype = CSKY_stw;
          insn.Op1.dtype = dt_word;
          insn.Op1.type = o_reg;
          insn.Op1.reg = (code>>5) & 0b111;
          insn.Op2.dtype = dt_word;
          insn.Op2.type = o_reg;
          insn.Op2.reg = 14;
          insn.Op3.type = o_displ;
          imm3 = (code>>8) & 0b111;
          imm5 = (code & 0b11111)<<2;
          insn.Op3.addr = (imm3|imm5)<<2;
          return 2;
      }
      //Itype5_2
      //Itype8_2
    case 3:
      //This is a 32bit instruction not yet supported
      insn.itype = CSKY_32bit;
      insn.size = 4;
      //printf("32-bit or something\n");
      return 4;

  }
  insn.itype = CSKY_last;
  return 2;

}
