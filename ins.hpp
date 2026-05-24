/*
 *      Interactive disassembler (IDA).
 *
 */

#ifndef __INSTRS_HPP
#define __INSTRS_HPP

extern const instruc_t Instructions[];

enum nameNum ENUM_SIZE(uint16)
{
  CSKY_null = 0,           // Unknown Operation

  // 16bit instructions

  CSKY_adc16,             // Z <- Z + X + C
  CSKY_adi16_1,           // Z <- Z + (M)
  CSKY_adi16_2,           // Z <- X + (M)
  CSKY_adisp16_1,         // Z <- SP + (M)
  CSKY_adisp16_2,         // SP<- SP + (M)
  CSKY_adu16_1,           // Z <- Z + X
  CSKY_adu16_2,           // Z <- X + Y
  
  CSKY_and16,             // Z <- Z & X
  CSKY_andn16,            // Z <- Z & !X
  
  CSKY_asr16,             // Z <- Z>>>X[5:0]
  CSKY_asri16,            // Z <- X>>>M
  
  CSKY_bclri16,            // Z <- Z[imm5] bit clear immediate
  
  CSKY_bf,                //PC <- PC + offset | PC + 2
  CSKY_bkpt,              //Breakpoint

  CSKY_bpoph,             //if(BSP-2 < FP') R15<- next PC; PC <- SVBR-12; else BSP<- BSP-2; RZ<-MEM[BSP]
  CSKY_bpopw,             //if(BSP-4 < FP') R15<- next PC; PC <- SVBR-12; else BSP<- BSP-4; RZ<-MEM[BSP]
  CSKY_bpushh,            //if(BSP+2 > TOP) R15<- next PC; PC <- SVBR-12; else MEM[BSP]<- RZ[15:0]; BSP<-BSP+2
  CSKY_bpushw,            //if(BSP+4 > TOP) R15<- next PC; PC <- SVBR-12; else MEM[BSP]<- RZ[31:0]; BSP<-BSP+4

  CSKY_br,                // Unconditional jump

  CSKY_bseti,             // Set Bit in register given by immediate

  CSKY_bt,                // Branch if C == 1
  CSKY_btsti,             // C <- RX[IMM5]

  CSKY_cmphs,             // if RX >= RY: C<-1
  CSKY_cmphsi,            // if RX >= Immediate: C<-1
  CSKY_cmplt,             // if RX <  RY: C<-1
  CSKY_cmplti,            // if RX <  Immediate: C<-1
  CSKY_cmpne,             // if RX != RY: C<-1
  CSKY_cmpnei,            // if RX != Immediate: C<-1

  CSKY_ipop,              // POP R0-R3, R12, R13
  CSKY_ipush,             // PUSH R0-R3, R12, R13
  
  CSKY_jmp,               // jmp rx
  CSKY_jmpix,             // PC <- SVBR+(RX&0FF)*IMM
  CSKY_jsr,               // Register Jump to Subprogram

  CSKY_ldb,               // RZ <- zero_extend(MEM[RX+offset]) byte
  CSKY_ldh,               // RZ <- zero_extend(MEM[RX+(offset<<1)]) halfword
  CSKY_ldw,               // RZ <- zero_extend(MEM[RX+(offset<<2)]) word
  CSKY_lrw,               // RZ <- zero_extend(MEM[PC+(offset<<2)&0xfffffffc])

  CSKY_lsl,               // RZ <- RZ << RX[5:0]
  CSKY_lsl2,              // RZ <- RX << RY[5:0]
  CSKY_lsli,              // RZ <- RX << IMM5

  CSKY_lsr,               // RZ <- RZ >> RX[5:0]
  CSKY_lsr2,              // RZ <- RX >> RY[5:0]
  CSKY_lsri,              // RZ <- RX >> IMM5

  CSKY_mov,               // RZ <- RX
  CSKY_movi,              // RZ <- IMM8

  CSKY_mulsh,             // RZ <- RZ * RX (signed)
  CSKY_mult,              // RZ <- RZ * RX
  
  CSKY_mvcv,              // RZ <- (!C)
  
  CSKY_nie,               // Interrupt nesting enable
  CSKY_nir,               // Interrupt nesting return

  CSKY_nor,               // RZ <- !(RZ|RX)
  CSKY_not,               // RZ <- !(RZ)
  CSKY_or,                // RZ <- RZ|RX

  CSKY_pop,               // pop reglist
  CSKY_push,              // push reglist

  CSKY_revb,              // RZ <- bytewise reverse of RX
  CSKY_revh,              // RZ <- half-word byte-reverse

  CSKY_rotl,              // RZ <- RZ <<<< RX[5:0]

  CSKY_rts,               // return from subprogram

  CSKY_sextb,             // RZ <- sign_extend(RX[7:0])
  CSKY_sexth,             // RZ <- sign_extend(RX[15:0])

  CSKY_stb,               // MEM[RX+zero_extend(offset)] <- RZ[7:0]
  CSKY_sth,               // MEM[RX+zero_extend(offset)] <- RZ[15:0]
  CSKY_stw,               // MEM[RX+zero_extend(offset)] <- RZ[31:0]

  CSKY_subc,              // RZ <- RZ-RX-(!C), C<-borrow
  CSKY_subi1,             // RZ <- RZ-zero_extend(OIMM8)
  CSKY_subi2,             // RZ <- RX-zero_extend(OIMM8)
  CSKY_subisp,            // SP <- SP-zero_extend(IMM)
  CSKY_subu1,             // RZ <- RZ-RX
  CSKY_subu2,             // RZ <- RX-RY

  CSKY_tst,               // C <- RX & RY
  CSKY_tstnbz,            // If no byte in RX equals to 0 -> set C

  CSKY_xor,               // RZ <- RZ ^ RX
  CSKY_zextb,             // RZ <- zero_extend(RX[7:0])
  CSKY_zexth,             // RZ <- zero_extend(RX[15:0])
  CSKY_zextw,             // RZ <- zero_extend(RX[31:0])

  CSKY_32bit,
  CSKY_last,
};

#endif
