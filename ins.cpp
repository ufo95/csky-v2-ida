/*
 *      Interactive disassembler (IDA).
 *
 */

#include "csky.hpp"

const instruc_t Instructions[] =
{
  //16bit
  { "",           0                               },      // Z <- (Z) + (X) + C
  { "ADC",        CF_USE1|CF_USE2|CF_CHG1         },      // Z <- (Z) + (X) + C
  { "ADI",        CF_USE1|CF_CHG1                 },      // Z <- Z + (M)
  { "ADI",        CF_USE1|CF_USE2|CF_CHG1         },      // Z <- X + (M)
  { "ADISP",      CF_USE1|CF_USE2|CF_CHG1         },      // Z <- SP + (M)
  { "ADISP",      CF_USE1|CF_CHG1                 },      // SP<- SP + (M)
  { "ADU",        CF_USE1|CF_USE2|CF_CHG1         },      // Z <- Z + X
  { "ADU",        CF_USE1|CF_USE2|CF_USE3|CF_CHG1 },      // Z <- X + Y

  { "AND16",      CF_USE1|CF_USE2|CF_CHG1         },      // Z <- Z & X
  { "ANDN16",     CF_USE1|CF_USE2|CF_CHG1         },      // Z <- Z & !X

  { "ASR",        CF_USE1|CF_USE2|CF_CHG1         },      // Z <- Z >>> X[5:0]
  { "ASR",        CF_USE1|CF_USE2|CF_CHG1         },      // Z <- Z >>> M

  { "BCLRI",      CF_USE1|CF_CHG1                 },      // Z <- Z[M] bit clear immediate

  { "BF",         CF_USE1|CF_JUMP                 },      // PC<- PC + offset | PC + 2 
  { "BKPT",       CF_STOP                         },      //Breakpoint instruction
  
  { "BPOP.H",     CF_CHG1                         },      //if(BSP-2 < FP') R15<- next PC; PC <- SVBR-12; else BSP<- BSP-2; RZ<-MEM[BSP]
  { "BPOP.W",     CF_CHG1                         },      //if(BSP-4 < FP') R15<- next PC; PC <- SVBR-12; else BSP<- BSP-4; RZ<-MEM[BSP]
  { "BPUSH.H",    CF_USE1                         },      //if(BSP+2 > TOP) R15<- next PC; PC <- SVBR-12; else MEM[BSP]<- RZ[15:0]; BSP<-BSP+2
  { "BPUSH.W",    CF_USE1                         },      //if(BSP+4 > TOP) R15<- next PC; PC <- SVBR-12; else MEM[BSP]<- RZ[31:0]; BSP<-BSP+4
  
  { "BR",         CF_USE1|CF_JUMP                 },      //Unconditional Jump
  
  { "BSETI",      CF_USE1|CF_CHG1                 },      //Set bit in Z given via immediate

  { "BT",         CF_USE1|CF_JUMP                 },      //Jump if C == 1
  { "BTSTI",      CF_USE1|CF_JUMP                 },      // C <- RX[IMM5]

  { "CMPHS",      CF_USE1|CF_USE2                 },      // If RX >= RY: C<-1
  { "CMPHSI",     CF_USE1                         },      // If RX >= Immediate: C<-1
  { "CMPLT",      CF_USE1|CF_USE2                 },      // If RX <  RY: C<-1
  { "CMPLTI",     CF_USE1                         },      // If RX <  Immediate: C<-1
  { "CMPNE",      CF_USE1|CF_USE2                 },      // If RX != RY: C<-1
  { "CMPNEI",     CF_USE1                         },      // If RX != Immediate: C<-1
  
  { "IPOP",       0                               },      // POP R0-R3, R12, R13
  { "IPUSH",      0                               },      // PUSH R0-R3, R12, R13

  { "JUMP",       CF_USE1|CF_JUMP                 },      // jmp RX
  { "JUMPIX",     CF_USE1|CF_JUMP                 },      // PC <- SVBR+(RX&0FF)*IMM
  { "JSR",        CF_USE1|CF_JUMP                 },      // R15<-PC+4; PC<-RX&0xffffffffffe

  { "LD.B",       CF_CHG1|CF_USE2                 },      // RZ <- zero_extend(MEM[RX+offset]) byte
  { "LD.H",       CF_CHG1|CF_USE2                 },      // RZ <- zero_extend(MEM[RX+(offset<<1)]) halfword
  { "LD.W",       CF_CHG1|CF_USE2                 },      // RZ <- zero_extend(MEM[RX+(offset<<2)]) word
  { "LRW",        CF_CHG1                         },      // RZ <- zero_extend(MEM[RZ+(offset<<2)&0xfffffffc]) word
  
  { "LSL",        CF_CHG1|CF_USE1|CF_USE2|CF_SHFT },      // RZ <- RZ << RX[5:0]
  { "LSL",        CF_CHG1|CF_USE2|CF_USE3|CF_SHFT },      // RZ <- RX << RY[5:0]
  { "LSL",        CF_CHG1|CF_USE2|CF_SHFT         },      // RZ <- RX << IMM5

  { "LSR",        CF_CHG1|CF_USE1|CF_USE2|CF_SHFT },      // RZ <- RZ >> RX[5:0]
  { "LSR",        CF_CHG1|CF_USE2|CF_USE3|CF_SHFT },      // RZ <- RX >> RY[5:0]
  { "LSR",        CF_CHG1|CF_USE2|CF_SHFT         },      // RZ <- RX >> IMM5

  { "MOV",        CF_CHG1|CF_USE2                 },      // RZ <- RX
  { "MOVI",       CF_CHG1                         },      // RZ <- zero_extend(IMM8)

  { "MULSH",      CF_CHG1|CF_USE1|CF_USE2         },      // RZ <- RZ * RX (signed)
  { "MULT",       CF_CHG1|CF_USE1|CF_USE2         },      // RZ <- RZ * RX

  { "MVCV",       CF_CHG1                         },      // RZ <- (!C)

  { "NIE",        0                               },      // nesting interrupts enable
  { "NIR",        0                               },      // nesting interrupts return

  { "NOR",        CF_CHG1|CF_USE1|CF_USE2         },      // RZ <- !(RZ|RX)
  { "NOT",        CF_CHG1|CF_USE1                 },      // RZ <- !(RZ)
  { "OR",         CF_CHG1|CF_USE1|CF_USE2         },      // RZ <- RZ|RX

  { "POP",        0                               },      // pop reglist
  { "PUSH",       0                               },      // push reglist

  { "REVB",       CF_CHG1|CF_USE2                 },      // RZ <- bytewise reverse of RX
  { "REVH",       CF_CHG1|CF_USE2                 },      // RZ <- half-word byte-reverse
  
  { "ROTL",       CF_CHG1|CF_USE2|CF_SHFT         },      // RZ <- RZ<<<<RX[5:0]
  
  { "RTS",        CF_STOP                         },      // return from subprogram

  { "SEXTB",      CF_CHG1|CF_USE2                 },      // RZ <- sign_extend(RX[7:0])
  { "SEXTH",      CF_CHG1|CF_USE2                 },      // RZ <- sign_extend(RX[15:0])

  { "ST.B",       CF_USE1|CF_USE2                 },      // MEM[RX+zero_extend(offset)] <- RZ[7:0]
  { "ST.H",       CF_USE1|CF_USE2                 },      // MEM[RX+zero_extend(offset)] <- RZ[15:0]
  { "ST.W",       CF_USE1|CF_USE2                 },      // MEM[RX+zero_extend(offset)] <- RZ[31:0]

  { "SUBC",       CF_CHG1|CF_USE1|CF_USE2         },      // RZ <- RZ-RX-(!C), C<-borrow
  { "SUBI",       CF_CHG1|CF_USE1                 },      // RZ <- RZ-zero_extend(OIMM8)
  { "SUBI",       CF_CHG1|CF_USE1|CF_USE2         },      // RZ <- RX-zero_extend(OIMM3)
  { "SUBISP",     0                               },      // SP <- SP-zero_extend(IMM)
  { "SUBU",       CF_CHG1|CF_USE1|CF_USE2         },      // RZ <- RZ-RX
  { "SUBU",       CF_CHG1|CF_USE2|CF_USE3         },      // RZ <- RX-RY
  
  { "TST",        CF_USE1|CF_USE2                 },      // C <- RX & RY
  { "TSTNBZ",     CF_USE1                         },      // If no byte in RX equals to 0 -> set C

  { "XOR",        CF_CHG1|CF_USE1|CF_USE2         },      // RZ <- RZ^RX
  { "ZEXTB",      CF_CHG1|CF_USE1|CF_USE2         },      // RZ <- zero_extend(RX[7:0])
  { "ZEXTH",      CF_CHG1|CF_USE1|CF_USE2         },      // RZ <- zero_extend(RX[15:0])
  { "ZEXTW",      CF_CHG1|CF_USE1|CF_USE2         },      // RZ <- zero_extend(RX[31:0])

  { "32BIT",      0},

};

CASSERT(qnumber(Instructions) == CSKY_last);
