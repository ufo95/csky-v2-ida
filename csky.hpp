/*
 *      Interactive disassembler (IDA).
 *
 */

#ifndef _csky_HPP
#define _csky_HPP

#include "../idaidp.hpp"
#include "ins.hpp"

struct csky_t : public procmod_t
{
  //bool is_cmos = false;     // is CMOS (otherwise, NMOS)

  virtual ssize_t idaapi on_event(ssize_t msgid, va_list va) override;
  int ana(insn_t *_insn);
  int emu(const insn_t &insn) const;
  void handle_operand(const op_t &x, bool isload, const insn_t &insn, bool *flow) const;

  //void header(outctx_t &ctx) const;
  //void segstart(outctx_t &ctx, segment_t *seg) const;
  //void footer(outctx_t &ctx) const;
};
extern int data_id;

// Is indirect memory reference?

#define indirect        auxpref

#define UAS_SECT        0x0002          // Segments are named .SECTION
#define UAS_NOSEG       0x0004          // No 'segment' directives
#define UAS_SELSG       0x0010          // Segment should be selected by its name
#define UAS_CDSEG       0x0080          // Only DSEG, CSEG, XSEG
#define UAS_NOENS       0x0200          // don't specify start addr in the .end directive
//------------------------------------------------------------------------
enum csky_registers {
        R0, R1, R2, R3, R4, R5, R6, R7, R8, R9, R10, R11, R12, R13,
        R14, //Stack pointer 
        R15, //Link register
        R16, R17, R18, R19, R20, R21, R22, R23, R24, R25, R26, R27,
        R28, // Base address register of data segment
        R29,
        R30, // Base address register of software vector
        R31};

//------------------------------------------------------------------------
int     idaapi ana(insn_t *insn);
int     idaapi emu(const insn_t &insn);
//void    idaapi assumes(outctx_t &ctx, ea_t ea);
//int     csky_opflags(const op_t &x);

//TODO: Maybe delete?
enum opFormat {
  Jtype, // Jump Type 00|OP4|Offset10
  Itype3, // 3-bit immediate operand 01|OP3|RX3|RZ3|IMM3|SOP2
  Itype5_1, // first variant of 5-bit immediate operand 01|OP3|RX3|RZ3|IMM5
  Itype5_2, // second variant of 5-bit immediate operand 10|OP3|RX3|RZ3|IMM5
  Itype5_3, // third variant of 5-bit immediate operand 00|OP3|RX3|SOP3|IMM5
  Itype7, // 7-bit immediate operand 00|OP4|IMM2|SOP3/RZ3|IMM5
  Itype8_1, // first variant of 8-bit immediate operand 00|OP3|RX3/RZ3|IMM8
  Itype8_2, // first variant of 8-bit immediate operand 10|OP3|IMM3|RY3|IMM5
  Rtype3, // 3-bit operand register 01|OP3|RX3|RZ3|RY3|SOP2
  Rtype2, // 2-bit operand register 01|OP4|RZ4/RY4|RX4|SOP2
};
#endif
