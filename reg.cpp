/*
 *      Interactive disassembler (IDA).
 *
 */

#include "csky.hpp"
int data_id;

//--------------------------------------------------------------------------
static const char *const regnames[] =
{
  "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10",
  "R11", "R12", "R13", "R14", "R15", "R16", "R17", "R18", "R19",
  "R20", "R21", "R22", "R23", "R24", "R25", "R26", "R27", "R28", "R29",
  "R30", "R31"
};

//----------------------------------------------------------------------
// This old-style callback only returns the processor module object.
static ssize_t idaapi notify(void *, int msgid, va_list)
{
  printf("Csky notified: %d\n", msgid);
  if ( msgid == processor_t::ev_get_procmod )
    return size_t(SET_MODULE_DATA(csky_t));
  return 0;
}

//----------------------------------------------------------------------
ssize_t idaapi csky_t::on_event(ssize_t msgid, va_list va)
{ 
  //printf("Csky On event: %d\n", msgid);
  switch ( msgid )
  {
    case processor_t::ev_ana_insn:
      {
        insn_t *out = va_arg(va, insn_t *);
        return ana(out);
      }

    case processor_t::ev_emu_insn:
      {
        const insn_t *insn = va_arg(va, const insn_t *);
        return emu(*insn) ? 1 : -1;
      }

    case processor_t::ev_out_insn:
      {
        outctx_t *ctx = va_arg(va, outctx_t *);
        out_insn(*ctx);
        return 1;
      }

    default:
      break;
  }
  return 0;
}

//-----------------------------------------------------------------------
//      PseudoSam
//-----------------------------------------------------------------------
static const char *const ps_headers[] =
{
  ".code",
  nullptr
};

static const asm_t csky_asm =
{
  AS_COLON|AS_N2CHR|ASH_HEXF3|ASD_DECF0|ASB_BINF3|ASO_OCTF0|AS_ONEDUP,
  0,
  "CSKY Assembler",
  0,
  nullptr,   // header lines
  ".org",       // org
  ".exit",      // end

  ";",          // comment string
  '"',          // string delimiter
  '\'',         // char delimiter
  "\"'",        // special symbols in char and string constants

  ".db",        // ascii string directive
  ".db",        // byte directive
  ".dw",        // word directive
  ".dd",        // double words
  nullptr,         // no qwords
  nullptr,         // oword  (16 bytes)
  nullptr,         // float  (4 bytes)
  nullptr,         // double (8 bytes)
  nullptr,         // tbyte  (10/12 bytes)
  nullptr,         // packed decimal real
  nullptr,         // arrays (#h,#d,#v,#s(...)
  ".byte %s",   // uninited arrays
  ".equ",       // equ
  nullptr,         // 'seg' prefix (example: push seg seg001)
  nullptr,         // current IP (instruction pointer)
  nullptr,         // func_header
  nullptr,         // func_footer
  nullptr,         // "public" name keyword
  nullptr,         // "weak"   name keyword
  nullptr,         // "extrn"  name keyword
  nullptr,         // "comm" (communal variable)
  nullptr,         // get_type_name
  nullptr,         // "align" keyword
  '(', ')',     // lbrace, rbrace
  nullptr,         // mod
  "&",          // and
  "|",          // or
  "^",          // xor
  "~",          // not
  "<<",         // shl
  ">>",         // shr
  nullptr,         // sizeof
};

static const asm_t *const asms[] = { &csky_asm, nullptr };
//-----------------------------------------------------------------------
#define FAMILY "CSKY series:"
static const char *const shnames[] = { "TODO shname1", nullptr };
static const char *const lnames[] = { FAMILY, nullptr };

//--------------------------------------------------------------------------
static const uchar retcode_1[] = { 0x78, 0x3c };
static const uchar retcode_2[] = { 0xe8, 0xcf, 0x00, 0x00 };

static const bytes_t retcodes[] =
{
  { sizeof(retcode_1), retcode_1 },
  { sizeof(retcode_2), retcode_2 },
  { 0, nullptr }
};


//-----------------------------------------------------------------------
//      Processor Definition
//-----------------------------------------------------------------------
processor_t LPH =
{
  IDP_INTERFACE_VERSION,  // version
  0x8111,              // id
  PR_USE32,               // flag
  0,                      // flag2
  8,                      // 8 bits in a byte for code segments
  8,                      // 8 bits in a byte for other segments

  shnames,
  lnames,

  asms,

  notify,

  regnames,             // Register names
  qnumber(regnames),    // Number of registers

  R28,                  // first
  R29,                 // last
  16,                    // size of a segment register
  R28,R29,

  nullptr,                 // No known code start sequences
  nullptr,             //retcodes

  0, CSKY_last,
  Instructions,         // instruc
};

