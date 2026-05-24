/*
 *      Interactive disassembler (IDA).
 *
 */

#include "csky.hpp"

class out_csky_t : public outctx_t
{
  out_csky_t(void) = delete; // not used
public:
  bool out_operand(const op_t &x);
  void out_insn(void);
};
CASSERT(sizeof(out_csky_t) == sizeof(outctx_t));

DECLARE_OUT_FUNCS_WITHOUT_OUTMNEM(out_csky_t)

ea_t v = 0;

bool out_csky_t::out_operand(const op_t &x) {
  switch ( x.type) {
    case o_reg:
      char regs[5]; 
      qsnprintf(regs, 4, "r%d", x.reg);
      out_register(regs);
      break;
    case o_imm:
      out_symbol('#');
      out_value(x, 0);
      break;
    case o_displ:
      out_value(x, OOF_ADDR|OOF_NUMBER|OOFS_NOSIGN|OOFW_16|OOF_ZSTROFF);
      break;
    case o_mem:
      v = map_ea(insn, x, false);//TODO is_code fix
      if ( !out_name_expr(x, v, x.addr) ){
        out_value(x, OOF_ADDR|OOF_NUMBER|OOFS_NOSIGN|OOFW_16|OOF_ZSTROFF);
      }
      break;
    case o_near:
    case o_far:
      if ((insn.get_canon_feature(ph) & CF_JUMP)){
        v = map_ea(insn, x, true);
      } else {
        v = map_ea(insn, x, false);//TODO is_code fix
      }
      if ( !out_name_expr(x, v, x.addr) ){
        out_value(x, OOF_ADDR|OOF_NUMBER|OOFS_NOSIGN|OOFW_16|OOF_ZSTROFF);
      }
      break;
  }

  return 1;
}

void out_csky_t::out_insn(void){
  //out_char('H');

  out_mnemonic();
  //push/pop reglist korrekt printen
  if (insn.itype == CSKY_pop || insn.itype == CSKY_push){
    out_operand(insn.Op1);
    //r15 set
    if ((insn.Op2.type != o_void) && (insn.Op2.reg == 15 )) {
      out_symbol(',');
      out_char(' ');
      out_operand(insn.Op2);
    } else {
      if ( insn.Op2.type == o_reg ) {
        out_symbol('-');
        out_operand(insn.Op2);
        if (insn.Op3.type == o_reg) {
          out_symbol(',');
          out_char(' ');
          out_operand(insn.Op3);
        }
      }
    }
    flush_outbuf();
    return; //POP + PUSH
  }

//offset load/store coorect printing with brackets
  if (insn.itype == CSKY_ldb || insn.itype == CSKY_ldh || insn.itype == CSKY_ldw
    ||insn.itype == CSKY_stb || insn.itype == CSKY_sth || insn.itype == CSKY_stw ){
      out_operand(insn.Op1);
      out_symbol(',');
      out_char(' ');
      out_symbol('(');
      out_operand(insn.Op2);
      out_symbol(',');
      out_char(' ');
      out_operand(insn.Op3);
      out_symbol(')');
      flush_outbuf();
      return;
    }

  //TODO better
  if ( insn.Op1.type != o_void ) {
    out_operand(insn.Op1);
    if ( (insn.Op2.type != o_void) && (insn.Op3.type != o_displ) ) {
      out_symbol(',');
      out_char(' ');
      out_operand(insn.Op2);
      if ( insn.Op3.type != o_void ) {
        out_symbol(',');
        out_char(' ');
        out_operand(insn.Op3);
      }
    } else if ((insn.Op2.type != o_void) && (insn.Op3.type == o_displ)) {
      out_symbol(',');
      out_char(' ');
      out_char('(');
      out_operand(insn.Op2);
      out_symbol(',');
      out_char(' ');
      out_operand(insn.Op3);
      out_char(')');
    }
    
  }
  flush_outbuf();
}