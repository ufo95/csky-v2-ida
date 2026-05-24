/*
 *      Interactive disassembler (IDA).
 *
 */

#include "csky.hpp"

void csky_t::handle_operand(const op_t &x, bool is_load, const insn_t &insn, bool *flow) const {
  dref_t xreftype;
  ea_t ea;
  switch (x.type)
  {
  case o_reg:
    break;
  case o_imm:
    xreftype = dr_O;
    //Set the immediate bit flag
    set_immd(insn.ea);
    if ( op_adds_xrefs(get_flags(insn.ea), x.n) )
      insn.add_off_drefs(x, xreftype, 0);
    break;
  case o_displ:
    xreftype = is_load ? dr_R : dr_W;
    //Set the immediate bit flag
    set_immd(insn.ea);
    if ( op_adds_xrefs(get_flags(insn.ea), x.n) )
      insn.add_off_drefs(x, xreftype, 0);
    break;
  case o_mem:
    ea = map_data_ea(insn, x);
    insn.create_op_data(ea, x);
    insn.add_dref(ea, x.offb, is_load ? dr_R : dr_W);
    create_xrefs_from(ea);
    break;
  case o_near:
    {
      ea = map_code_ea(insn, x);
      bool is_call = has_insn_feature(insn.itype, CF_CALL);
      if (ea >= 0x2ec && ea <= 0x2f4){
        printf("C Ref added: %x to ea: %x\n", insn.ea, ea);
      }
      insn.add_cref(ea, x.addr, is_call ? fl_CF : fl_JF );
      *flow = (insn.itype != CSKY_br);
    }
    break;  

  
  default:
    break;
  }
}

int csky_t::emu(const insn_t &insn) const {
  uint32 features = insn.get_canon_feature(ph);
  bool flow = ((features & CF_STOP) == 0);

  if ( features & CF_USE1 ) handle_operand(insn.Op1, 1, insn, &flow);
  if ( features & CF_USE2 ) handle_operand(insn.Op2, 1, insn, &flow);
  if ( features & CF_USE3 ) handle_operand(insn.Op3, 1, insn, &flow);
  if ( features & CF_CHG1 ) handle_operand(insn.Op1, 0, insn, &flow);
  if ( features & CF_CHG2 ) handle_operand(insn.Op2, 0, insn, &flow);
  if ( features & CF_CHG3 ) handle_operand(insn.Op3, 0, insn, &flow);

  if (flow){
    add_cref(insn.ea, insn.ea+insn.size, fl_F);
    if (insn.ea+insn.size >= 0x2ec && insn.ea+insn.size <= 0x2f4){
      printf("C Ref added via flow: %x\n", insn.ea);
    }
  }

  return 1;
}