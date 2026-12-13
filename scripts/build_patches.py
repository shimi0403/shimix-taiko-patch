import argparse, os, struct

DEFAULT_OUT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_ROOT = DEFAULT_OUT_ROOT
GAME_DIR_NAME = 'Taiko no Tatsujin Rhythm Festival'

# --- Minimal verified ARM64 encoder helpers ---
def enc_b(pc, target, link=False):
    diff = target - pc
    assert diff % 4 == 0, f"Unaligned branch {pc:#x} -> {target:#x}"
    imm26 = diff >> 2
    assert -(1 << 25) <= imm26 < (1 << 25), f"Branch out of range: {diff}"
    op = 0x94000000 if link else 0x14000000
    return op | (imm26 & 0x03FFFFFF)

def enc_cbz(pc, rt, target, is_nz=False, is64=False):
    diff = target - pc
    assert diff % 4 == 0
    imm19 = diff >> 2
    assert -(1 << 18) <= imm19 < (1 << 18)
    sf = 1 if is64 else 0
    op = 1 if is_nz else 0
    return (sf << 31) | (0x34 << 24) | (op << 24) | ((imm19 & 0x7FFFF) << 5) | (rt & 31)

def enc_tbz(pc, rt, bit, target, is_nz=False):
    diff = target - pc
    assert diff % 4 == 0
    imm14 = diff >> 2
    assert -(1 << 13) <= imm14 < (1 << 13)
    b5 = (bit >> 5) & 1
    b40 = bit & 0x1F
    op = 1 if is_nz else 0
    return (b5 << 31) | (0x36 << 24) | (op << 24) | (b40 << 19) | ((imm14 & 0x3FFF) << 5) | (rt & 31)

def enc_b_cond(pc, cond_code, target):
    diff = target - pc
    assert diff % 4 == 0
    imm19 = diff >> 2
    assert -(1 << 18) <= imm19 < (1 << 18)
    return 0x54000000 | ((imm19 & 0x7FFFF) << 5) | (cond_code & 0xF)

def enc_mov_reg32(rd, rm):
    return 0x2A0003E0 | ((rm & 31) << 16) | (rd & 31)

def enc_mov_reg64(rd, rm):
    return 0xAA0003E0 | ((rm & 31) << 16) | (rd & 31)

def enc_movz32(rd, imm16):
    assert 0 <= imm16 <= 0xFFFF
    return 0x52800000 | (imm16 << 5) | (rd & 31)

def enc_movz32_lsl16(rd, imm16):
    assert 0 <= imm16 <= 0xFFFF
    return 0x52A00000 | (imm16 << 5) | (rd & 31)

def enc_cmp_imm_lsl12(rn, imm12, is64=False):
    assert 0 <= imm12 <= 0xFFF
    sf = 1 if is64 else 0
    return (sf << 31) | 0x71400000 | (imm12 << 10) | ((rn & 31) << 5) | 31

def enc_adr(pc, rd, target):
    diff = target - pc
    assert -(1 << 20) <= diff < (1 << 20), f"ADR out of range: {diff}"
    immlo = diff & 3
    immhi = (diff >> 2) & 0x7FFFF
    return 0x10000000 | (immlo << 29) | (immhi << 5) | (rd & 31)

def enc_sub_imm32(rd, rn, imm12):
    assert 0 <= imm12 <= 0xFFF
    return 0x51000000 | (imm12 << 10) | ((rn & 31) << 5) | (rd & 31)

def enc_add_reg32(rd, rn, rm):
    return 0x0B000000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)

def enc_add_imm64(rd, rn, imm12):
    assert 0 <= imm12 <= 0xFFF
    return 0x91000000 | (imm12 << 10) | ((rn & 31) << 5) | (rd & 31)

def enc_cmp_imm32(rn, imm12):
    assert 0 <= imm12 <= 0xFFF
    return 0x71000000 | (imm12 << 10) | ((rn & 31) << 5) | 31

def enc_cmn_imm32(rn, imm12):
    assert 0 <= imm12 <= 0xFFF
    return 0x31000000 | (imm12 << 10) | ((rn & 31) << 5) | 31

def enc_clear_bit32(rd, rn, bit):
    assert 0 <= bit < 32
    # AND (immediate) 32-bit for ~(1 << bit): imms=30 gives 0x7FFFFFFF (zero at bit 31); ROR by (31 - bit) moves zero to bit
    immr = (31 - bit) & 31
    imms = 30
    return 0x12000000 | (immr << 16) | (imms << 10) | ((rn & 31) << 5) | (rd & 31)

def enc_stp_pre64(rt, rt2, rn, offset):
    assert offset % 8 == 0 and -512 <= offset <= 504
    imm7 = (offset // 8) & 0x7F
    return 0xA9800000 | (imm7 << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt & 31)

def enc_stp_off64(rt, rt2, rn, offset):
    assert offset % 8 == 0 and -512 <= offset <= 504
    imm7 = (offset // 8) & 0x7F
    return 0xA9000000 | (imm7 << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt & 31)

def enc_ldp_post64(rt, rt2, rn, offset):
    assert offset % 8 == 0 and -512 <= offset <= 504
    imm7 = (offset // 8) & 0x7F
    return 0xA8C00000 | (imm7 << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt & 31)

def enc_ldp_off64(rt, rt2, rn, offset):
    assert offset % 8 == 0 and -512 <= offset <= 504
    imm7 = (offset // 8) & 0x7F
    return 0xA9400000 | (imm7 << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt & 31)

def enc_str64(rt, rn, offset):
    assert offset % 8 == 0 and 0 <= offset < 0x8000
    imm12 = offset // 8
    return 0xF9000000 | (imm12 << 10) | ((rn & 31) << 5) | (rt & 31)

def enc_ldr64(rt, rn, offset):
    assert offset % 8 == 0 and 0 <= offset < 0x8000
    imm12 = offset // 8
    return 0xF9400000 | (imm12 << 10) | ((rn & 31) << 5) | (rt & 31)

def enc_str32(rt, rn, offset):
    assert offset % 4 == 0 and 0 <= offset < 0x4000
    imm12 = offset // 4
    return 0xB9000000 | (imm12 << 10) | ((rn & 31) << 5) | (rt & 31)

def enc_ldr32(rt, rn, offset):
    assert offset % 4 == 0 and 0 <= offset < 0x4000
    imm12 = offset // 4
    return 0xB9400000 | (imm12 << 10) | ((rn & 31) << 5) | (rt & 31)

def enc_strb(rt, rn, offset):
    assert 0 <= offset <= 0xFFF
    return 0x39000000 | (offset << 10) | ((rn & 31) << 5) | (rt & 31)

def enc_ldrb(rt, rn, offset):
    assert 0 <= offset <= 0xFFF
    return 0x39400000 | (offset << 10) | ((rn & 31) << 5) | (rt & 31)

def assemble(base_addr: int, ops) -> bytes:
    """Two-pass ARM64 micro-assembler for @label resolution."""
    labels = {}
    pc = base_addr
    for name, _ in ops:
        if name.startswith('@'):
            labels[name[1:]] = pc
        else:
            pc += 4
    words = []
    pc = base_addr
    for name, fn in ops:
        if not name.startswith('@'):
            words.append(fn(pc, labels))
            pc += 4
    return b''.join(struct.pack('<I', w) for w in words)

FMOV_S0_WZR_WORD = 0x1E2703E0
FMOV_S0_WZR = struct.pack('<I', FMOV_S0_WZR_WORD)
FMOV_S1_WZR = struct.pack('<I', 0x1E2703E1)
FMOV_S8_WZR = struct.pack('<I', 0x1E2703E8)
RET_INSN = struct.pack('<I', 0xD65F03C0)
SUB_SP_50 = 0xD10143FF
NOP = b'\x1f\x20\x03\xd5'
RET_TRUE = bytes.fromhex('20008052C0035FD6') # mov w0, #1; ret
RET_FALSE = bytes.fromhex('00008052C0035FD6') # mov w0, #0; ret
FALSE_OUT_RET0 = bytes.fromhex('600000B41F00003900008052C0035FD6') # cbz x0,+12; strb wzr,[x0]; mov w0,#0; ret (null-safe; Result=0, *out=false)
RET_27C = bytes.fromhex('804F80D2C0035FD6') # mov x0,#0x27C; ret (nn::account "network service account unavailable" Result)

# --- Build Better Big Hit Cave (TNS2.VibrationTest$$UpdateInput host) ---
def build_bighit_cave(A):
    ops = [
        ('mov_w1_w0',   lambda pc, L: enc_mov_reg32(1, 0)),
        ('cbz_fast',    lambda pc, L: enc_cbz(pc, 0, L['done_fast'], is_nz=False, is64=False)),
        ('stp_frame',   lambda pc, L: enc_stp_pre64(29, 30, 31, -0x20)),
        ('str_w1',      lambda pc, L: enc_str32(1, 31, 0x10)),
        ('mov_x0_xzr',  lambda pc, L: enc_mov_reg64(0, 31)),
        ('bl_global',   lambda pc, L: enc_b(pc, A['global_instance'], link=True)),
        ('cbz_1',       lambda pc, L: enc_cbz(pc, 0, L['done_pop'], is_nz=False, is64=True)),
        ('mov_x1_xzr1', lambda pc, L: enc_mov_reg64(1, 31)),
        ('bl_ensomgr',  lambda pc, L: enc_b(pc, A['enso_mgr'], link=True)),
        ('cbz_2',       lambda pc, L: enc_cbz(pc, 0, L['done_pop'], is_nz=False, is64=True)),
        ('mov_x1_xzr2', lambda pc, L: enc_mov_reg64(1, 31)),
        ('bl_settings', lambda pc, L: enc_b(pc, A['settings_getter'], link=True)),
        ('cbz_3',       lambda pc, L: enc_cbz(pc, 0, L['done_pop'], is_nz=False, is64=True)),
        ('ldrb_type',   lambda pc, L: enc_ldrb(8, 0, 0x2C)),
        ('sub_online',  lambda pc, L: enc_sub_imm32(8, 8, 6)),
        ('cmp_online',  lambda pc, L: enc_cmp_imm32(8, 3)),
        ('bls_online',  lambda pc, L: enc_b_cond(pc, 9, L['done_pop'])), # 9 = LS
        ('ldr_w1',      lambda pc, L: enc_ldr32(1, 31, 0x10)),
        ('tbz_don',     lambda pc, L: enc_tbz(pc, 1, 4, L['check_katsu'], is_nz=False)),
        ('bic_don',     lambda pc, L: enc_clear_bit32(1, 1, 4)), # and w1, w1, #0xffffffef
        ('orr_don',     lambda pc, L: 0x32000021),                 # orr w1, w1, #1
        ('@check_katsu', None),
        ('tbz_katsu',   lambda pc, L: enc_tbz(pc, 1, 5, L['done_ret'], is_nz=False)),
        ('bic_katsu',   lambda pc, L: enc_clear_bit32(1, 1, 5)), # and w1, w1, #0xffffffdf
        ('orr_katsu',   lambda pc, L: 0x321F0021),                 # orr w1, w1, #2
        ('b_ret',       lambda pc, L: enc_b(pc, L['done_ret'], link=False)),
        ('@done_pop',   None),
        ('ldr_w1_pop',  lambda pc, L: enc_ldr32(1, 31, 0x10)),
        ('@done_ret',   None),
        ('ldp_frame',   lambda pc, L: enc_ldp_post64(29, 30, 31, 0x20)),
        ('@done_fast',  None),
        ('ret',         lambda pc, L: 0xD65F03C0),
    ]
    return assemble(A['cave_bighit'], ops)

# --- Build MainMenu Auto-Jump Cave (same VibrationTest host function) ---
def build_songselect_cave(A, training_off: int) -> bytes:
    cave_addr = A['cave_songselect']
    ops = [
        ('stp_frame',   lambda pc, L: enc_stp_pre64(29, 30, 31, -0x30)),
        ('stp_save',    lambda pc, L: enc_stp_off64(19, 20, 31, 0x10)),
        ('str_x21',     lambda pc, L: enc_str64(21, 31, 0x20)),
        # Preserve original call: TNS2.MonoBehaviourBase$$OnUpdate(x0=this, x1=null)
        ('bl_orig',     lambda pc, L: enc_b(pc, A['mono_onupdate'], link=True)),
        # x19 = Global.Instance
        ('mov_x0_xzr1', lambda pc, L: enc_mov_reg64(0, 31)),
        ('bl_global',   lambda pc, L: enc_b(pc, A['global_instance'], link=True)),
        ('cbz_glob',    lambda pc, L: enc_cbz(pc, 0, L['done'], is_nz=False, is64=True)),
        ('mov_x19_x0',  lambda pc, L: enc_mov_reg64(19, 0)),
        # x20 = TransitionMgr; guard against already transitioning or queued reserve
        ('mov_x1_xzr1', lambda pc, L: enc_mov_reg64(1, 31)),
        ('bl_tmgr',     lambda pc, L: enc_b(pc, A['transition_mgr_getter'], link=True)),
        ('cbz_tmgr',    lambda pc, L: enc_cbz(pc, 0, L['done'], is_nz=False, is64=True)),
        ('mov_x20_x0',  lambda pc, L: enc_mov_reg64(20, 0)),
        ('ldr_tstate',  lambda pc, L: enc_ldr32(8, 20, 0x20)),
        ('cbnz_tstate', lambda pc, L: enc_cbz(pc, 8, L['done'], is_nz=True, is64=False)),
        ('ldr_tlist',   lambda pc, L: enc_ldr64(8, 20, 0x18)),
        ('cbz_tlist',   lambda pc, L: enc_cbz(pc, 8, L['done'], is_nz=False, is64=True)),
        ('ldr_tcnt',    lambda pc, L: enc_ldr32(8, 8, 0x18)),
        ('cbnz_tcnt',   lambda pc, L: enc_cbz(pc, 8, L['done'], is_nz=True, is64=False)),
        # Only auto-jump when entering MainMenu from Title (3) or FuriFuriExplanation (67)
        ('mov_x0_x19',  lambda pc, L: enc_mov_reg64(0, 19)),
        ('mov_x1_xzr2', lambda pc, L: enc_mov_reg64(1, 31)),
        ('bl_smgr',     lambda pc, L: enc_b(pc, A['scene_ctrl_mgr_getter'], link=True)),
        ('cbz_smgr',    lambda pc, L: enc_cbz(pc, 0, L['done'], is_nz=False, is64=True)),
        ('ldr_prev',    lambda pc, L: enc_ldr64(21, 0, 0x20)), # SceneControllerManager.prevSceneName_
        ('cbz_prev',    lambda pc, L: enc_cbz(pc, 21, L['done'], is_nz=False, is64=True)),
        ('mov_title',   lambda pc, L: enc_movz32(0, 3)),        # SceneDefine.Types.Title = 3
        ('mov_x1_xzr3', lambda pc, L: enc_mov_reg64(1, 31)),
        ('bl_name1',    lambda pc, L: enc_b(pc, A['to_scene_name'], link=True)),
        ('mov_x1_n1',   lambda pc, L: enc_mov_reg64(1, 0)),
        ('mov_x0_p1',   lambda pc, L: enc_mov_reg64(0, 21)),
        ('mov_x2_xzr1', lambda pc, L: enc_mov_reg64(2, 31)),
        ('bl_eq1',      lambda pc, L: enc_b(pc, A['string_equals'], link=True)),
        ('tbnz_title',  lambda pc, L: enc_tbz(pc, 0, 0, L['do_jump'], is_nz=True)),
        ('mov_furi',    lambda pc, L: enc_movz32(0, 67)),       # SceneDefine.Types.FuriFuriExplanation = 67
        ('mov_x1_xzr4', lambda pc, L: enc_mov_reg64(1, 31)),
        ('bl_name2',    lambda pc, L: enc_b(pc, A['to_scene_name'], link=True)),
        ('mov_x1_n2',   lambda pc, L: enc_mov_reg64(1, 0)),
        ('mov_x0_p2',   lambda pc, L: enc_mov_reg64(0, 21)),
        ('mov_x2_xzr2', lambda pc, L: enc_mov_reg64(2, 31)),
        ('bl_eq2',      lambda pc, L: enc_b(pc, A['string_equals'], link=True)),
        ('tbz_furi',    lambda pc, L: enc_tbz(pc, 0, 0, L['done'], is_nz=False)),
        ('@do_jump',    None),
        # EntranceFocusAccessor.RegistConnectedInfo(null, playerNum=1, connectedNum=1, null)
        ('mov_x0_xzr2', lambda pc, L: enc_mov_reg64(0, 31)),
        ('mov_w1_1',    lambda pc, L: enc_movz32(1, 1)),
        ('mov_w2_1',    lambda pc, L: enc_movz32(2, 1)),
        ('mov_x3_xzr1', lambda pc, L: enc_mov_reg64(3, 31)),
        ('bl_reg',      lambda pc, L: enc_b(pc, A['regist_connected_info'], link=True)),
        ('mov_x0_x19b', lambda pc, L: enc_mov_reg64(0, 19)),
        ('mov_x1_xzr5', lambda pc, L: enc_mov_reg64(1, 31)),
        ('bl_edmgr',    lambda pc, L: enc_b(pc, A['enso_mgr'], link=True)),
        ('cbz_edmgr',   lambda pc, L: enc_cbz(pc, 0, L['done'], is_nz=False, is64=True)),
        ('strb_train',  lambda pc, L: enc_strb(31, 0, training_off)), # EnsoDataMgr.training_ = false (0x91 on 6.2.0, 0x99 on 7.0.0)
        ('mov_x1_xzr6', lambda pc, L: enc_mov_reg64(1, 31)),
        ('bl_settings', lambda pc, L: enc_b(pc, A['settings_getter'], link=True)),
        ('cbz_settings', lambda pc, L: enc_cbz(pc, 0, L['done'], is_nz=False, is64=True)),
        ('strb_etype',  lambda pc, L: enc_strb(31, 0, 0x2C)), # EnsoType.Normal = 0
        ('mov_w8_1',    lambda pc, L: enc_movz32(8, 1)),
        ('str_pnum',    lambda pc, L: enc_str32(8, 0, 0x18)), # Settings.playerNum_ = 1
        ('mov_x0_xzr3', lambda pc, L: enc_mov_reg64(0, 31)),
        ('bl_initsong', lambda pc, L: enc_b(pc, A['init_song_select'], link=True)), # EnsoResultBase$$InitializeSongSelect
        ('mov_w0_0',    lambda pc, L: enc_movz32(0, 0)),
        ('mov_x1_xzr7', lambda pc, L: enc_mov_reg64(1, 31)),
        ('bl_getss',    lambda pc, L: enc_b(pc, A['get_songselect_name'], link=True)), # SceneDefine$$GetEnsoSongSelectName(0)
        ('mov_x1_tgt',  lambda pc, L: enc_mov_reg64(1, 0)),
        ('mov_x0_x20',  lambda pc, L: enc_mov_reg64(0, 20)),
        ('fmov_s0_0',   lambda pc, L: FMOV_S0_WZR_WORD),
        ('mov_w2_103',  lambda pc, L: enc_movz32(2, 0x103)),
        ('mov_x3_xzr2', lambda pc, L: enc_mov_reg64(3, 31)),
        ('bl_chgmenu',  lambda pc, L: enc_b(pc, A['change_menu_scene'], link=True)), # TransitionManager$$ChangeMenuScene
        ('@done',       None),
        ('ldr_x21',     lambda pc, L: enc_ldr64(21, 31, 0x20)),
        ('ldp_save',    lambda pc, L: enc_ldp_off64(19, 20, 31, 0x10)),
        ('ldp_frame',   lambda pc, L: enc_ldp_post64(29, 30, 31, 0x30)),
        ('ret',         lambda pc, L: 0xD65F03C0),
    ]

    return assemble(cave_addr, ops)

def build_crownpoint_patch(A) -> bytes:
    # In-place replacement of TNS2.UserInformation$$CrownPoint (320B on all 4 builds):
    # mirrors PresenterCrownResultController.OnHide without opening the dialog.
    ops = [
        ('stp_frame',   lambda pc, L: enc_stp_pre64(29, 30, 31, -0x30)),
        ('stp_19_20',   lambda pc, L: enc_stp_off64(19, 20, 31, 0x10)),
        ('stp_21_22',   lambda pc, L: enc_stp_off64(21, 22, 31, 0x20)),
        ('ldr_data',    lambda pc, L: enc_ldr64(19, 0, 0x30)),             # x19 = this.data_
        ('cbz_data',    lambda pc, L: enc_cbz(pc, 19, L['done'], is_nz=False, is64=True)),
        ('ldr_args',    lambda pc, L: enc_ldr64(8, 19, 0x18)),             # x8 = data_.crownPointArgs_
        ('cbz_args',    lambda pc, L: enc_cbz(pc, 8, L['done'], is_nz=False, is64=True)),
        ('ldr_total',   lambda pc, L: enc_ldr32(21, 8, 0x30)),             # w21 = args.newTotal
        ('mov_x0_z1',   lambda pc, L: enc_mov_reg64(0, 31)),
        ('bl_global',   lambda pc, L: enc_b(pc, A['global_instance'], link=True)),
        ('cbz_glob',    lambda pc, L: enc_cbz(pc, 0, L['clear_done'], is_nz=False, is64=True)),
        ('mov_x1_z1',   lambda pc, L: enc_mov_reg64(1, 31)),
        ('bl_sdm',      lambda pc, L: enc_b(pc, A['save_data_mgr_getter'], link=True)),
        ('cbz_sdm',     lambda pc, L: enc_cbz(pc, 0, L['clear_done'], is_nz=False, is64=True)),
        ('mov_x20_sdm', lambda pc, L: enc_mov_reg64(20, 0)),               # x20 = SaveDataMgr
        ('mov_w1_0a',   lambda pc, L: enc_movz32(1, 0)),
        ('mov_x2_z1',   lambda pc, L: enc_mov_reg64(2, 31)),
        ('bl_getud',    lambda pc, L: enc_b(pc, A['get_user_data'], link=True)),
        ('cbz_ud',      lambda pc, L: enc_cbz(pc, 0, L['clear_done'], is_nz=False, is64=True)),
        ('ldr_erec',    lambda pc, L: enc_ldr64(8, 0, 0x70)),              # x8 = userData.ensoRecorder_
        ('cbz_erec',    lambda pc, L: enc_cbz(pc, 8, L['clear_done'], is_nz=False, is64=True)),
        ('ldr_list',    lambda pc, L: enc_ldr64(8, 8, 0x18)),              # x8 = List<PlayRecorderBase>
        ('cbz_list',    lambda pc, L: enc_cbz(pc, 8, L['clear_done'], is_nz=False, is64=True)),
        ('ldr_size',    lambda pc, L: enc_ldr32(9, 8, 0x18)),              # w9 = list._size
        ('cmp_size',    lambda pc, L: enc_cmp_imm32(9, 3)),                # need _size > 3 (index 3)
        ('ble_size',    lambda pc, L: enc_b_cond(pc, 13, L['clear_done'])),# 13 = LE
        ('ldr_items',   lambda pc, L: enc_ldr64(8, 8, 0x10)),              # x8 = list._items
        ('cbz_items',   lambda pc, L: enc_cbz(pc, 8, L['clear_done'], is_nz=False, is64=True)),
        ('ldr_nrec',    lambda pc, L: enc_ldr64(22, 8, 0x38)),             # x22 = items[3] (NormalPlayRecorder)
        ('cbz_nrec',    lambda pc, L: enc_cbz(pc, 22, L['clear_done'], is_nz=False, is64=True)),
        ('mov_w0_tot',  lambda pc, L: enc_mov_reg32(0, 21)),
        ('mov_x1_z2',   lambda pc, L: enc_mov_reg64(1, 31)),
        ('bl_chkcp',    lambda pc, L: enc_b(pc, A['check_crown_point'], link=True)),
        ('mov_x0_nrec', lambda pc, L: enc_mov_reg64(0, 22)),
        ('mov_w1_tot',  lambda pc, L: enc_mov_reg32(1, 21)),
        ('mov_x2_z2',   lambda pc, L: enc_mov_reg64(2, 31)),
        ('bl_savcp',    lambda pc, L: enc_b(pc, A['save_crown_point'], link=True)),
        ('mov_x0_sdm',  lambda pc, L: enc_mov_reg64(0, 20)),
        ('mov_w1_0b',   lambda pc, L: enc_movz32(1, 0)),
        ('mov_x2_z3',   lambda pc, L: enc_mov_reg64(2, 31)),
        ('bl_save',     lambda pc, L: enc_b(pc, A['save_data_save'], link=True)),
        ('@clear_done', None),
        ('str_clr',     lambda pc, L: enc_str64(31, 19, 0x18)),            # data_.crownPointArgs_ = null
        ('@done',       None),
        ('mov_w0_1',    lambda pc, L: enc_movz32(0, 1)),
        ('ldp_21_22',   lambda pc, L: enc_ldp_off64(21, 22, 31, 0x20)),
        ('ldp_19_20',   lambda pc, L: enc_ldp_off64(19, 20, 31, 0x10)),
        ('ldp_frame',   lambda pc, L: enc_ldp_post64(29, 30, 31, 0x30)),
        ('ret',         lambda pc, L: 0xD65F03C0),
    ]
    code = assemble(A['crown_ret'], ops)
    assert len(code) <= 0x140, f'CrownPoint patch exceeds 320B: {len(code)}'
    return code

def build_coinexp_patch(A) -> bytes:
    # In-place replacement of TNS2.UserInformation$$CoinAndExp (736B on all 4 builds):
    # mirrors PresenterCoinAndExpWindowController.OnHide for every player without opening the dialog.
    ops = [
        ('stp_frame',   lambda pc, L: enc_stp_pre64(29, 30, 31, -0x50)),
        ('stp_19_20',   lambda pc, L: enc_stp_off64(19, 20, 31, 0x10)),
        ('stp_21_22',   lambda pc, L: enc_stp_off64(21, 22, 31, 0x20)),
        ('stp_23_24',   lambda pc, L: enc_stp_off64(23, 24, 31, 0x30)),
        ('str_25',      lambda pc, L: enc_str64(25, 31, 0x40)),
        ('ldr_data',    lambda pc, L: enc_ldr64(19, 0, 0x30)),             # x19 = this.data_
        ('cbz_data',    lambda pc, L: enc_cbz(pc, 19, L['done'], is_nz=False, is64=True)),
        ('ldr_arr',     lambda pc, L: enc_ldr64(21, 19, 0x20)),            # x21 = data_.coinAndExpArgs_
        ('cbz_arr',     lambda pc, L: enc_cbz(pc, 21, L['done'], is_nz=False, is64=True)),
        ('ldr_len',     lambda pc, L: enc_ldr32(22, 21, 0x18)),            # w22 = arr.Length
        ('cmp_len',     lambda pc, L: enc_cmp_imm32(22, 1)),
        ('blt_len',     lambda pc, L: enc_b_cond(pc, 11, L['clear_done'])),# 11 = LT
        ('mov_x0_z1',   lambda pc, L: enc_mov_reg64(0, 31)),
        ('bl_global',   lambda pc, L: enc_b(pc, A['global_instance'], link=True)),
        ('cbz_glob',    lambda pc, L: enc_cbz(pc, 0, L['clear_done'], is_nz=False, is64=True)),
        ('mov_x1_z1',   lambda pc, L: enc_mov_reg64(1, 31)),
        ('bl_sdm',      lambda pc, L: enc_b(pc, A['save_data_mgr_getter'], link=True)),
        ('cbz_sdm',     lambda pc, L: enc_cbz(pc, 0, L['clear_done'], is_nz=False, is64=True)),
        ('mov_x20_sdm', lambda pc, L: enc_mov_reg64(20, 0)),               # x20 = SaveDataMgr
        ('add_cursor',  lambda pc, L: enc_add_imm64(21, 21, 0x20)),        # x21 = &arr[0]
        ('@loop',       None),
        ('ldr_args',    lambda pc, L: enc_ldr64(23, 21, 0)),               # x23 = arr[i]
        ('cbz_args',    lambda pc, L: enc_cbz(pc, 23, L['next'], is_nz=False, is64=True)),
        ('ldr_pid',     lambda pc, L: enc_ldr32(25, 23, 0x10)),            # w25 = args.playerId
        ('mov_x0_sdm1', lambda pc, L: enc_mov_reg64(0, 20)),
        ('mov_w1_pid1', lambda pc, L: enc_mov_reg32(1, 25)),
        ('mov_x2_z1',   lambda pc, L: enc_mov_reg64(2, 31)),
        ('bl_getud',    lambda pc, L: enc_b(pc, A['get_user_data'], link=True)),
        ('cbz_ud',      lambda pc, L: enc_cbz(pc, 0, L['next'], is_nz=False, is64=True)),
        ('mov_x24_ud',  lambda pc, L: enc_mov_reg64(24, 0)),               # x24 = userData
        # Apply Coin
        ('mov_x0_a1',   lambda pc, L: enc_mov_reg64(0, 23)),
        ('mov_x1_z2',   lambda pc, L: enc_mov_reg64(1, 31)),
        ('bl_getcoin',  lambda pc, L: enc_b(pc, A['get_total_add_coin'], link=True)),
        ('ldr_coin',    lambda pc, L: enc_ldr32(8, 24, 0x2C)),             # w8 = userData.coin_
        ('add_coin',    lambda pc, L: enc_add_reg32(1, 8, 0)),             # w1 = coin_ + addCoin
        ('mov_x0_ud1',  lambda pc, L: enc_mov_reg64(0, 24)),
        ('mov_x2_z2',   lambda pc, L: enc_mov_reg64(2, 31)),
        ('bl_setcoin',  lambda pc, L: enc_b(pc, A['user_set_coin'], link=True)),
        # Apply Exp
        ('mov_x0_a2',   lambda pc, L: enc_mov_reg64(0, 23)),
        ('mov_x1_z3',   lambda pc, L: enc_mov_reg64(1, 31)),
        ('bl_getexp',   lambda pc, L: enc_b(pc, A['get_total_add_exp'], link=True)),
        ('ldr_exp',     lambda pc, L: enc_ldr32(8, 24, 0x40)),             # w8 = userData.experiencePointBank_
        ('add_exp',     lambda pc, L: enc_add_reg32(1, 8, 0)),             # w1 = exp_ + addExp
        ('mov_x0_ud2',  lambda pc, L: enc_mov_reg64(0, 24)),
        ('mov_x2_z3',   lambda pc, L: enc_mov_reg64(2, 31)),
        ('bl_setexp',   lambda pc, L: enc_b(pc, A['user_set_exp'], link=True)),
        # Save
        ('mov_x0_sdm2', lambda pc, L: enc_mov_reg64(0, 20)),
        ('mov_w1_pid2', lambda pc, L: enc_mov_reg32(1, 25)),
        ('mov_x2_z4',   lambda pc, L: enc_mov_reg64(2, 31)),
        ('bl_save',     lambda pc, L: enc_b(pc, A['save_data_save'], link=True)),
        ('@next',       None),
        ('inc_cursor',  lambda pc, L: enc_add_imm64(21, 21, 8)),
        ('dec_rem',     lambda pc, L: enc_sub_imm32(22, 22, 1)),
        ('cbnz_loop',   lambda pc, L: enc_cbz(pc, 22, L['loop'], is_nz=True, is64=False)),
        ('@clear_done', None),
        ('str_clr_arr', lambda pc, L: enc_str64(31, 19, 0x20)),            # data_.coinAndExpArgs_ = null
        ('str_clr_cnt', lambda pc, L: enc_str32(31, 19, 0x28)),            # data_.coinAndExpCount = 0
        ('@done',       None),
        ('mov_w0_1',    lambda pc, L: enc_movz32(0, 1)),
        ('ldr_25',      lambda pc, L: enc_ldr64(25, 31, 0x40)),
        ('ldp_23_24',   lambda pc, L: enc_ldp_off64(23, 24, 31, 0x30)),
        ('ldp_21_22',   lambda pc, L: enc_ldp_off64(21, 22, 31, 0x20)),
        ('ldp_19_20',   lambda pc, L: enc_ldp_off64(19, 20, 31, 0x10)),
        ('ldp_frame',   lambda pc, L: enc_ldp_post64(29, 30, 31, 0x50)),
        ('ret',         lambda pc, L: 0xD65F03C0),
    ]
    code = assemble(A['coinexp_ret'], ops)
    assert len(code) <= 0x2E0, f'CoinAndExp patch exceeds 736B: {len(code)}'
    return code

def build_subupd_patch(A) -> bytes:
    # In-place replacement of TNS2.SubscriptionRightsVerification$$Update (256B on all 4 builds):
    # sets result_=1, state_=0, calls OnEnd() to release FocusUIManager.PausePlayerFocus(-1, true)
    # acquired by VerifyRights (reference-counted FocusGroup.SetPause), clears isPausedFocus_ (+0x20)
    # so repeated Update calls are idempotent, and returns true.
    ops = [
        ('stp_frame', lambda pc, L: enc_stp_pre64(29, 30, 31, -0x20)),
        ('str_x19',   lambda pc, L: enc_str64(19, 31, 0x10)),
        ('mov_x19',   lambda pc, L: enc_mov_reg64(19, 0)),
        ('mov_res1',  lambda pc, L: enc_movz32(8, 1)),
        ('str_res',   lambda pc, L: enc_str32(8, 19, 0x1C)),
        ('str_state', lambda pc, L: enc_str32(31, 19, 0x18)),
        ('bl_onend',  lambda pc, L: enc_b(pc, A['sub_onend'], link=True)),
        ('strb_clr',  lambda pc, L: enc_strb(31, 19, 0x20)),
        ('mov_ret1',  lambda pc, L: enc_movz32(0, 1)),
        ('ldr_x19',   lambda pc, L: enc_ldr64(19, 31, 0x10)),
        ('ldp_frame', lambda pc, L: enc_ldp_post64(29, 30, 31, 0x20)),
        ('ret',       lambda pc, L: 0xD65F03C0),
    ]
    code = assemble(A['subupd_stub'], ops)
    assert len(code) <= 0x100, f'subupd patch exceeds 256B: {len(code)}'
    return code

def build_findfree_cave(A) -> bytes:
    """Treat unplayed zombie slots (GetTotalPlayCount == 0) as free and Reset them."""
    ops = [
        ('stp_frame',  lambda pc, L: enc_stp_pre64(29, 30, 31, -0x20)),
        ('str_x19',    lambda pc, L: enc_str64(19, 31, 0x10)),
        ('mov_x19_x1', lambda pc, L: enc_mov_reg64(19, 1)),
        ('cbz_null',   lambda pc, L: enc_cbz(pc, 19, L['ret_false'], is_nz=False, is64=True)),
        ('ldr_uid',    lambda pc, L: enc_ldr32(8, 19, 0x14)),
        ('cmn_neg1',   lambda pc, L: enc_cmn_imm32(8, 1)),
        ('beq_free',   lambda pc, L: enc_b_cond(pc, 0, L['ret_true'])), # 0 = EQ
        ('mov_x0_1',   lambda pc, L: enc_mov_reg64(0, 19)),
        ('mov_x1_0',   lambda pc, L: enc_mov_reg64(1, 31)),
        ('bl_playcnt', lambda pc, L: enc_b(pc, A['get_total_play_count'], link=True)),
        ('cbnz_used',  lambda pc, L: enc_cbz(pc, 0, L['ret_false'], is_nz=True, is64=False)),
        ('mov_x0_2',   lambda pc, L: enc_mov_reg64(0, 19)),
        ('mov_w1_0',   lambda pc, L: enc_movz32(1, 0)),
        ('mov_x2_0',   lambda pc, L: enc_mov_reg64(2, 31)),
        ('bl_reset',   lambda pc, L: enc_b(pc, A['record_reset'], link=True)),
        ('@ret_true',  None),
        ('mov_w0_1',   lambda pc, L: enc_movz32(0, 1)),
        ('b_epi',      lambda pc, L: enc_b(pc, L['epilogue'], link=False)),
        ('@ret_false', None),
        ('mov_w0_0',   lambda pc, L: enc_movz32(0, 0)),
        ('@epilogue',  None),
        ('ldr_x19',    lambda pc, L: enc_ldr64(19, 31, 0x10)),
        ('ldp_frame',  lambda pc, L: enc_ldp_post64(29, 30, 31, 0x20)),
        ('ret',        lambda pc, L: 0xD65F03C0),
    ]
    return assemble(A['cave_findfree'], ops)

def build_romfs_cache_cave(A):
    """Check rom:/Data/StreamingAssets/Cache/<fileName> before CacheStorage."""
    ops = [
        ('@exists_entry', None),
        ('ex_stp',       lambda pc, L: enc_stp_pre64(29, 30, 31, -0x30)),
        ('ex_stp_19_20', lambda pc, L: enc_stp_off64(19, 20, 31, 0x10)),
        ('ex_str_21',    lambda pc, L: enc_str64(21, 31, 0x20)),
        ('ex_mv0',       lambda pc, L: enc_mov_reg64(19, 0)),
        ('ex_mv1',       lambda pc, L: enc_mov_reg64(20, 1)),
        ('ex_mv2',       lambda pc, L: enc_mov_reg64(21, 2)),
        ('ex_arg0',      lambda pc, L: enc_mov_reg64(0, 20)),
        ('ex_mkpath',    lambda pc, L: enc_b(pc, L['make_path'], link=True)),
        ('ex_cbz_path',  lambda pc, L: enc_cbz(pc, 0, L['fallback_exists'], is_nz=False, is64=True)),
        ('ex_arg1',      lambda pc, L: enc_mov_reg64(1, 31)),
        ('ex_fexists',   lambda pc, L: enc_b(pc, A['file_exists'], link=True)),
        ('ex_tbz_no',    lambda pc, L: enc_tbz(pc, 0, 0, L['fallback_exists'], is_nz=False)),
        ('ex_ret1',      lambda pc, L: enc_movz32(0, 1)),
        ('ex_ldr_21',    lambda pc, L: enc_ldr64(21, 31, 0x20)),
        ('ex_ldp_19_20', lambda pc, L: enc_ldp_off64(19, 20, 31, 0x10)),
        ('ex_ldp_frame', lambda pc, L: enc_ldp_post64(29, 30, 31, 0x30)),
        ('ex_ret',       lambda pc, L: 0xD65F03C0),
        ('@fallback_exists', None),
        ('ex_rst0',      lambda pc, L: enc_mov_reg64(0, 19)),
        ('ex_rst1',      lambda pc, L: enc_mov_reg64(1, 20)),
        ('ex_rst2',      lambda pc, L: enc_mov_reg64(2, 21)),
        ('ex_f_ldr21',   lambda pc, L: enc_ldr64(21, 31, 0x20)),
        ('ex_f_ldp1920', lambda pc, L: enc_ldp_off64(19, 20, 31, 0x10)),
        ('ex_f_ldp_fr',  lambda pc, L: enc_ldp_post64(29, 30, 31, 0x30)),
        ('ex_sub_sp',    lambda pc, L: SUB_SP_50),
        ('ex_b_orig',    lambda pc, L: enc_b(pc, A['cache_exists'] + 4, link=False)),

        ('@read_entry', None),
        ('rd_stp',       lambda pc, L: enc_stp_pre64(29, 30, 31, -0x30)),
        ('rd_stp_19_20', lambda pc, L: enc_stp_off64(19, 20, 31, 0x10)),
        ('rd_stp_21_22', lambda pc, L: enc_stp_off64(21, 22, 31, 0x20)),
        ('rd_mv0',       lambda pc, L: enc_mov_reg64(19, 0)),
        ('rd_mv1',       lambda pc, L: enc_mov_reg64(20, 1)),
        ('rd_mv2',       lambda pc, L: enc_mov_reg64(21, 2)),
        ('rd_mv3',       lambda pc, L: enc_mov_reg64(22, 3)),
        ('rd_arg0',      lambda pc, L: enc_mov_reg64(0, 20)),
        ('rd_mkpath',    lambda pc, L: enc_b(pc, L['make_path'], link=True)),
        ('rd_cbz_path',  lambda pc, L: enc_cbz(pc, 0, L['fallback_read'], is_nz=False, is64=True)),
        ('rd_arg1',      lambda pc, L: enc_mov_reg64(1, 21)),
        ('rd_tryread',   lambda pc, L: enc_b(pc, A['try_read_ab_buf'], link=True)),
        ('rd_tbz_no',    lambda pc, L: enc_tbz(pc, 0, 0, L['fallback_read'], is_nz=False)),
        ('rd_ret1',      lambda pc, L: enc_movz32(0, 1)),
        ('rd_ldp_21_22', lambda pc, L: enc_ldp_off64(21, 22, 31, 0x20)),
        ('rd_ldp_19_20', lambda pc, L: enc_ldp_off64(19, 20, 31, 0x10)),
        ('rd_ldp_frame', lambda pc, L: enc_ldp_post64(29, 30, 31, 0x30)),
        ('rd_ret',       lambda pc, L: 0xD65F03C0),
        ('@fallback_read', None),
        ('rd_rst0',      lambda pc, L: enc_mov_reg64(0, 19)),
        ('rd_rst1',      lambda pc, L: enc_mov_reg64(1, 20)),
        ('rd_rst2',      lambda pc, L: enc_mov_reg64(2, 21)),
        ('rd_rst3',      lambda pc, L: enc_mov_reg64(3, 22)),
        ('rd_f_ldp2122', lambda pc, L: enc_ldp_off64(21, 22, 31, 0x20)),
        ('rd_f_ldp1920', lambda pc, L: enc_ldp_off64(19, 20, 31, 0x10)),
        ('rd_f_ldp_fr',  lambda pc, L: enc_ldp_post64(29, 30, 31, 0x30)),
        ('rd_sub_sp',    lambda pc, L: SUB_SP_50),
        ('rd_b_orig',    lambda pc, L: enc_b(pc, A['cache_read'] + 4, link=False)),

        ('@make_path', None),
        ('mp_stp',       lambda pc, L: enc_stp_pre64(29, 30, 31, -0x20)),
        ('mp_stp_19_20', lambda pc, L: enc_stp_off64(19, 20, 31, 0x10)),
        ('mp_mv19',      lambda pc, L: enc_mov_reg64(19, 0)),
        ('mp_cbz_in',    lambda pc, L: enc_cbz(pc, 19, L['mp_null'], is_nz=False, is64=True)),
        ('mp_z0',        lambda pc, L: enc_mov_reg64(0, 31)),
        ('mp_sa',        lambda pc, L: enc_b(pc, A['streaming_assets'], link=True)),
        ('mp_cbz_sa',    lambda pc, L: enc_cbz(pc, 0, L['mp_null'], is_nz=False, is64=True)),
        ('mp_mv20',      lambda pc, L: enc_mov_reg64(20, 0)),
        ('mp_adr',       lambda pc, L: enc_adr(pc, 0, L['str_cache'])),
        ('mp_z1',        lambda pc, L: enc_mov_reg64(1, 31)),
        ('mp_ptr2str',   lambda pc, L: enc_b(pc, A['ptr_to_string_ansi'], link=True)),
        ('mp_cbz_c',     lambda pc, L: enc_cbz(pc, 0, L['mp_null'], is_nz=False, is64=True)),
        ('mp_c1',        lambda pc, L: enc_mov_reg64(1, 0)),
        ('mp_c0',        lambda pc, L: enc_mov_reg64(0, 20)),
        ('mp_c2',        lambda pc, L: enc_mov_reg64(2, 19)),
        ('mp_c3',        lambda pc, L: enc_mov_reg64(3, 31)),
        ('mp_comb',      lambda pc, L: enc_b(pc, A['path_combine_3'], link=True)),
        ('mp_bdone',     lambda pc, L: enc_b(pc, L['mp_done'], link=False)),
        ('@mp_null', None),
        ('mp_zret',      lambda pc, L: enc_mov_reg64(0, 31)),
        ('@mp_done', None),
        ('mp_ldp_19_20', lambda pc, L: enc_ldp_off64(19, 20, 31, 0x10)),
        ('mp_ldp_frame', lambda pc, L: enc_ldp_post64(29, 30, 31, 0x20)),
        ('mp_ret',       lambda pc, L: 0xD65F03C0),

        ('@str_cache', None),
        ('str_cache_w0', lambda pc, L: 0x68636143), # "Cach"
        ('str_cache_w1', lambda pc, L: 0x00000065), # "e\0\0\0"
    ]
    read_idx = sum(1 for name, _ in ops[:ops.index(('@read_entry', None))] if not name.startswith('@'))
    base_va = A['cave_romfs_cache']
    return assemble(base_va, ops), base_va, base_va + read_idx * 4

def build_patches_for_variant(V):
    A = V['addr']
    bighit_cave = build_bighit_cave(A)
    songselect_cave = build_songselect_cave(A, V['training_off'])
    cave_findfree = build_findfree_cave(A)
    romfs_cave, romfs_exists_va, romfs_read_va = build_romfs_cache_cave(A)

    assert A['cave_bighit'] + len(bighit_cave) <= A['cave_songselect'], 'bighit cave overlaps songselect cave'
    assert A['cave_songselect'] + len(songselect_cave) <= A['cave_findfree'], 'songselect cave overlaps findfree cave'
    assert A['cave_findfree'] + len(cave_findfree) <= A['cave_romfs_cache'], 'findfree cave overlaps romfs_cache cave'
    assert A['cave_romfs_cache'] + len(romfs_cave) <= A['cave_host_end'], 'romfs_cache cave exceeds host function'

    return {
        'musicpass': [
            (A['mp1'], RET_TRUE),
            (A['mp2'], RET_TRUE),
            (A['mp3'], RET_TRUE),
        ],
        'bighit': [
            (A['cave_bighit'], bighit_cave),
            (A['bighit_hook'], struct.pack('<I', enc_b(A['bighit_hook'], A['cave_bighit'], link=True))),
        ],
        'skipboot': [
            # TNS2.Timer.UpdateTimeOrInput: skip Bandai Namco Logo / CRI Logo / TVModeWarning immediately (1-shot via updateState_=0 at timer_fmov-0x38)
            (A['timer_b'], struct.pack('<I', enc_b(A['timer_b'], A['timer_b_target'], link=False))),
            (A['timer_fmov'], FMOV_S0_WZR),
            # TNS2.BootMoviePlayer: mute movie audio, clear movieController_ (1-shot guard) & skip immediately with 0s fade
            (A['bootmovie_fmov1'], FMOV_S0_WZR),
            (A['bootmovie_str'], struct.pack('<II', enc_str64(31, 19, 0x70), enc_b(A['bootmovie_str'] + 4, A['bootmovie_b_target'], link=False))),
            (A['bootmovie_fmov2'], FMOV_S0_WZR),
            # TNS2.FuriFuriExplanation: 1-shot guard (state=0) -> LoadMainScene (SetFlag(0,1) + Save(0) + MainMenu) with 0s fade
            (A['furi_site'], struct.pack('<III',
                enc_cbz(A['furi_site'], 8, A['furi_cbz_target'], is_nz=False, is64=False),
                enc_str32(31, 19, 0xB8),
                enc_b(A['furi_site'] + 8, A['furi_b_target'], link=False),
            )),
            (A['furi_fmov'], FMOV_S0_WZR),
        ],
        'skipreward': [
            (A['crown_ret'], build_crownpoint_patch(A)),
            (A['coinexp_ret'], build_coinexp_patch(A)),
            (A['reward_b'], struct.pack('<II',
                enc_str64(31, 20, 0),  # this.rewardArgs_ = null
                enc_b(A['reward_b'] + 4, A['reward_b_target'], link=False),
            )), # UserInformation.Reward: keep ApplyReward + RemoveReserveAll + Save(0), clear rewardArgs_, skip dialog window -> return true
        ],
        'title_songselect': [
            (A['cave_songselect'], songselect_cave),
            (A['title_hook'], struct.pack('<I', enc_b(A['title_hook'], A['cave_songselect'], link=True))),
        ],
        'fastload': [
            # TNS2.SongSelectBase$$OnLoadPreview: skip network & subscription preview DL check
            (A['preview_ret'], RET_INSN),
            # TNS2.SubscriptionRightsVerification$$Update: result_=1, state_=0, OnEnd() to release focus pause, return true
            (A['subupd_stub'], build_subupd_patch(A)),
            # TNS2.TransitionManager$$ChangeSceneInternal: force fadeSec (s8) = 0.0f
            (A['transmgr_fmov_s8'], FMOV_S8_WZR),
            # TNS2.KumoTransition$$TransitionUpdate: force waitSec (s1) = 0.0f
            (A['kumo_fmov_s1'], FMOV_S1_WZR),
            # TNS2.EnsoTransition$$UpdateAnimTransition: skip loading/furifuri anim wait (state 1 -> 2)
            (A['ensotrans_mov'], struct.pack('<I', enc_movz32(8, 2))),
            # TNS2.EnsoGameManager$$ProcWaitPreparing: WaitStartupFrame 30 -> 1 frame
            (A['ensomgr_waitstart'], struct.pack('<I', enc_movz32(8, 1))),
            # TNS2.EnsoGameManager$$ProcWaitConfig: WaitConfigFrame 5 -> 1 frame
            (A['ensomgr_waitconfig'], struct.pack('<I', enc_movz32(8, 1))),
            # TNS2.EnsoGameManager$$ProcToExec: wait frame check 5 -> 1 frame
            (A['ensomgr_proctoexec_cmp'], struct.pack('<I', enc_cmp_imm32(8, 1))),
            # TNS2.EnsoResultBase.<WaitStartSeconds>d__54$$MoveNext: WaitForSeconds(0.0f)
            (A['resultwait_fmov'], FMOV_S0_WZR),
            # TNS2.Global$$StartFullGarbageCollection: skip 2nd GC.Collect() tail call (keep UnloadUnusedAssets + 1st GC.Collect + WaitForPendingFinalizers)
            (A['gc_skip2nd'], RET_INSN),
            # TNS2.EnsoGame.EnsoGameManager$$Start: skip redundant FullGC right after scene switch
            (A['ensostart_gc_nop'], NOP),
            # TNS2.EnsoGame.EnsoGameManager$$OnFinalize: skip redundant FullGC right before scene switch
            (A['ensofinal_gc_nop'], NOP),
            # TNS2.EnsoGame.EnsoGameManager$$OnFinalize: keep perf config 0x00020004 instead of dropping to 0x00020003
            (A['ensofinal_perf_mov'], struct.pack('<I', enc_movz32(1, 4))),
            # TNS2.CourseSelectNormal$$OnWait: skip voice playback wait (state 1 -> immediate ready)
            (A['course_normal_bcond'], struct.pack('<I', enc_b_cond(A['course_normal_bcond'], 0, A['course_normal_target']))),
            # TNS2.CourseSelectMulti$$OnWait: skip voice playback wait (state 1 -> immediate ready)
            (A['course_multi_bcond'], struct.pack('<I', enc_b_cond(A['course_multi_bcond'], 0, A['course_multi_target']))),
            # TNS2.EnsoResult.EnsoSingleResult$$OnProcess: skip character intro anim wait before score process
            (A['single_result_nop'], NOP),
            # TNS2.EnsoResult.EnsoDoubleResult$$OnProcess: skip character intro anim wait before score process
            (A['double_result_nop'], NOP),
        ],
        'fix_2p_drum_pan': [
            # TNS2.NativeAudioOutController$$ApplyTwoPlayerSettings: panStereo = 0.0f for 1P & 2P
            (A['pan1'], FMOV_S0_WZR),
            (A['pan2'], FMOV_S0_WZR),
            # TNS2.NativeAudioOutController$$InitializeFourPlayerPanStereo: panStereo = 0.0f for 1P..4P
            (A['pan4p_1'], FMOV_S0_WZR),
            (A['pan4p_2'], FMOV_S0_WZR),
            (A['pan4p_3'], FMOV_S0_WZR),
            (A['pan4p_4'], FMOV_S0_WZR),
        ],
        'show_all_songs': [
            # TNS2.SongSelectSort$$FilterAvailable: always return true so all cache/TJA songs appear in All Songs & standard genre tabs regardless of existing save data
            (A['filter_ret'], RET_TRUE),
        ],
        'force_offline': [
            # PLT stubs of nn::nifm waiting/checking primitives (imported from SDK
            # module): return 0 immediately so every Unity/game network check takes
            # the offline path, exactly as in airplane mode, without needing
            # airplane mode (Wi-Fi stays on). All four must be forced together:
            # forcing only IsNetworkAvailable leaves UnityPlayer init spinning on
            # IsNetworkRequestOnHold, blocking in SubmitNetworkRequestAndWait, and
            # retrying on HandleNetworkRequestErrorResult against the real network,
            # which hangs the loading screen (verified on JP62 NSO call sites).
            (A['nifm_plt'], RET_FALSE),          # IsNetworkAvailable -> false
            (A['nifm_onhold'], RET_FALSE),        # IsNetworkRequestOnHold -> false
            (A['nifm_handle'], RET_FALSE),        # HandleNetworkRequestErrorResult -> false (no retry)
            (A['nifm_submit_wait'], RET_FALSE),   # SubmitNetworkRequestAndWait -> return immediately
            # NOTE: SubscriptionGateway.Post loop-head patch was removed: forcing
            # its stall-timeout flag changed the error shape vs airplane mode
            # (timeout instead of network error) and broke score saving.
            # nn::account network-service token APIs (PLT stubs): fail immediately.
            # Switch GetIdToken polls AsyncContext.HasDone with no timeout; when
            # Nintendo account servers are unreachable the async op never completes
            # and the 通信中 screen hangs even with the gates above forced. Returning
            # errors here mirrors airplane mode (network service unavailable).
            # LoadNetworkServiceAccountIdTokenCache is intentionally NOT patched:
            # it is a local cache read that succeeds offline in airplane mode, and
            # forcing it to fail broke score saving after plays.
            (A['acct_isavail'], FALSE_OUT_RET0),  # IsNetworkServiceAccountAvailable: *out=false, Result=0
            (A['acct_ensure'], RET_27C),          # EnsureNetworkServiceAccountAvailable -> 0x27C (proven SaltyNoNet recipe; generic error 1 hangs 通信中)
            (A['acct_ensure_async'], RET_27C),    # EnsureNetworkServiceAccountIdTokenCacheAsync -> 0x27C
        ],
        'save_overflow_fix': [
            # EnsoDataManager.SaveHighScores: skip 4x MusicUniqueIds sweep that calls
            # SaveData.FindEnsoRecordMusicInfo without HasEnsoRecordMusicInfo and
            # overflows the 1,500-slot ring buffer when >1,500 custom songs are installed.
            (A['save_highscores_skip'], NOP),
            # <>c.<FindFreeEnsoRecordMusicInfo>b__4_0: treat unplayed zombie slots
            # (GetTotalPlayCount == 0) as free and Reset them before reuse, so already-full
            # 1,500/1,500 saves self-heal across reboots without evicting played records.
            (A['findfree_pred'], struct.pack('<I', enc_b(A['findfree_pred'], A['cave_findfree'], link=False))),
            (A['cave_findfree'], cave_findfree),
        ],
        'expand_save_slots': [
            # Expand SaveDataBody.ensoRecordMusicInfos_ from 1,500 (0x5DC) to 8,188 (0x1FFC) songs
            # by growing SaveData (1MB -> 4MB) and shrinking unused UserDataReserveBuffer (4MB -> 1MB).
            # Total MySaveData size (0x15D0000) stays unchanged.
            (A['savedata_ctor_cap'],  struct.pack('<I', enc_movz32(1, 0x1FFC))),
            (A['savedata_rst_alloc'], struct.pack('<I', enc_movz32(1, 0x1FFC))),
            (A['savedata_rst_cmp'],   struct.pack('<I', enc_cmp_imm_lsl12(24, 0x10, is64=True))),  # x24: 0x20 + 8188*8 == 0x10000
            (A['savedata_write_cmp'], struct.pack('<I', enc_cmp_imm_lsl12(25, 0x2, is64=False))),  # w25: 4 + 8188 == 0x2000
            (A['savedata_read_cmp'],  struct.pack('<I', enc_cmp_imm_lsl12(25, 0x2, is64=True))),   # x25: 4 + 8188 == 0x2000
            (A['savedata_getsize'],   struct.pack('<I', enc_movz32_lsl16(0, 0x40))),               # 0x400000 (4 MB)
            (A['reserve_buf_size'],   struct.pack('<I', enc_movz32_lsl16(1, 0x10))),               # 0x100000 (1 MB)
        ],
        'romfs_cache': [
            # Redirect CacheStorage.Exists / CacheStorage.Read to check rom:/Data/StreamingAssets/Cache/<fileName>
            # first (no JKSV/DBI Cache Storage import or SDCache splitting required), falling back to CacheStorage.
            (A['cache_exists'], struct.pack('<I', enc_b(A['cache_exists'], romfs_exists_va, link=False))),
            (A['cache_read'],   struct.pack('<I', enc_b(A['cache_read'],   romfs_read_va,   link=False))),
            (A['cave_romfs_cache'], romfs_cave),
        ],
    }

# --- Variant address tables ---
# Each variant's 'addr' maps symbolic names (see build_patches_for_variant and
# the cave builders) to NSO .text VAs of that build. VAs are relative to the
# decompressed .text segment start (IPS adds the 0x100 NSO header shift).
JP62_ADDR = {
    # cave host (TNS2.VibrationTest$$UpdateInput) and cave placement
    'cave_bighit':      0x01D12B50,
    'cave_songselect':  0x01D12C00,
    'cave_findfree':    0x01D12D80,
    'cave_romfs_cache': 0x01D12DE0,
    'cave_host_end':    0x01D131A0,
    # cave-internal call targets
    'global_instance':       0x01B74930,
    'enso_mgr':              0x01B79AF0,
    'settings_getter':       0x01D4B510,
    'mono_onupdate':         0x019E4490,
    'transition_mgr_getter': 0x01B79670,
    'scene_ctrl_mgr_getter': 0x01B791F0,
    'to_scene_name':         0x01F26640,
    'string_equals':         0x02B4C7F0,
    'regist_connected_info': 0x01CFD010,
    'init_song_select':      0x020D7040,
    'get_songselect_name':   0x01F27030,
    'change_menu_scene':     0x01E8BFC0,
    # hooks
    'bighit_hook': 0x01B2D480,
    'title_hook':  0x01B39274,
    # MusicPass
    'mp1': 0x034E08F0,
    'mp2': 0x034E0AA0,
    'mp3': 0x034E0D10,
    # SkipBoot
    'timer_b':         0x01A2D7EC,
    'timer_b_target':  0x01A2D8B8,
    'timer_fmov':      0x01A2D8F8,
    'bootmovie_fmov1': 0x01A79514,
    'bootmovie_str':   0x01A79664,
    'bootmovie_b_target': 0x01A79694,
    'bootmovie_fmov2': 0x01A79734,
    'furi_site':       0x0207CBDC,
    'furi_cbz_target': 0x0207CC20,
    'furi_b_target':   0x0207CC44,
    'furi_fmov':       0x0207D184,
    # SkipReward
    'crown_ret':            0x01DB8F30,
    'coinexp_ret':          0x01DB9170,
    'reward_b':             0x01DB8B18,
    'reward_b_target':      0x01DB8BDC,
    'save_data_mgr_getter': 0x01B776B0,
    'get_user_data':        0x01F11240,
    'save_data_save':       0x01F1A750,
    'check_crown_point':    0x01A9C630,
    'save_crown_point':     0x01A9C610,
    'get_total_add_coin':   0x01C6EFB0,
    'get_total_add_exp':    0x01C6F1B0,
    'user_set_coin':        0x01C46070,
    'user_set_exp':         0x01C463F0,
    # FastLoad
    'preview_ret':            0x03536E20,
    'subupd_stub':            0x034E0EB0,
    'sub_onend':              0x034E1150,
    'transmgr_fmov_s8':       0x01E8AF90,
    'kumo_fmov_s1':           0x02239B98,
    'ensotrans_mov':          0x01CF998C,
    'ensomgr_waitstart':      0x02287BB0,
    'ensomgr_waitconfig':     0x02287EFC,
    'ensomgr_proctoexec_cmp': 0x022856F4,
    'resultwait_fmov':        0x01921AD0,
    'gc_skip2nd':             0x01B77530,
    'ensostart_gc_nop':       0x02284A7C,
    'ensofinal_gc_nop':       0x0228671C,
    'ensofinal_perf_mov':     0x0228680C,
    'course_normal_bcond':    0x01D6F450,
    'course_normal_target':   0x01D6F45C,
    'course_multi_bcond':     0x01D6DDE4,
    'course_multi_target':    0x01D6DDF0,
    'single_result_nop':      0x01CEC67C,
    'double_result_nop':      0x01D55C68,
    # 2P/4P drum pan fix
    'pan1': 0x01D73158,
    'pan2': 0x01D731D0,
    'pan4p_1': 0x01D72EF0,
    'pan4p_2': 0x01D72F20,
    'pan4p_3': 0x01D72F38,
    'pan4p_4': 0x01D72F50,
    # Show all songs
    'filter_ret': 0x034CF230,
    # Force offline: PLT stubs of nn::nifm primitives (dynsym #292-294,298 / SubmitAndWait)
    'nifm_plt': 0x018439B0,
    'nifm_onhold': 0x018439C0,
    'nifm_handle': 0x018439D0,
    'nifm_submit_wait': 0x01845740,
    'acct_isavail': 0x01845E20,
    'acct_ensure': 0x01845440,
    'acct_ensure_async': 0x01845430,
    # Save overflow fix (>1,500 songs)
    'save_highscores_skip': 0x01D52894,
    'findfree_pred':        0x01A44190,
    'get_total_play_count': 0x01D11340,
    'record_reset':         0x01D11A70,
    # Expand save slots (1,500 -> 8,188)
    'savedata_ctor_cap':    0x01F14708,
    'savedata_rst_alloc':   0x01F12FC8,
    'savedata_rst_cmp':     0x01F13090,
    'savedata_write_cmp':   0x01F13E44,
    'savedata_read_cmp':    0x01F14378,
    'savedata_getsize':     0x01F13B30,
    'reserve_buf_size':     0x01F14F20,
    # RomFS Cache loader
    'cache_exists':         0x02754770,
    'cache_read':           0x027551F0,
    'streaming_assets':     0x02883600,
    'ptr_to_string_ansi':   0x027AAD00,
    'path_combine_3':       0x02FB2920,
    'file_exists':          0x02E66E40,
    'try_read_ab_buf':      0x0351A7C0,
}

# JP7 / ASIA62 tables ported from JP62 by normalized pattern matching
# (scripts/find_port.py) and verified by extension-match scoring,
# caller-BL decoding, cluster spacing and disassembly spot checks.
JP7_ADDR = {
    'cave_bighit':      0x01D21240,
    'cave_songselect':  0x01D212F0,
    'cave_findfree':    0x01D21470,
    'cave_romfs_cache': 0x01D214D0,
    'cave_host_end':    0x01D218A0,
    'global_instance':       0x01BA3860,
    'enso_mgr':              0x01BAA120,
    'settings_getter':       0x01EA8EE0,
    'mono_onupdate':         0x01DC8FC0,
    'transition_mgr_getter': 0x01BA9CA0,
    'scene_ctrl_mgr_getter': 0x01BA9820,
    'to_scene_name':         0x01E489B0,
    'string_equals':         0x02B94E60,
    'regist_connected_info': 0x01E8C6E0,
    'init_song_select':      0x02090440,
    'get_songselect_name':   0x01E493A0,
    'change_menu_scene':     0x01F100E0,
    'bighit_hook': 0x01B57230,
    'title_hook':  0x01B62DD4,
    'mp1': 0x03551280,
    'mp2': 0x03551430,
    'mp3': 0x035516A0,
    'timer_b':         0x01A6B57C,
    'timer_b_target':  0x01A6B648,
    'timer_fmov':      0x01A6B688,
    'bootmovie_fmov1': 0x01AE9094,
    'bootmovie_str':   0x01AE91E4,
    'bootmovie_b_target': 0x01AE9214,
    'bootmovie_fmov2': 0x01AE92B4,
    'furi_site':       0x021508AC,
    'furi_cbz_target': 0x021508F0,
    'furi_b_target':   0x02150914,
    'furi_fmov':       0x02150E54,
    'crown_ret':            0x01E4C1C0,
    'coinexp_ret':          0x01E4C400,
    'reward_b':             0x01E4BDA8,
    'reward_b_target':      0x01E4BE6C,
    'save_data_mgr_getter': 0x01BA7CE0,
    'get_user_data':        0x01E2F8E0,
    'save_data_save':       0x01E3CD30,
    'check_crown_point':    0x01A8DAB0,
    'save_crown_point':     0x01A8DA90,
    'get_total_add_coin':   0x01CE1360,
    'get_total_add_exp':    0x01CE1560,
    'user_set_coin':        0x01C70D90,
    'user_set_exp':         0x01C71110,
    'preview_ret':            0x03591D80,
    'subupd_stub':            0x03551840,
    'sub_onend':              0x03551AE0,
    'transmgr_fmov_s8':       0x01F0F0B0,
    'kumo_fmov_s1':           0x02082F58,
    'ensotrans_mov':          0x01E2B06C,
    'ensomgr_waitstart':      0x01EBE050,
    'ensomgr_waitconfig':     0x01EBE38C,
    'ensomgr_proctoexec_cmp': 0x01EBBBCC,
    'resultwait_fmov':        0x0194EB50,
    'gc_skip2nd':             0x01BA7B60,
    'ensostart_gc_nop':       0x01EBB0A8,
    'ensofinal_gc_nop':       0x01EBCBD4,
    'ensofinal_perf_mov':     0x01EBCCE0,
    'course_normal_bcond':    0x01A83B40,
    'course_normal_target':   0x01A83B4C,
    'course_multi_bcond':     0x01A82434,
    'course_multi_target':    0x01A82440,
    'single_result_nop':      0x01E1DB9C,
    'double_result_nop':      0x01EB1BD8,
    'pan1': 0x02070698,
    'pan2': 0x02070710,
    'pan4p_1': 0x02070430,
    'pan4p_2': 0x02070460,
    'pan4p_3': 0x02070478,
    'pan4p_4': 0x02070490,
    'filter_ret': 0x0352A030,
    'nifm_plt': 0x0184D020,  # PLT stubs of nn::nifm primitives (dynsym #292-294,298)
    'nifm_onhold': 0x0184D030,
    'nifm_handle': 0x0184D040,
    'nifm_submit_wait': 0x0184EDB0,
    'acct_isavail': 0x0184F490,
    'acct_ensure': 0x0184EAB0,
    'acct_ensure_async': 0x0184EAA0,
    'save_highscores_skip': 0x01EADD24,
    'findfree_pred':        0x01AC17D0,
    'get_total_play_count': 0x0208F8C0,
    'record_reset':         0x0208FFF0,
    'savedata_ctor_cap':    0x01E36CE8,
    'savedata_rst_alloc':   0x01E355A8,
    'savedata_rst_cmp':     0x01E35670,
    'savedata_write_cmp':   0x01E36424,
    'savedata_read_cmp':    0x01E36958,
    'savedata_getsize':     0x01E36110,
    'reserve_buf_size':     0x01E37500,
    'cache_exists':         0x027962D0,
    'cache_read':           0x02796D50,
    'streaming_assets':     0x028C54D0,
    'ptr_to_string_ansi':   0x0281FB00,
    'path_combine_3':       0x0300A000,
    'file_exists':          0x02E71BB0,
    'try_read_ab_buf':      0x03575740,
}

ASIA62_ADDR = {
    'cave_bighit':      0x01D0FF30,
    'cave_songselect':  0x01D0FFE0,
    'cave_findfree':    0x01D10160,
    'cave_romfs_cache': 0x01D101C0,
    'cave_host_end':    0x01D10580,
    'global_instance':       0x01B74920,
    'enso_mgr':              0x01B79AE0,
    'settings_getter':       0x01D488F0,
    'mono_onupdate':         0x019E4480,
    'transition_mgr_getter': 0x01B79660,
    'scene_ctrl_mgr_getter': 0x01B791E0,
    'to_scene_name':         0x01F05940,
    'string_equals':         0x02B43EB0,
    'regist_connected_info': 0x03518590,
    'init_song_select':      0x020CE700,
    'get_songselect_name':   0x01F06330,
    'change_menu_scene':     0x01E893A0,
    'bighit_hook': 0x01B2D470,
    'title_hook':  0x01B39264,
    'mp1': 0x034D7FB0,
    'mp2': 0x034D8160,
    'mp3': 0x034D83D0,
    'timer_b':         0x01A2D7DC,
    'timer_b_target':  0x01A2D8A8,
    'timer_fmov':      0x01A2D8E8,
    'bootmovie_fmov1': 0x01A79504,
    'bootmovie_str':   0x01A79654,
    'bootmovie_b_target': 0x01A79684,
    'bootmovie_fmov2': 0x01A79724,
    'furi_site':       0x0207429C,
    'furi_cbz_target': 0x020742E0,
    'furi_b_target':   0x02074304,
    'furi_fmov':       0x02074844,
    'crown_ret':            0x01DB6310,
    'coinexp_ret':          0x01DB6550,
    'reward_b':             0x01DB5EF8,
    'reward_b_target':      0x01DB5FBC,
    'save_data_mgr_getter': 0x01B776A0,
    'get_user_data':        0x01EF0540,
    'save_data_save':       0x01EF9A50,
    'check_crown_point':    0x01A9C620,
    'save_crown_point':     0x01A9C600,
    'get_total_add_coin':   0x01C6EFA0,
    'get_total_add_exp':    0x01C6F1A0,
    'user_set_coin':        0x01C46060,
    'user_set_exp':         0x01C463E0,
    'preview_ret':            0x03531130,
    'subupd_stub':            0x034D8570,
    'sub_onend':              0x034D8810,
    'transmgr_fmov_s8':       0x01E88370,
    'kumo_fmov_s1':           0x02231258,
    'ensotrans_mov':          0x03514F0C,
    'ensomgr_waitstart':      0x0227F270,
    'ensomgr_waitconfig':     0x0227F5BC,
    'ensomgr_proctoexec_cmp': 0x0227CDB4,
    'resultwait_fmov':        0x01921AC0,
    'gc_skip2nd':             0x01B77520,
    'ensostart_gc_nop':       0x0227C13C,
    'ensofinal_gc_nop':       0x0227DDDC,
    'ensofinal_perf_mov':     0x0227DECC,
    'course_normal_bcond':    0x01D6C830,
    'course_normal_target':   0x01D6C83C,
    'course_multi_bcond':     0x01D6B1C4,
    'course_multi_target':    0x01D6B1D0,
    'single_result_nop':      0x03507BBC,
    'double_result_nop':      0x01D53048,
    'pan1': 0x01D70538,
    'pan2': 0x01D705B0,
    'pan4p_1': 0x01D702D0,
    'pan4p_2': 0x01D70300,
    'pan4p_3': 0x01D70318,
    'pan4p_4': 0x01D70330,
    'filter_ret': 0x034C68F0,
    'nifm_plt': 0x018439A0,  # PLT stubs of nn::nifm primitives (dynsym #292-294,298)
    'nifm_onhold': 0x018439B0,
    'nifm_handle': 0x018439C0,
    'nifm_submit_wait': 0x01845730,
    'acct_isavail': 0x01845E10,
    'acct_ensure': 0x01845430,
    'acct_ensure_async': 0x01845420,
    'save_highscores_skip': 0x01D4FC74,
    'findfree_pred':        0x01A44180,
    'get_total_play_count': 0x01D0E720,
    'record_reset':         0x01D0EE50,
    'savedata_ctor_cap':    0x01EF3A08,
    'savedata_rst_alloc':   0x01EF22C8,
    'savedata_rst_cmp':     0x01EF2390,
    'savedata_write_cmp':   0x01EF3144,
    'savedata_read_cmp':    0x01EF3678,
    'savedata_getsize':     0x01EF2E30,
    'reserve_buf_size':     0x01EF4220,
    'cache_exists':         0x0274BE30,
    'cache_read':           0x0274C8B0,
    'streaming_assets':     0x0287ACC0,
    'ptr_to_string_ansi':   0x027A23C0,
    'path_combine_3':       0x02FA9FE0,
    'file_exists':          0x02E5E500,
    'try_read_ab_buf':      0x034FC460,
}

# US7 table ported from JP7 by the same method as JP7/ASIA62 above.
US7_ADDR = {
    'cave_bighit':      0x01D21240,
    'cave_songselect':  0x01D212F0,
    'cave_findfree':    0x01D21470,
    'cave_romfs_cache': 0x01D214D0,
    'cave_host_end':    0x01D218A0,
    'global_instance':       0x01BA3860,
    'enso_mgr':              0x01BAA120,
    'settings_getter':       0x01E91DE0,
    'mono_onupdate':         0x01DC8FC0,
    'transition_mgr_getter': 0x01BA9CA0,
    'scene_ctrl_mgr_getter': 0x01BA9820,
    'to_scene_name':         0x01E318B0,
    'string_equals':         0x02B785B0,
    'regist_connected_info': 0x01E755E0,
    'init_song_select':      0x0205B2C0,
    'get_songselect_name':   0x01E322A0,
    'change_menu_scene':     0x01EF8FE0,
    'bighit_hook': 0x01B57230,
    'title_hook':  0x01B62DD4,
    'mp1': 0x03534980,
    'mp2': 0x03534B30,
    'mp3': 0x03534DA0,
    'timer_b':         0x01A6B57C,
    'timer_b_target':  0x01A6B648,
    'timer_fmov':      0x01A6B688,
    'bootmovie_fmov1': 0x01AE9094,
    'bootmovie_str':   0x01AE91E4,
    'bootmovie_b_target': 0x01AE9214,
    'bootmovie_fmov2': 0x01AE92B4,
    'furi_site':       0x0211B72C,
    'furi_cbz_target': 0x0211B770,
    'furi_b_target':   0x0211B794,
    'furi_fmov':       0x0211BCD4,
    'crown_ret':            0x01E350C0,
    'coinexp_ret':          0x01E35300,
    'reward_b':             0x01E34CA8,
    'reward_b_target':      0x01E34D6C,
    'save_data_mgr_getter': 0x01BA7CE0,
    'get_user_data':        0x01E187E0,
    'save_data_save':       0x01E25C30,
    'check_crown_point':    0x01A8DAB0,
    'save_crown_point':     0x01A8DA90,
    'get_total_add_coin':   0x01CE1360,
    'get_total_add_exp':    0x01CE1560,
    'user_set_coin':        0x01C70D90,
    'user_set_exp':         0x01C71110,
    'preview_ret':            0x035754C0,
    'subupd_stub':            0x03534F40,
    'sub_onend':              0x035351E0,
    'transmgr_fmov_s8':       0x01EF7FB0,
    'kumo_fmov_s1':           0x0204DDD8,
    'ensotrans_mov':          0x0358C2DC,
    'ensomgr_waitstart':      0x01EA6F50,
    'ensomgr_waitconfig':     0x01EA728C,
    'ensomgr_proctoexec_cmp': 0x01EA4ACC,
    'resultwait_fmov':        0x0194EB50,
    'gc_skip2nd':             0x01BA7B60,
    'ensostart_gc_nop':       0x01EA3FA8,
    'ensofinal_gc_nop':       0x01EA5AD4,
    'ensofinal_perf_mov':     0x01EA5BE0,
    'course_normal_bcond':    0x01A83B40,
    'course_normal_target':   0x01A83B4C,
    'course_multi_bcond':     0x01A82434,
    'course_multi_target':    0x01A82440,
    'single_result_nop':      0x0357EE0C,
    'double_result_nop':      0x01E9AAD8,
    'pan1': 0x0203B518,
    'pan2': 0x0203B590,
    'pan4p_1': 0x0203B2B0,
    'pan4p_2': 0x0203B2E0,
    'pan4p_3': 0x0203B2F8,
    'pan4p_4': 0x0203B310,
    'filter_ret': 0x0350D780,
    'nifm_plt': 0x0184D020,  # PLT stubs of nn::nifm primitives (dynsym #292-294,298)
    'nifm_onhold': 0x0184D030,
    'nifm_handle': 0x0184D040,
    'nifm_submit_wait': 0x0184EDB0,
    'acct_isavail': 0x0184F490,
    'acct_ensure': 0x0184EAB0,
    'acct_ensure_async': 0x0184EAA0,
    'save_highscores_skip': 0x01E96C24,
    'findfree_pred':        0x01AC17D0,
    'get_total_play_count': 0x0205A740,
    'record_reset':         0x0205AE70,
    'savedata_ctor_cap':    0x01E1FBE8,
    'savedata_rst_alloc':   0x01E1E4A8,
    'savedata_rst_cmp':     0x01E1E570,
    'savedata_write_cmp':   0x01E1F324,
    'savedata_read_cmp':    0x01E1F858,
    'savedata_getsize':     0x01E1F010,
    'reserve_buf_size':     0x01E20400,
    'cache_exists':         0x02779A20,
    'cache_read':           0x0277A4A0,
    'streaming_assets':     0x028A8C20,
    'ptr_to_string_ansi':   0x02803250,
    'path_combine_3':       0x02FED750,
    'file_exists':          0x02E55300,
    'try_read_ab_buf':      0x03558E80,
}

VARIANTS = {
    'JP62': {
        'version': '6.2.0', 'region': 'JP', 'title_id': '0100BCA0135A0000',
        'nsobid': '8FB1F9DFF2F56B29DFC870D432899168',
        'training_off': 0x91,
        'addr': JP62_ADDR,
    },
    'JP7': {
        'version': '7.0.0', 'region': 'JP', 'title_id': '0100BCA0135A0000',
        'nsobid': 'D907A35C2F7F0ED627C1A930CBE0803E',
        'training_off': 0x99,
        'addr': JP7_ADDR,
    },
    'US7': {
        'version': '7.0.0', 'region': 'US', 'title_id': '01006B0016AD6000',
        'nsobid': '3529F63D750C6ABD6363F2DB5A43AC36',
        'training_off': 0x99,
        'addr': US7_ADDR,
    },
    'ASIA62': {
        'version': '6.2.0', 'region': 'ASIA', 'title_id': '01002460135A4000',
        'nsobid': 'A32D8BD5E6D5DE22BE624934850DF843',
        'training_off': 0x91,
        'addr': ASIA62_ADDR,
    },
}

def generate_variant(key, V):
    patches = build_patches_for_variant(V)
    nsobid_full = V['nsobid'] + '0' * 32
    ips_path = os.path.join(OUT_ROOT, 'atmosphere', 'exefs_patches', GAME_DIR_NAME, f'{nsobid_full}.ips')

    # --- Generate .ips (IPS32) from enabled patches (Atmosphere exefs_patches) ---
    enabled_keys = ['musicpass', 'bighit', 'skipboot', 'skipreward', 'title_songselect', 'fastload', 'fix_2p_drum_pan', 'show_all_songs', 'force_offline', 'save_overflow_fix', 'expand_save_slots', 'romfs_cache']
    ips_records = []
    for k in enabled_keys:
        for va, data in patches[k]:
            ips_records.append((va + 0x100, data))

    # Sort & check non-overlapping
    ips_records.sort(key=lambda r: r[0])
    for i in range(len(ips_records) - 1):
        a_off, a_dat = ips_records[i]
        b_off, _ = ips_records[i + 1]
        assert a_off + len(a_dat) <= b_off, f"Overlap at {a_off:#x}..{a_off+len(a_dat):#x} vs {b_off:#x}"

    os.makedirs(os.path.dirname(ips_path), exist_ok=True)
    with open(ips_path, 'wb') as f:
        f.write(b'IPS32')
        for off, data in ips_records:
            assert 0 < len(data) <= 0xFFFF
            f.write(struct.pack('>IH', off, len(data)))
            f.write(data)
        f.write(b'EEOF')

    print(f'[{key}] Generated:')
    print('  ips   :', ips_path, os.path.getsize(ips_path), 'bytes')

def main():
    global OUT_ROOT
    parser = argparse.ArgumentParser(description='Build Atmosphere (.ips) ExeFS patches.')
    parser.add_argument('--out-dir', default=None, help='Output root directory (default: repository root)')
    parser.add_argument('--variant', default='all', help='Comma-separated variant keys to build (default: all available)')
    args = parser.parse_args()
    OUT_ROOT = os.path.abspath(args.out_dir or DEFAULT_OUT_ROOT)
    if args.variant.strip().lower() == 'all':
        keys = list(VARIANTS.keys())
    else:
        keys = [k.strip().upper() for k in args.variant.split(',') if k.strip()]
    for key in keys:
        if key not in VARIANTS:
            raise SystemExit(f'Unknown variant: {key} (available: {", ".join(VARIANTS)})')
        V = VARIANTS[key]
        if V['addr'] is None:
            raise SystemExit(f'[{key}] address table not ported yet')
        generate_variant(key, V)

if __name__ == '__main__':
    main()
