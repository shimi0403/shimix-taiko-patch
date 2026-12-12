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

def enc_sub_imm32(rd, rn, imm12):
    assert 0 <= imm12 <= 0xFFF
    return 0x51000000 | (imm12 << 10) | ((rn & 31) << 5) | (rd & 31)

def enc_cmp_imm32(rn, imm12):
    assert 0 <= imm12 <= 0xFFF
    return 0x71000000 | (imm12 << 10) | ((rn & 31) << 5) | 31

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

def words_to_bytes(words):
    return b''.join(struct.pack('<I', w) for w in words)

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
    return words_to_bytes(words)

FMOV_S0_WZR_WORD = 0x1E2703E0
FMOV_S0_WZR = struct.pack('<I', FMOV_S0_WZR_WORD)
FMOV_S1_WZR = struct.pack('<I', 0x1E2703E1)
FMOV_S8_WZR = struct.pack('<I', 0x1E2703E8)
RET_INSN = struct.pack('<I', 0xD65F03C0)
NOP = b'\x1f\x20\x03\xd5'
RET_TRUE = bytes.fromhex('20008052C0035FD6') # mov w0, #1; ret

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

# --- Build MainMenu Auto-Jump Caves (same VibrationTest host function) ---
def build_mainmenu_autojump_cave(A, cave_addr: int, is_songselect: bool) -> bytes:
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
    ]
    if is_songselect:
        ops.extend([
            ('mov_x0_x19b', lambda pc, L: enc_mov_reg64(0, 19)),
            ('mov_x1_xzr5', lambda pc, L: enc_mov_reg64(1, 31)),
            ('bl_edmgr',    lambda pc, L: enc_b(pc, A['enso_mgr'], link=True)),
            ('cbz_edmgr',   lambda pc, L: enc_cbz(pc, 0, L['done'], is_nz=False, is64=True)),
            ('mov_x1_xzr6', lambda pc, L: enc_mov_reg64(1, 31)),
            ('bl_settings', lambda pc, L: enc_b(pc, A['settings_getter'], link=True)),
            ('cbz_settings', lambda pc, L: enc_cbz(pc, 0, L['done'], is_nz=False, is64=True)),
            ('strb_etype',  lambda pc, L: enc_strb(31, 0, 0x2C)), # EnsoType.Normal = 0
            ('mov_x0_xzr3', lambda pc, L: enc_mov_reg64(0, 31)),
            ('bl_initsong', lambda pc, L: enc_b(pc, A['init_song_select'], link=True)), # EnsoResultBase$$InitializeSongSelect
            ('mov_w0_0',    lambda pc, L: enc_movz32(0, 0)),
            ('mov_x1_xzr7', lambda pc, L: enc_mov_reg64(1, 31)),
            ('bl_getss',    lambda pc, L: enc_b(pc, A['get_songselect_name'], link=True)), # SceneDefine$$GetEnsoSongSelectName(0)
        ])
    else:
        ops.extend([
            ('mov_w0_113',  lambda pc, L: enc_movz32(0, 113)), # SceneDefine.Types.TrainingEntrance = 113
            ('mov_x1_xzr5', lambda pc, L: enc_mov_reg64(1, 31)),
            ('bl_gettr',    lambda pc, L: enc_b(pc, A['to_scene_name'], link=True)), # SceneDefine$$ToSceneName(113)
        ])
    ops.extend([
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
    ])

    return assemble(cave_addr, ops)

def build_patches_for_variant(V):
    A = V['addr']
    bighit_cave = build_bighit_cave(A)
    songselect_cave = build_mainmenu_autojump_cave(A, A['cave_songselect'], True)
    training_cave = build_mainmenu_autojump_cave(A, A['cave_training'], False)

    assert A['cave_bighit'] + len(bighit_cave) <= A['cave_songselect'], 'bighit cave overlaps songselect cave'
    assert A['cave_songselect'] + len(songselect_cave) <= A['cave_training'], 'songselect cave overlaps training cave'
    assert A['cave_training'] + len(training_cave) <= A['cave_host_end'], 'training cave exceeds cave host function'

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
            (A['crown_ret'], RET_TRUE), # UserInformation.CrownPoint -> true
            (A['coinexp_ret'], RET_TRUE), # UserInformation.CoinAndExp -> true
            (A['reward_b'], struct.pack('<I', enc_b(A['reward_b'], A['reward_b_target'], link=False))), # UserInformation.Reward: keep ApplyReward + RemoveReserveAll + Save(0), skip dialog window -> return true
        ],
        'title_songselect': [
            (A['cave_songselect'], songselect_cave),
            (A['title_hook'], struct.pack('<I', enc_b(A['title_hook'], A['cave_songselect'], link=True))),
        ],
        'title_training': [
            (A['cave_training'], training_cave),
            (A['title_hook'], struct.pack('<I', enc_b(A['title_hook'], A['cave_training'], link=True))),
        ],
        'fastload': [
            # TNS2.SongSelectBase$$OnLoadPreview: skip network & subscription preview DL check
            (A['preview_ret'], RET_INSN),
            # TNS2.SubscriptionRightsVerification$$Update: result_=1, state_=0, return true immediately
            (A['subupd_stub'], words_to_bytes([
                enc_movz32(8, 1),
                enc_str32(8, 0, 0x1C),
                enc_str32(31, 0, 0x18),
                enc_movz32(0, 1),
                0xD65F03C0,
            ])),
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
        ],
        'show_all_songs': [
            # TNS2.SongSelectSort$$FilterAvailable: always return true so all cache/TJA songs appear in All Songs & standard genre tabs regardless of existing save data
            (A['filter_ret'], RET_TRUE),
        ],
        'force_offline': (
            # PLT stub of nn::nifm::IsNetworkAvailable (imported from SDK module):
            # return false unconditionally so every Unity/game network-availability
            # check takes the offline path, exactly as in airplane mode, without
            # needing airplane mode (Wi-Fi stays on).
            [(A['nifm_plt'], words_to_bytes([enc_movz32(0, 0), 0xD65F03C0]))]
            if A.get('nifm_plt') else []
        ),
    }

# --- Variant address tables ---
# Each variant's 'addr' maps symbolic names (see build_patches_for_variant and
# the cave builders) to NSO .text VAs of that build. VAs are relative to the
# decompressed .text segment start (pchtxt/IPS add the 0x100 NSO header shift).
JP62_ADDR = {
    # cave host (TNS2.VibrationTest$$UpdateInput) and cave placement
    'cave_bighit':      0x01D12B50,
    'cave_songselect':  0x01D12C00,
    'cave_training':    0x01D12D40,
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
    'crown_ret':       0x01DB8F30,
    'coinexp_ret':     0x01DB9170,
    'reward_b':        0x01DB8B18,
    'reward_b_target': 0x01DB8BDC,
    # FastLoad
    'preview_ret':            0x03536E20,
    'subupd_stub':            0x034E0EB0,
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
    # 2P drum pan fix
    'pan1': 0x01D73158,
    'pan2': 0x01D731D0,
    # Show all songs
    'filter_ret': 0x034CF230,
    # Force offline: PLT stub of nn::nifm::IsNetworkAvailable (dynsym #292, GOT 0x57FDAD0)
    'nifm_plt': 0x018439B0,
}

# JP7 / ASIA62 tables ported from JP62 by normalized pattern matching
# (scripts/find_port.py) and verified by extension-match scoring,
# caller-BL decoding, cluster spacing and disassembly spot checks.
JP7_ADDR = {
    'cave_bighit':      0x01D21240,
    'cave_songselect':  0x01D212F0,
    'cave_training':    0x01D21430,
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
    'crown_ret':       0x01E4C1C0,
    'coinexp_ret':     0x01E4C400,
    'reward_b':        0x01E4BDA8,
    'reward_b_target': 0x01E4BE6C,
    'preview_ret':            0x03591D80,
    'subupd_stub':            0x03551840,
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
    'filter_ret': 0x0352A030,
    'nifm_plt': 0x0184D020,  # PLT stub of nn::nifm::IsNetworkAvailable (dynsym #292)
}

ASIA62_ADDR = {
    'cave_bighit':      0x01D0FF30,
    'cave_songselect':  0x01D0FFE0,
    'cave_training':    0x01D10120,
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
    'crown_ret':       0x01DB6310,
    'coinexp_ret':     0x01DB6550,
    'reward_b':        0x01DB5EF8,
    'reward_b_target': 0x01DB5FBC,
    'preview_ret':            0x03531130,
    'subupd_stub':            0x034D8570,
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
    'filter_ret': 0x034C68F0,
    'nifm_plt': 0x018439A0,  # PLT stub of nn::nifm::IsNetworkAvailable (dynsym #292)
}

# US7 table ported from JP7 by the same method as JP7/ASIA62 above.
US7_ADDR = {
    'cave_bighit':      0x01D21240,
    'cave_songselect':  0x01D212F0,
    'cave_training':    0x01D21430,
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
    'crown_ret':       0x01E350C0,
    'coinexp_ret':     0x01E35300,
    'reward_b':        0x01E34CA8,
    'reward_b_target': 0x01E34D6C,
    'preview_ret':            0x035754C0,
    'subupd_stub':            0x03534F40,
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
    'filter_ret': 0x0350D780,
    'nifm_plt': 0x0184D020,  # PLT stub of nn::nifm::IsNetworkAvailable (dynsym #292)
}

VARIANTS = {
    'JP62': {
        'version': '6.2.0', 'region': 'JP', 'title_id': '0100BCA0135A0000',
        'nsobid': '8FB1F9DFF2F56B29DFC870D432899168',
        'addr': JP62_ADDR,
    },
    'JP7': {
        'version': '7.0.0', 'region': 'JP', 'title_id': '0100BCA0135A0000',
        'nsobid': 'D907A35C2F7F0ED627C1A930CBE0803E',
        'addr': JP7_ADDR,
    },
    'US7': {
        'version': '7.0.0', 'region': 'US', 'title_id': '01006B0016AD6000',
        'nsobid': '3529F63D750C6ABD6363F2DB5A43AC36',
        'addr': US7_ADDR,
    },
    'ASIA62': {
        'version': '6.2.0', 'region': 'ASIA', 'title_id': '01002460135A4000',
        'nsobid': 'A32D8BD5E6D5DE22BE624934850DF843',
        'addr': ASIA62_ADDR,
    },
}

def fmt_entries(items):
    return '\n'.join(f'{va:08X} {data.hex().upper()}' for va, data in items)

def generate_variant(key, V):
    patches = build_patches_for_variant(V)
    nsobid_short = V['nsobid']
    nsobid_full = nsobid_short + '0' * 32
    pchtxt_name = f"v{V['version']}-{V['region']}-shimix.pchtxt"
    pchtxt_path = os.path.join(OUT_ROOT, 'switch', 'ipswitch', GAME_DIR_NAME, pchtxt_name)
    ips_path = os.path.join(OUT_ROOT, 'atmosphere', 'exefs_patches', GAME_DIR_NAME, f'{nsobid_full}.ips')

    force_offline_section = ''
    if patches['force_offline']:
        force_offline_section = f"""
// #8 Force Offline Boot Check (nn::nifm::IsNetworkAvailable -> false; no airplane mode needed)
@enabled
{fmt_entries(patches['force_offline'])}
@stop
"""

    pchtxt = f"""@nsobid-{nsobid_short}
@flag print_values
@flag offset_shift 0x100

// Taiko no Tatsujin: Rhythm Festival v{V['version']}-{V['region']} ({V['title_id']})
// shimix / TnTRFMod port patch pack (By shimi)

// Music Pass Subscription Songs Unlock (Existing v{V['version']}-{V['region']} Patch)
@enabled
{fmt_entries(patches['musicpass'])}
@stop

// #1 Better Big Hit Patch (Offline Only: Single Don/Katsu -> Big Don/Katsu)
@enabled
{fmt_entries(patches['bighit'])}
@stop

// #2 Skip Boot Screen / Bandai Namco Logo / CRI Logo / Warnings / BootMoviePlayer / FuriFuriExplanation
@enabled
{fmt_entries(patches['skipboot'])}
@stop

// #3 Skip Result CrownPoint / CoinAndExp / Reward Dialogs (Preserves Reward Apply & Save)
@enabled
{fmt_entries(patches['skipreward'])}
@stop

// #4a Title -> SongSelect (SongSelectNormal) [Default Enabled]
// NOTE: Only ONE of #4a or #4b should be @enabled at a time!
@enabled
{fmt_entries(patches['title_songselect'])}
@stop

// #4b Title -> TrainingEntrance [Disabled by default; swap @enabled/@disabled with #4a in IPSwitch if desired]
@disabled
{fmt_entries(patches['title_training'])}
@stop

// #5 Fast Load Patch (Skip Network/Preview/Sub Checks, 0s Fade/Transition Waits, Dedup FullGC, Keep Perf Config 0x20004, Skip Course Voice/Result Chara Waits, Shorten Pre-Song Waits)
@enabled
{fmt_entries(patches['fastload'])}
@stop

// #6 2P Drum Sound Center Pan Fix (Disable 1P=-30/2P=+30 Hard-Pan so 2P Drum SE plays on both L/R channels)
@enabled
{fmt_entries(patches['fix_2p_drum_pan'])}
@stop

// #7 Show All Songs in All Songs & Standard Genre Lists (Bypass SaveData AvailableSong Filter)
@enabled
{fmt_entries(patches['show_all_songs'])}
@stop
{force_offline_section}"""

    os.makedirs(os.path.dirname(pchtxt_path), exist_ok=True)
    with open(pchtxt_path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(pchtxt)

    # --- Generate .ips (IPS32) from @enabled patches ---
    enabled_keys = ['musicpass', 'bighit', 'skipboot', 'skipreward', 'title_songselect', 'fastload', 'fix_2p_drum_pan', 'show_all_songs', 'force_offline']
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
    print('  pchtxt:', pchtxt_path, os.path.getsize(pchtxt_path), 'bytes')
    print('  ips   :', ips_path, os.path.getsize(ips_path), 'bytes')

def main():
    global OUT_ROOT
    parser = argparse.ArgumentParser(description='Build IPSwitch (.pchtxt) and Atmosphere (.ips) patches.')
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
