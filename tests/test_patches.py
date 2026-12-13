"""Stdlib-only tests: find_port masking/matching and build regression.

Run: python tests/test_patches.py   (or: python -m unittest discover -s tests)
"""
import array, hashlib, os, random, struct, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'scripts'))
import build_patches as bp
import find_port as fp

NOP = 0xD503201F


def adrp_word(rd, immhi):
    # ADRP rd, page: op=1, immlo=0 (low bits of immhi), immhi in bits 23..5
    return 0x90000000 | ((immhi & 0x7FFFF) << 5) | rd


def add_imm_word(rd, rn, imm12):
    return 0x91000000 | ((imm12 & 0xFFF) << 10) | (rn << 5) | rd


def bl_word(imm26):
    return 0x94000000 | (imm26 & 0x03FFFFFF)


def pack(words):
    return b''.join(struct.pack('<I', w) for w in words)


def unpack(data):
    a = array.array('I')
    a.frombytes(data)
    return list(a)


class TestNormalize(unittest.TestCase):
    def test_branch_and_adrp_immediates_masked(self):
        base = pack([bl_word(0x100), adrp_word(8, 0x12345), NOP])
        tgt = pack([bl_word(0x2345), adrp_word(8, 0x2ABCD), NOP])
        self.assertEqual(unpack(fp.normalize(base)), unpack(fp.normalize(tgt)))

    def test_non_address_immediate_kept(self):
        base = pack([bp.enc_movz32(8, 5)])
        tgt = pack([bp.enc_movz32(8, 6)])
        self.assertNotEqual(unpack(fp.normalize(base)), unpack(fp.normalize(tgt)))

    def test_adrp_taint_window_is_4_instructions(self):
        # ADD as the 4th instruction after ADRP: page offset masked
        for gap in (3,):
            base = pack([adrp_word(8, 0x111), NOP, NOP, NOP, add_imm_word(8, 8, 0x10)])
            tgt = pack([adrp_word(8, 0x222), NOP, NOP, NOP, add_imm_word(8, 8, 0x20)])
            self.assertEqual(unpack(fp.normalize(base)), unpack(fp.normalize(tgt)),
                             f'gap={gap}: 4th following insn should be masked')
        # ADD as the 5th instruction after ADRP: taint expired, imm kept
        base = pack([adrp_word(8, 0x111), NOP, NOP, NOP, NOP, add_imm_word(8, 8, 0x10)])
        tgt = pack([adrp_word(8, 0x111), NOP, NOP, NOP, NOP, add_imm_word(8, 8, 0x20)])
        self.assertNotEqual(unpack(fp.normalize(base)), unpack(fp.normalize(tgt)),
                            '5th following insn must not be masked')


class TestFindCandidates(unittest.TestCase):
    def test_planted_sequence_found_at_new_offset(self):
        rng = random.Random(42)
        filler_base = [rng.getrandbits(32) for _ in range(0x400)]
        rng2 = random.Random(43)
        filler_tgt = [rng2.getrandbits(32) for _ in range(0x800)]
        # Planted sequence: BL + ADRP/ADD pair (immediates differ per build)
        seq_base = [bl_word(0x111)] + [adrp_word(8, 0x1111), add_imm_word(8, 8, 0x10)] + \
                   [rng.getrandbits(32) for _ in range(21)]
        seq_tgt = [bl_word(0x222)] + [adrp_word(8, 0x2222), add_imm_word(8, 8, 0x20)] + \
                   seq_base[3:]
        base = pack(filler_base + seq_base + [rng.getrandbits(32) for _ in range(64)])
        tgt = pack(filler_tgt + seq_tgt + [rng2.getrandbits(32) for _ in range(64)])
        cands, win = fp.find_candidates(fp.normalize(base), fp.normalize(tgt), 0x400 * 4, entry=True)
        self.assertEqual(cands, [0x800 * 4])


def find_bl(base_va, words, target):
    return next((i for i, w in enumerate(words) if w == bp.enc_b(base_va + i * 4, target, link=True)), None)


class TestVariantTables(unittest.TestCase):
    def test_all_variants_have_same_symbols_and_build(self):
        want = set(bp.JP62_ADDR)
        for key, V in bp.VARIANTS.items():
            self.assertIsNotNone(V['addr'], key)
            self.assertEqual(set(V['addr']), want, key)
            patches = bp.build_patches_for_variant(V)  # cave/overlap asserts inside
            self.assertEqual(set(patches), set(bp.build_patches_for_variant(bp.VARIANTS['JP62'])), key)

    def test_force_offline_all_variants(self):
        # nn::nifm PLT stubs -> mov w0,#0; ret, per-variant VAs in patch order:
        # [IsNetworkAvailable, IsNetworkRequestOnHold, HandleNetworkRequestErrorResult,
        #  SubmitNetworkRequestAndWait].
        # All must be forced together: partial forcing leaves UnityPlayer init loops
        # spinning/blocking, hanging the loading screen.
        # (verified against each build's NSO: Build ID + JUMP_SLOT reloc + PLT scan)
        want = {
            'JP62': [0x018439B0, 0x018439C0, 0x018439D0, 0x01845740],
            'JP7': [0x0184D020, 0x0184D030, 0x0184D040, 0x0184EDB0],
            'US7': [0x0184D020, 0x0184D030, 0x0184D040, 0x0184EDB0],
            'ASIA62': [0x018439A0, 0x018439B0, 0x018439C0, 0x01845730],
        }
        # LoadNetworkServiceAccountIdTokenCache intentionally not patched (local
        # cache read; forcing it broke score saving).
        want_acct = {
            'JP62': [0x01845E20, 0x01845440, 0x01845430],
            'JP7': [0x0184F490, 0x0184EAB0, 0x0184EAA0],
            'US7': [0x0184F490, 0x0184EAB0, 0x0184EAA0],
            'ASIA62': [0x01845E10, 0x01845430, 0x01845420],
        }
        for key, vas in want.items():
            patches = bp.build_patches_for_variant(bp.VARIANTS[key])['force_offline']
            want_patches = [(va, bytes.fromhex('00008052C0035FD6')) for va in vas]
            avas = want_acct[key]
            want_patches.append((avas[0], bytes.fromhex('600000B41F00003900008052C0035FD6')))  # null-safe *out=false, Result=0
            want_patches += [(va, bytes.fromhex('804F80D2C0035FD6')) for va in avas[1:]]  # mov x0,#0x27C; ret
            self.assertEqual(patches, want_patches, key)

    def test_skipreward_preserves_apply_and_save(self):
        def bl_targets(base_va, data):
            targets = set()
            for off in range(0, len(data), 4):
                w = struct.unpack_from('<I', data, off)[0]
                if (w >> 26) == 0x25:  # BL
                    imm26 = w & 0x03FFFFFF
                    if imm26 & (1 << 25):
                        imm26 -= (1 << 26)
                    targets.add(base_va + off + (imm26 << 2))
            return targets

        for key, V in bp.VARIANTS.items():
            A = V['addr']
            recs = bp.build_patches_for_variant(V)['skipreward']
            self.assertEqual([va for va, _ in recs], [A['crown_ret'], A['coinexp_ret'], A['reward_b']], key)

            crown_data, coinexp_data, reward_data = recs[0][1], recs[1][1], recs[2][1]
            self.assertLessEqual(len(crown_data), 0x140, key)
            self.assertLessEqual(len(coinexp_data), 0x2E0, key)
            self.assertEqual(len(reward_data), 8, key)

            crown_bls = bl_targets(A['crown_ret'], crown_data)
            self.assertTrue(
                {A['global_instance'], A['save_data_mgr_getter'], A['get_user_data'],
                 A['check_crown_point'], A['save_crown_point'], A['save_data_save']}.issubset(crown_bls),
                key,
            )

            coinexp_bls = bl_targets(A['coinexp_ret'], coinexp_data)
            self.assertTrue(
                {A['global_instance'], A['save_data_mgr_getter'], A['get_user_data'],
                 A['get_total_add_coin'], A['user_set_coin'],
                 A['get_total_add_exp'], A['user_set_exp'], A['save_data_save']}.issubset(coinexp_bls),
                key,
            )

            w0, w1 = struct.unpack_from('<II', reward_data, 0)
            self.assertEqual(w0, 0xF900029F, key)  # str xzr, [x20]
            self.assertEqual(w1, bp.enc_b(A['reward_b'] + 4, A['reward_b_target'], link=False), key)

    def test_title_songselect_resets_training_and_player_num(self):
        for key, V in bp.VARIANTS.items():
            A = V['addr']
            want_off = 0x91 if V['version'] == '6.2.0' else 0x99
            self.assertEqual(V['training_off'], want_off, key)

            va, cave_data = bp.build_patches_for_variant(V)['title_songselect'][0]
            self.assertEqual(va, A['cave_songselect'], key)
            self.assertEqual(len(cave_data) % 4, 0, key)
            words = unpack(cave_data)

            init_idx = find_bl(va, words, A['init_song_select'])
            self.assertIsNotNone(init_idx, f'{key}: missing bl init_song_select')

            for insn in (bp.enc_strb(31, 0, V['training_off']), bp.enc_strb(31, 0, 0x2C)):
                self.assertIn(insn, words, key)
                self.assertLess(words.index(insn), init_idx, key)

            mov_pnum, str_pnum = bp.enc_movz32(8, 1), bp.enc_str32(8, 0, 0x18)
            pair_idx = next((i for i in range(len(words) - 1) if words[i] == mov_pnum and words[i + 1] == str_pnum), None)
            self.assertIsNotNone(pair_idx, f'{key}: missing playerNum_ = 1')
            self.assertLess(pair_idx + 1, init_idx, key)

    def test_subupd_calls_onend_and_clears_focus_pause(self):
        for key, V in bp.VARIANTS.items():
            A = V['addr']
            sub_va = A['subupd_stub']
            sub_data = dict(bp.build_patches_for_variant(V)['fastload'])[sub_va]
            self.assertEqual(len(sub_data), 48, key)
            words = unpack(sub_data)
            bl_idx = find_bl(sub_va, words, A['sub_onend'])
            self.assertIsNotNone(bl_idx, f'{key}: missing bl sub_onend')
            self.assertEqual(words[bl_idx + 1], bp.enc_strb(31, 19, 0x20), key)

    def test_save_overflow_fix(self):
        for key, V in bp.VARIANTS.items():
            A = V['addr']
            patches = bp.build_patches_for_variant(V)
            recs = patches['save_overflow_fix']
            self.assertEqual([va for va, _ in recs],
                             [A['save_highscores_skip'], A['findfree_pred'], A['cave_findfree']], key)

            self.assertEqual(recs[0][1], bp.NOP, key)
            self.assertEqual(recs[1][1], struct.pack('<I', bp.enc_b(A['findfree_pred'], A['cave_findfree'], link=False)), key)

            cave_va, cave_data = recs[2]
            self.assertEqual(len(cave_data) % 4, 0, key)
            song_va, song_data = patches['title_songselect'][0]
            self.assertLessEqual(song_va + len(song_data), cave_va, key)
            self.assertLessEqual(cave_va + len(cave_data), A['cave_host_end'], key)

            words = unpack(cave_data)
            self.assertIn(bp.enc_cmn_imm32(8, 1), words, key)
            self.assertEqual(words[-1], 0xD65F03C0, key)
            self.assertIsNotNone(find_bl(cave_va, words, A['get_total_play_count']), f'{key}: missing bl get_total_play_count')
            self.assertIsNotNone(find_bl(cave_va, words, A['record_reset']), f'{key}: missing bl record_reset')

    def test_expand_save_slots(self):
        for key, V in bp.VARIANTS.items():
            A = V['addr']
            recs = bp.build_patches_for_variant(V)['expand_save_slots']
            want = [
                (A['savedata_ctor_cap'],  bp.enc_movz32(1, 0x1FFC)),
                (A['savedata_rst_alloc'], bp.enc_movz32(1, 0x1FFC)),
                (A['savedata_rst_cmp'],   bp.enc_cmp_imm_lsl12(24, 0x10, is64=True)),
                (A['savedata_write_cmp'], bp.enc_cmp_imm_lsl12(25, 0x2, is64=False)),
                (A['savedata_read_cmp'],  bp.enc_cmp_imm_lsl12(25, 0x2, is64=True)),
                (A['savedata_getsize'],   bp.enc_movz32_lsl16(0, 0x40)),
                (A['reserve_buf_size'],   bp.enc_movz32_lsl16(1, 0x10)),
            ]
            self.assertEqual([(va, struct.unpack_from('<I', dat, 0)[0]) for va, dat in recs], want, key)

    def test_romfs_cache(self):
        for key, V in bp.VARIANTS.items():
            A = V['addr']
            patches = bp.build_patches_for_variant(V)
            recs = patches['romfs_cache']
            self.assertEqual([va for va, _ in recs],
                             [A['cache_exists'], A['cache_read'], A['cave_romfs_cache']], key)

            cave_va, cave_data = recs[2]
            self.assertEqual(len(cave_data) % 4, 0, key)
            self.assertTrue(cave_data.endswith(b'Cache\x00\x00\x00'), key)

            ff_va, ff_data = patches['save_overflow_fix'][2]
            self.assertLessEqual(ff_va + len(ff_data), cave_va, key)
            self.assertLessEqual(cave_va + len(cave_data), A['cave_host_end'], key)

            ex_b = struct.unpack_from('<I', recs[0][1], 0)[0]
            rd_b = struct.unpack_from('<I', recs[1][1], 0)[0]
            self.assertEqual(ex_b, bp.enc_b(A['cache_exists'], cave_va, link=False), key)
            # cache_read hook must jump inside cave_romfs_cache
            rd_imm26 = rd_b & 0x03FFFFFF
            if rd_imm26 & (1 << 25):
                rd_imm26 -= (1 << 26)
            rd_target = A['cache_read'] + (rd_imm26 << 2)
            self.assertTrue(cave_va < rd_target < cave_va + len(cave_data), key)
            self.assertEqual(ex_b & 0xFC000000, 0x14000000, key)

            words = unpack(cave_data)
            for sym in ('streaming_assets', 'ptr_to_string_ansi', 'path_combine_3', 'file_exists', 'try_read_ab_buf'):
                self.assertIsNotNone(find_bl(cave_va, words, A[sym]), f'{key}: missing bl {sym}')

            for orig_sym in ('cache_exists', 'cache_read'):
                orig_next = A[orig_sym] + 4
                idx = next((i for i in range(len(words) - 1)
                            if words[i] == bp.SUB_SP_50 and words[i + 1] == bp.enc_b(cave_va + (i + 1) * 4, orig_next, link=False)), None)
                self.assertIsNotNone(idx, f'{key}: missing fallback SUB_SP_50 + B {orig_sym}+4')


# Pinned JP62 output (regenerate with scripts/build_patches.py --variant JP62).
JP62_IPS_SHA256 = 'DFEEEB3EF4AD05B662ABB7B203F1029E1E8DA6904167373912F8F6A795E7AAE4'


class TestJP62Regression(unittest.TestCase):
    def test_all_variants_ips32_and_jp62_sha256(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        old = bp.OUT_ROOT
        try:
            with tempfile.TemporaryDirectory() as td:
                bp.OUT_ROOT = td
                for key, V in bp.VARIANTS.items():
                    bp.generate_variant(key, V)
                    rel = os.path.join('atmosphere', 'exefs_patches', bp.GAME_DIR_NAME,
                                       V['nsobid'] + '0' * 32 + '.ips')
                    with open(os.path.join(td, rel), 'rb') as f:
                        gen = f.read()
                    with open(os.path.join(repo_root, rel), 'rb') as f:
                        self.assertEqual(gen, f.read(), key)
                    if key == 'JP62':
                        self.assertEqual(hashlib.sha256(gen).hexdigest().upper(), JP62_IPS_SHA256)

                    self.assertTrue(gen.startswith(b'IPS32') and gen.endswith(b'EEOF'), key)
                    pos, prev_end, end_pos = 5, -1, len(gen) - 4
                    while pos < end_pos:
                        self.assertLessEqual(pos + 6, end_pos, key)
                        off, size = struct.unpack_from('>IH', gen, pos)
                        pos += 6
                        self.assertGreater(size, 0, key)
                        self.assertGreaterEqual(off, prev_end, key)
                        self.assertLessEqual(pos + size, end_pos, key)
                        pos += size
                        prev_end = off + size
                    self.assertEqual(pos, end_pos, key)
        finally:
            bp.OUT_ROOT = old


if __name__ == '__main__':
    unittest.main()
