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


class TestVariantTables(unittest.TestCase):
    def test_all_variants_have_same_symbols_and_build(self):
        want = set(bp.JP62_ADDR)
        for key, V in bp.VARIANTS.items():
            self.assertIsNotNone(V['addr'], key)
            self.assertEqual(set(V['addr']), want, key)
            patches = bp.build_patches_for_variant(V)  # cave/overlap asserts inside
            self.assertEqual(set(patches), set(bp.build_patches_for_variant(bp.VARIANTS['JP62'])), key)

    def test_force_offline_all_variants(self):
        # nn::nifm::IsNetworkAvailable PLT stub -> mov w0,#0; ret, per-variant VA
        # (verified against each build's NSO: Build ID + JUMP_SLOT reloc + PLT scan)
        want = {'JP62': 0x018439B0, 'JP7': 0x0184D020, 'US7': 0x0184D020, 'ASIA62': 0x018439A0}
        for key, va in want.items():
            patches = bp.build_patches_for_variant(bp.VARIANTS[key])['force_offline']
            self.assertEqual(patches, [(va, bytes.fromhex('00008052C0035FD6'))], key)


# Pinned JP62 outputs (regenerate with scripts/build_patches.py --variant JP62).
JP62_PCHTXT_SHA256 = 'B5BC040A713D967B808BC755042F3CB07A833733AE6A7BC6DD3D6A3ED25C6147'
JP62_IPS_SHA256 = '6E75D28B72460D4206CA6A50774BACE87D92692C409805A47763D6C4F0D2D90B'


class TestJP62Regression(unittest.TestCase):
    def test_jp62_output_unchanged(self):
        old = bp.OUT_ROOT
        try:
            with tempfile.TemporaryDirectory() as td:
                bp.OUT_ROOT = td
                bp.generate_variant('JP62', bp.VARIANTS['JP62'])
                pchtxt = os.path.join(td, 'switch', 'ipswitch', bp.GAME_DIR_NAME, 'v6.2.0-JP-shimix.pchtxt')
                ips = os.path.join(td, 'atmosphere', 'exefs_patches', bp.GAME_DIR_NAME,
                                   bp.VARIANTS['JP62']['nsobid'] + '0' * 32 + '.ips')
                with open(pchtxt, 'rb') as f:
                    self.assertEqual(hashlib.sha256(f.read()).hexdigest().upper(), JP62_PCHTXT_SHA256)
                with open(ips, 'rb') as f:
                    self.assertEqual(hashlib.sha256(f.read()).hexdigest().upper(), JP62_IPS_SHA256)
        finally:
            bp.OUT_ROOT = old


if __name__ == '__main__':
    unittest.main()
