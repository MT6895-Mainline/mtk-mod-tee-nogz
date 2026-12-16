"""Synthetic tests only: no vendor firmware, pwnage or devices required."""
import importlib.util
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("nogz_build", ROOT / "scripts/build.py")
build = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(build)


def container_part(name, payload, header_size=512, alignment=16):
    header = bytearray(512)
    struct.pack_into("<II", header, 0, 0x58881688, len(payload))
    encoded = name.encode("ascii")
    header[8:8 + len(encoded)] = encoded
    struct.pack_into("<I", header, 52, header_size)
    struct.pack_into("<I", header, 68, alignment)
    return bytes(header) + payload + bytes((-len(payload)) % 16)


def synthetic_atf(profile):
    data = bytearray(0x70000)
    for offset, before, _ in build.patches(profile):
        struct.pack_into("<I", data, offset, before)
    # These unchanged callback instructions update the ATF flags global.
    callback, flag = profile["callback"], profile["flag"]
    page_delta = ((build.A + flag) >> 12) - ((build.A + callback + 4) >> 12)
    page_delta &= (1 << 21) - 1
    adrp = 0x90000009 | ((page_delta & 3) << 29) | ((page_delta >> 2) << 5)
    store = 0xB9000000 | (((flag & 0xFFF) // 4) << 10) | (9 << 5) | 8
    struct.pack_into("<I", data, callback + 4, adrp)
    struct.pack_into("<I", data, callback + 12, store)
    return bytes(data)


class ContainerTests(unittest.TestCase):
    def test_parse_aligned_groups_and_certificates(self):
        data = (container_part("atf", b"ATF")
                + container_part("cert1", b"synthetic-certificate")
                + container_part("cert2", b"synthetic-certificate")
                + container_part("tee", b"TEE"))
        self.assertEqual(build.parts(data), {"atf": b"ATF", "tee": b"TEE"})

    def test_duplicate_group_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            build.parts(container_part("atf", b"a") + container_part("atf", b"b"))

    def test_truncated_payload_rejected(self):
        with self.assertRaisesRegex(ValueError, "Truncated"):
            build.parts(container_part("atf", b"x" * 32)[:-17])

    def test_unknown_header_size_rejected(self):
        with self.assertRaisesRegex(ValueError, "Unsupported"):
            build.parts(container_part("atf", b"x", header_size=256))

    def test_unknown_alignment_rejected(self):
        with self.assertRaisesRegex(ValueError, "Unsupported"):
            build.parts(container_part("atf", b"x", alignment=32))


class PatchTests(unittest.TestCase):
    def test_scope_length_and_original_unchanged(self):
        for name in ("yunluo", "peral", "xaga", "xaga_vcp_prot_tab",
                     "rubens_vcp_prot_tab"):
            with self.subTest(profile=name):
                p = build.load_profile(name)
                original = synthetic_atf(p)
                saved = bytes(original)
                result = build.patch(original, p)
                expected = {o + i for o, _, _ in build.patches(p) for i in range(4)}
                changed = {i for i, (a, b) in enumerate(zip(original, result)) if a != b}
                self.assertEqual(len(result), len(original))
                self.assertEqual(original, saved)
                self.assertTrue(changed <= expected)
                slots = (10 + (21 if "vcp_mpu_cave" in p else 0)
                         + (51 if "vcp_sync_cave" in p else 0))
                self.assertEqual(len(build.patches(p)), slots)

    def test_wrong_original_instruction_rejected(self):
        p = build.load_profile("peral")
        data = bytearray(synthetic_atf(p))
        data[p["pc_patch"]] ^= 1
        with self.assertRaisesRegex(ValueError, "Original instruction mismatch"):
            build.patch(data, p)

    def test_whole_image_offset_matches_payload_patch(self):
        p = build.load_profile("yunluo")
        data = synthetic_atf(p)
        image = container_part("atf", data)
        patched = build.patch(image, p, 512)
        self.assertEqual(patched[:512], image[:512])
        self.assertEqual(build.parts(patched)["atf"], build.patch(data, p))

    def test_pc_opcode_independently_decodes(self):
        p = build.load_profile("peral")
        data = build.patch(synthetic_atf(p), p)
        off = p["pc_patch"]
        instruction = next(build.MD.disasm(data[off:off + 4], build.A + off))
        self.assertEqual(instruction.op_str, "x8, #0x50f00000")
        wrong = next(build.MD.disasm(struct.pack("<I", 0xD2A21E08), build.A + off))
        self.assertEqual(wrong.op_str, "x8, #0x10f00000")

    def test_branch_encoding_and_limits(self):
        word = build.branch(0x1000, 0x800)
        instruction = next(build.MD.disasm(struct.pack("<I", word), 0x1000))
        self.assertEqual(instruction.op_str, "#0x800")
        for dst in (1, 1 << 27, -(1 << 27) - 4):
            with self.subTest(destination=dst):
                with self.assertRaises(ValueError):
                    build.branch(0, dst)


class VcpMpuTests(unittest.TestCase):
    def test_op1_cave_sets_emi_mpu_region39(self):
        for name in ("xaga_vcp_prot_tab", "rubens_vcp_prot_tab"):
            with self.subTest(profile=name):
                p = build.load_profile(name)
                data = bytearray(build.patch(synthetic_atf(p), p))
                for stub in (0x1F3F8, 0x2258):
                    struct.pack_into("<I", data, stub, 0xD65F03C0)   # ret
                m = build.Machine(bytes(data), b"", p)
                mpu_calls = []
                m.uc.hook_add(build.U.UC_HOOK_CODE,
                              lambda uc, pc, size, _: mpu_calls.append((m.x(0), m.x(1), m.x(2)))
                              if pc in (build.A + 0x1F3F8, build.A + 0x2258) else None)
                cave, back = build.A + p["vcp_mpu_cave"], build.A + p["vcp_mpu_hook"] + 4
                m.uc.reg_write(build.R.UC_ARM64_REG_SP, build.STACK + 0x10000)
                m.x(19, 0xCAFEBABE)
                m.x(29, 0x11223344)
                m.x(30, build.STOP)
                done = m.run(cave, [(cave, cave + 0x50),
                                    (build.A + 0x1F3F8, build.A + 0x1F3FC),
                                    (build.A + 0x2258, build.A + 0x225C)],
                             stops={back}, budget=50000)
                self.assertEqual(done, back)
                self.assertEqual(m.uc.reg_read(build.R.UC_ARM64_REG_SP), build.STACK + 0x10000)
                self.assertEqual(m.x(19), 0xCAFEBABE)
                self.assertEqual(m.x(29), 0x11223344)
                self.assertEqual(m.x(30), build.STOP)
                self.assertEqual(m.x(8), build.A + 0x5B000)
                start = (p["vcp_shm_start"] - 0x40000000) >> 12
                end = (p["vcp_shm_end"] - 0x40000000) >> 12
                self.assertEqual(mpu_calls[0], (start, end, 39))
                self.assertEqual(mpu_calls[1:257], [(aid, 39, 3) for aid in range(256)])


class VcpSyncTests(unittest.TestCase):
    def _run_op4(self, op, x1_val, l1_init=0, l2_pre=None, budget=50000,
                 profile="rubens_vcp_prot_tab"):
        p = build.load_profile(profile)
        data = bytearray(build.patch(synthetic_atf(p), p))
        clean_stub = 0x5600
        struct.pack_into("<I", data, clean_stub, 0xD65F03C0)   # ret
        m = build.Machine(bytes(data), b"", p)
        l1_base, l2_base = p["vcp_pt_l1_base"], p["vcp_pt_l2_base"]
        m.uc.mem_map(l1_base, 0x10000)
        m.uc.mem_map(l2_base, 0x10000)
        l1_idx = (x1_val >> 32) & 0x3FFF
        l1_ptr = l1_base + l1_idx * 4
        m.word(l1_ptr, l1_init)
        if l2_pre:
            for addr, val in l2_pre.items():
                m.word(addr, val)
        clean_calls = []
        m.uc.hook_add(build.U.UC_HOOK_CODE,
                      lambda uc, pc, size, _: clean_calls.append((m.x(0), m.x(1)))
                      if pc == build.A + clean_stub else None)
        cave = build.A + p["vcp_sync_cave"]
        stops = {build.A + p["vcp_sync_hook"] + 4, build.A + 0x290C0, build.A + 0x291F8}
        m.x(1, x1_val)
        m.x(3, op)
        # Model NZCV from `cmp w3, #3` immediately preceding vcp_sync_hook:
        # C=1, Z=0 when op > 3 (hi); C=0, Z=1 when op <= 3 (ls).
        m.uc.reg_write(build.R.UC_ARM64_REG_NZCV,
                       0x20000000 if op > 3 else 0x40000000)
        for reg in range(19, 23):
            m.x(reg, 0xCAFE0000 + reg)
        done = m.run(cave, [(cave, cave + 50 * 4),
                            (build.A + clean_stub, build.A + clean_stub + 4)],
                     stops=stops, budget=budget)
        self.assertEqual(m.uc.reg_read(build.R.UC_ARM64_REG_SP), build.STACK + 0x10000)
        for reg in range(19, 23):
            self.assertEqual(m.x(reg), 0xCAFE0000 + reg)
        return m, done, clean_calls, l1_ptr

    def test_op_passthrough_and_out_of_range(self):
        for name in ("xaga_vcp_prot_tab", "rubens_vcp_prot_tab"):
            with self.subTest(profile=name):
                p = build.load_profile(name)
                m_le3, done_le3, calls_le3, _ = self._run_op4(1, 0, profile=name)
                self.assertEqual(done_le3, build.A + p["vcp_sync_hook"] + 4)
                self.assertEqual(m_le3.x(30), build.STOP)
                self.assertEqual(calls_le3, [])
                m_gt4, done_gt4, calls_gt4, _ = self._run_op4(5, 0, profile=name)
                self.assertEqual(done_gt4, build.A + 0x290C0)
                self.assertEqual(m_gt4.x(30), build.STOP)
                self.assertEqual(calls_gt4, [])

    def test_op4_l1_section_write(self):
        l1_idx, pte = 5, 0x81000006
        for name in ("xaga_vcp_prot_tab", "rubens_vcp_prot_tab"):
            with self.subTest(profile=name):
                m, done, calls, l1_ptr = self._run_op4(4, (l1_idx << 32) | pte,
                                                       profile=name)
                self.assertEqual(done, build.A + 0x291F8)
                self.assertEqual(m.word(l1_ptr), pte)
                self.assertEqual(calls, [(l1_ptr, 4)])

    def test_op4_l2_cold_and_fast_paths(self):
        l1_idx, l2_idx, pte1, pte2 = 3, 7, 0x81001002, 0x81002002
        x1_cold = (1 << 63) | (l2_idx << 46) | (l1_idx << 32) | pte1
        for name in ("xaga_vcp_prot_tab", "rubens_vcp_prot_tab"):
            with self.subTest(profile=name):
                p = build.load_profile(name)
                l2_tbl = p["vcp_pt_l2_base"] + ((l1_idx & 0xFFF) << 12)
                other_slot = l2_tbl + 4 * 10
                m, done, calls, l1_ptr = self._run_op4(
                    4, x1_cold, l1_init=0x12345678, l2_pre={other_slot: 0xDEADBEEF},
                    profile=name
                )
                self.assertEqual(done, build.A + 0x291F8)
                self.assertEqual(m.word(l1_ptr), l2_tbl | 1)
                self.assertEqual(m.word(other_slot), 0)
                self.assertEqual(m.word(l2_tbl + l2_idx * 4), pte1)
                self.assertEqual(calls, [(l1_ptr, 4), (l2_tbl, 0x400), (l1_ptr, 4)])

                # Fast path: L1 already points to l2_tbl | 1; existing L2 entries stay intact.
                l2_idx2 = 12
                x1_fast = (1 << 63) | (l2_idx2 << 46) | (l1_idx << 32) | pte2
                m2, done2, calls2, _ = self._run_op4(
                    4, x1_fast, l1_init=l2_tbl | 1,
                    l2_pre={l2_tbl + l2_idx * 4: pte1}, profile=name
                )
                self.assertEqual(done2, build.A + 0x291F8)
                self.assertEqual(m2.word(l2_tbl + l2_idx * 4), pte1)
                self.assertEqual(m2.word(l2_tbl + l2_idx2 * 4), pte2)
                self.assertEqual(calls2, [(l2_tbl + l2_idx2 * 4, 4)])


class SyntheticExecutionTests(unittest.TestCase):
    def test_getter_does_not_clean_arbitrary_x0(self):
        for name in ("yunluo", "peral", "xaga", "xaga_vcp_prot_tab",
                     "rubens_vcp_prot_tab"):
            p = build.load_profile(name)
            data = build.patch(synthetic_atf(p), p)
            m = build.Machine(data, b"", p)
            start = build.A + p["getter"]
            self.assertEqual(m.run(start, [(start, start + 20)], (0xBADF00D,)), build.STOP)
            self.assertEqual(m.x(0), 0)
            self.assertEqual(m.events, [])

    def test_callback_synchronizes_and_preserves_abi(self):
        for name in ("yunluo", "peral", "xaga", "xaga_vcp_prot_tab",
                     "rubens_vcp_prot_tab"):
            with self.subTest(profile=name):
                p = build.load_profile(name)
                data = build.patch(synthetic_atf(p), p)
                m = build.Machine(data, b"", p)
                pointer = build.TAG + 8
                m.word(pointer, 0)
                for register in range(19, 30):
                    m.x(register, 0xABCD0000 + register)
                c, g = build.A + p["callback"], build.A + p["getter"]
                m.run(c, [(c, c + 20), (g, g + 20)], (pointer,))
                self.assertEqual(m.word(pointer), 1)
                self.assertEqual(m.word(build.A + p["flag"]), 1)
                self.assertEqual(m.x(0), 0)
                self.assertEqual(m.x(30), build.STOP)
                self.assertEqual([m.x(i) for i in range(19, 30)],
                                 [0xABCD0000 + i for i in range(19, 30)])
                self.assertLess(m.events.index(("dc_cvac", pointer, 1)),
                                m.events.index(("dsb_sy",)))

    def test_aliases_share_storage(self):
        p = build.load_profile("peral")
        m = build.Machine(synthetic_atf(p), b"", p)
        m.word(build.TAG, 0x1234)
        self.assertEqual(m.word(build.HIGH | build.TAG), 0x1234)
        m.word(build.HIGH | build.TAG, 0x5678)
        self.assertEqual(m.word(build.TAG), 0x5678)

    def test_budget_exhaustion_rejected(self):
        p = build.load_profile("peral")
        m = build.Machine(struct.pack("<I", 0x14000000), b"", p)
        with self.assertRaisesRegex(ValueError, "budget"):
            m.run(build.A, [(build.A, build.A + 4)], budget=2)

    def test_instruction_outside_whitelist_rejected(self):
        p = build.load_profile("peral")
        m = build.Machine(struct.pack("<I", 0xD65F03C0), b"", p)
        with self.assertRaisesRegex(ValueError, "Unmodelled PC"):
            m.run(build.A, [])


class CommandTests(unittest.TestCase):
    def test_unknown_input_does_not_create_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tee, lk, output = root / "tee.img", root / "lk.img", root / "result"
            tee.write_bytes(container_part("atf", b"synthetic"))
            lk.write_bytes(container_part("lk", b"synthetic"))
            before = tee.read_bytes()
            result = subprocess.run(
                [sys.executable, "-B", str(ROOT / "scripts/build.py"), "--profile", "peral",
                 "--tee", str(tee), "--lk", str(lk), "--out-dir", str(output)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Unknown tee SHA256", result.stderr)
            self.assertFalse(output.exists())
            self.assertEqual(tee.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
