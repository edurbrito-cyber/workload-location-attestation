"""Native execution of the actual RF-test controller against a mock radio."""

import ctypes as C
from pathlib import Path
import subprocess
import tempfile
import unittest
from receiver_policy import verify_receiver_capture

HERE = Path(__file__).resolve().parent
SDK = HERE / "test_headers"

MOCK = r"""
#include <string.h>
#include "rf_probe.h"
static dwt_sts_cp_key_t key;
static dwt_sts_cp_iv_t iv;
static uint32_t dx;
int loads;
int aborted_with_wrong_key;
void __real_dwt_configurestskey(dwt_sts_cp_key_t *p){key=*p;}
void dwt_configurestsiv(dwt_sts_cp_iv_t *p){iv=*p;}
void dwt_configurestsloadiv(void){loads++;}
void dwt_readfromdevice(uint32_t id,uint16_t off,uint16_t len,uint8_t *p){
    (void)off;if(id==0x2000c)memcpy(p,&key,len);
    else if(id==0x2001c)memcpy(p,&iv,len);else if(id==0x2c)memcpy(p,&dx,len);else memset(p,0,len);
}
void dwt_setdelayedtrxtime(uint32_t v){dx=v;}
void dwt_forcetrxoff(void){aborted_with_wrong_key=(key.key0==(11^1));}
uint32_t read_dx(void){return dx;}
void seed(void){
    key=(dwt_sts_cp_key_t){11,22,33,44};iv=(dwt_sts_cp_iv_t){5,6,7,8};
    era_rf_note_key(&key);loads=0;dx=100000;aborted_with_wrong_key=0;
}
uint32_t read_key0(void){return key.key0;}
uint32_t read_iv0(void){return iv.iv0;}
"""


class RfProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        (root / "mock.c").write_text(MOCK)
        cls.libs = {}
        for flag in [0, 1]:
            out = root / f"rf{flag}.so"
            subprocess.run(
                [
                    "cc",
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-shared",
                    "-fPIC",
                    "-DERA_RF_TEST_BUILD=" + str(flag),
                    "-I",
                    str(HERE),
                    "-I",
                    str(SDK),
                    str(HERE / "rf_probe.c"),
                    str(root / "mock.c"),
                    "-o",
                    str(out),
                ],
                check=True,
            )
            cls.libs[flag] = C.CDLL(str(out))

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_normal_build_refuses_fault_modes(self):
        lib = self.libs[0]
        self.assertEqual(lib.era_rf_mode_valid(0), 1)
        self.assertEqual(lib.era_rf_mode_valid(1), 0)
        self.assertEqual(lib.era_rf_mode_valid(2), 0)
        self.assertEqual(lib.era_rf_mode_valid(3), 0)
        self.assertEqual(lib.era_rf_mode_valid(4), 0)
        lib.era_rf_reset(2)
        lib.seed()
        self.assertEqual(lib.era_rf_before_tx(0), -1)
        self.assertEqual(lib.read_key0(), 11)

    def test_fault_requires_a_known_radio_key(self):
        lib = self.libs[1]
        lib.era_rf_reset(2)
        self.assertEqual(lib.era_rf_before_tx(0), -1)

    def test_one_shot_changes_sts_and_restores_original_key_and_iv(self):
        lib = self.libs[1]
        lib.era_rf_reset(1)
        lib.seed()
        self.assertEqual(lib.era_rf_before_tx(67), 0)
        self.assertEqual(lib.era_rf_before_tx(0), 1)
        self.assertEqual(lib.read_key0(), 11 ^ 1)
        lib.era_rf_restore()
        self.assertEqual(lib.read_key0(), 11)
        self.assertEqual(lib.read_iv0(), 5)
        self.assertEqual(lib.era_rf_before_tx(0), 0)

    def test_repeated_faults_and_overlapping_transmission_rejected(self):
        lib = self.libs[1]
        lib.era_rf_reset(2)
        lib.seed()
        for _ in range(3):
            self.assertEqual(lib.era_rf_before_tx(0), 1)
            self.assertEqual(lib.era_rf_before_tx(0), -1)
            lib.era_rf_restore()
            self.assertEqual(lib.read_key0(), 11)

    def test_rf_test_build_is_excluded_from_bound_appraisal(self):
        s = dict(
            rf_probe=dict(test_build=True),
            receiver=dict(
                profile=1, threshold=64, expected_accumulation=128, seen=0, accepted=0, rejected=0
            ),
            sts_length=2,
            events=[],
        )
        with self.assertRaisesRegex(ValueError, "excluded"):
            verify_receiver_capture(s)
        self.assertEqual(verify_receiver_capture(s, allow_rf_test=True)["seen"], 0)

    def test_early_probe_advances_and_restores_delayed_schedule(self):
        lib = self.libs[1]
        lib.era_rf_reset(3)
        lib.seed()
        self.assertEqual(lib.era_rf_before_tx(0), 1)
        self.assertEqual(lib.era_rf_schedule(1), 1)
        self.assertEqual(lib.read_dx(), 100000 - 256)
        lib.era_rf_restore()
        self.assertEqual(lib.read_dx(), 100000)
        self.assertEqual(lib.era_rf_before_tx(0), 0)

    def test_early_probe_refuses_immediate_transmission(self):
        lib = self.libs[1]
        lib.era_rf_reset(4)
        lib.seed()
        lib.era_rf_before_tx(0)
        self.assertEqual(lib.era_rf_schedule(0), 0)
        self.assertEqual(lib.read_dx(), 100000)
        lib.era_rf_restore()
        self.assertEqual(lib.read_key0(), 11)

    def test_abort_stops_radio_before_restoring_keys_and_refuses_new_transmissions(self):
        lib = self.libs[1]
        lib.era_rf_reset(4)
        lib.seed()
        lib.era_rf_before_tx(0)
        lib.era_rf_schedule(1)
        lib.era_rf_abort()
        self.assertEqual(C.c_int.in_dll(lib, "aborted_with_wrong_key").value, 1)
        self.assertEqual(lib.read_key0(), 11)
        self.assertEqual(lib.read_dx(), 100000)
        self.assertEqual(lib.era_rf_before_tx(0), -1)
        self.assertEqual(lib.era_rf_before_tx(67), -1)


if __name__ == "__main__":
    unittest.main()
