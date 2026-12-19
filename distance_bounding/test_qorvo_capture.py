import ctypes as C
from fractions import Fraction
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).parent
DRIVER = HERE / "firmware/test_headers"

STUB = r"""
#include "deca_device_api.h"
#include <string.h>
static void stamp(uint8_t *p,unsigned first){for(unsigned i=0;i<5;i++)p[i]=first+i;}
void dwt_readtxtimestamp(uint8_t *p){stamp(p,1);}
void dwt_readrxtimestamp(uint8_t *p,dwt_ip_sts_segment_e s){stamp(p,s==DWT_COMPAT_NONE?2:99);}
void dwt_readrxtimestamp_sts(uint8_t *p){stamp(p,3);}
void dwt_readrxtimestamp_ipatov(uint8_t *p){stamp(p,4);}
int32_t dwt_readstsquality(int16_t *q,int32_t s){*q=61;return s==0?1:-1;}
int32_t dwt_readstsstatus(uint16_t *q,int32_t s){*q=7;return s==0?0:-1;}
void dwt_readdiagnostics(dwt_rxdiag_t *p){memset(p,0,sizeof(*p));p->stsF1=11;p->stsF2=22;p->stsF3=33;p->stsAccumCount=64;p->stsFpIndex=456;}
"""


class Rx(C.Structure):
    _fields_ = [
        ("adjusted_ticks", C.c_uint64),
        ("sts_ticks", C.c_uint64),
        ("ipatov_ticks", C.c_uint64),
        ("sts_f1", C.c_uint32),
        ("sts_f2", C.c_uint32),
        ("sts_f3", C.c_uint32),
        ("sts_status", C.c_uint16),
        ("sts_accumulation_count", C.c_uint16),
        ("sts_first_path_index", C.c_uint16),
        ("sts_quality", C.c_int16),
        ("quality_result", C.c_int32),
        ("status_result", C.c_int32),
    ]


class CaptureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="era-capture-")
        root = Path(cls.temp.name)
        (root / "stub.c").write_text(STUB)
        subprocess.run(
            [
                "cc",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-shared",
                "-fPIC",
                "-I",
                str(DRIVER),
                str(HERE / "qorvo_capture.c"),
                str(root / "stub.c"),
                "-o",
                str(root / "capture.so"),
            ],
            check=True,
        )
        cls.lib = C.CDLL(str(root / "capture.so"))
        cls.lib.era_qorvo_tx_ticks.restype = C.c_uint64
        cls.lib.era_qorvo_rx_capture.argtypes = [C.POINTER(Rx)]
        cls.lib.era_tick_interval.argtypes = [C.c_uint64] * 3 + [C.POINTER(C.c_uint64)]
        cls.lib.era_ticks_to_ps.argtypes = [
            C.c_uint64,
            C.POINTER(C.c_uint64),
            C.POINTER(C.c_uint64),
        ]

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_timestamp_sources_and_diagnostics_stay_distinct(self):
        self.assertEqual(
            self.lib.era_qorvo_tx_ticks(), int.from_bytes(bytes([1, 2, 3, 4, 5]), "little")
        )
        rx = Rx()
        self.lib.era_qorvo_rx_capture(C.byref(rx))
        self.assertEqual(rx.adjusted_ticks, int.from_bytes(bytes([2, 3, 4, 5, 6]), "little"))
        self.assertEqual(rx.sts_ticks, int.from_bytes(bytes([3, 4, 5, 6, 7]), "little"))
        self.assertEqual(rx.ipatov_ticks, int.from_bytes(bytes([4, 5, 6, 7, 8]), "little"))
        self.assertEqual([rx.sts_f1, rx.sts_f2, rx.sts_f3], [11, 22, 33])
        self.assertEqual(rx.sts_quality, 61)
        self.assertEqual(rx.sts_accumulation_count, 64)

    def test_guarded_40_bit_wrap(self):
        delta = C.c_uint64()
        self.assertEqual(self.lib.era_tick_interval(20, 2**40 - 10, 100, C.byref(delta)), 1)
        self.assertEqual(delta.value, 30)
        self.assertEqual(self.lib.era_tick_interval(200, 10, 100, C.byref(delta)), 0)
        self.assertEqual(self.lib.era_tick_interval(200, 10, 2**39, C.byref(delta)), 0)

    def test_nominal_conversion_is_outward_rounded(self):
        for ticks in [0, 1, 4991, 4992, 4993, 2**39 - 1]:
            low = C.c_uint64()
            high = C.c_uint64()
            self.assertEqual(self.lib.era_ticks_to_ps(ticks, C.byref(low), C.byref(high)), 1)
            exact = Fraction(ticks * 78125, 4992)
            self.assertLessEqual(low.value, exact)
            self.assertLessEqual(exact, high.value)
            self.assertLessEqual(high.value - low.value, 1)


if __name__ == "__main__":
    unittest.main()
