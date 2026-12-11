import tempfile
import unittest
from pathlib import Path

import build_list as b

IOC = """\
- name: SpyOne
  names:
    - SpyOne
  packages:
    - com.spyone.agent
    - com.spyone.helper
  certificates:
    - AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01
- name: Cerberus
  packages:
    - com.lsdroid.cerberus
- name: SpyTwo
  packages:
    - org.spytwo.monitor
"""

WATCHWARE = """\
- name: WatchIt
  packages:
    - net.watchit.kids
    - com.spyone.agent
"""


class BuildListTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.ioc = self.dir / "ioc.yaml"
        self.watch = self.dir / "watchware.yaml"
        self.ioc.write_text(IOC, encoding="utf-8")
        self.watch.write_text(WATCHWARE, encoding="utf-8")
        self.out = self.dir / "v1" / "indicators.bin"

    def tearDown(self):
        self.tmp.cleanup()

    def run_build(self, version="202612110700", min_entries=3, allow_drop=False, ioc=None):
        return b.build(ioc or self.ioc, self.watch, "2026-10-20", version, self.out, min_entries, allow_drop)

    def test_header_has_version_date_count(self):
        self.assertEqual(b.WRITTEN, self.run_build())
        lines = b.decode(self.out.read_bytes())
        self.assertEqual(b.CREDIT, lines[0])
        self.assertEqual(["# version: 202612110700", "# date: 2026-10-20", "# count: 5"], lines[1:4])
        self.assertEqual(b.COLUMNS, lines[4])
        self.assertEqual(5, len(b.entries(lines)))
        rows = {line.split("\t")[0]: line.split("\t") for line in b.entries(lines)}
        self.assertEqual("stalkerware", rows["com.spyone.agent"][2])  # the stronger label wins
        self.assertEqual("SpyOne/WatchIt", rows["com.spyone.agent"][1])
        self.assertEqual("ABCDEF0123456789ABCDEF0123456789ABCDEF01", rows["com.spyone.agent"][3])
        self.assertEqual("dualuse", rows["com.lsdroid.cerberus"][2])
        self.assertEqual("watchware", rows["net.watchit.kids"][2])

    def test_unchanged_ignores_header(self):
        self.assertEqual(b.WRITTEN, self.run_build("202612110700"))
        before = self.out.read_bytes()
        self.assertEqual(b.UNCHANGED, self.run_build("202612180400"))
        self.assertEqual(before, self.out.read_bytes())

    def test_changed_list_is_written_with_new_version(self):
        self.run_build("202612110700")
        self.watch.write_text(WATCHWARE + "- name: New\n  packages:\n    - com.newspy.app\n", encoding="utf-8")
        self.assertEqual(b.WRITTEN, self.run_build("202612180400"))
        self.assertIn("# version: 202612180400", b.decode(self.out.read_bytes()))

    def test_refuses_under_minimum(self):
        empty = self.dir / "empty.yaml"
        empty.write_text("", encoding="utf-8")
        self.watch.write_text("", encoding="utf-8")
        self.assertEqual(b.REFUSED, self.run_build(ioc=empty))
        self.assertFalse(self.out.exists())
        self.assertEqual(b.REFUSED, b.build(self.ioc, self.watch, "2026-10-20", "202612110700", self.out))  # default 400

    def test_refuses_big_drop_unless_allowed(self):
        self.assertEqual(b.WRITTEN, self.run_build("202612110700"))
        before = self.out.read_bytes()
        small = self.dir / "small.yaml"
        small.write_text("- name: SpyTwo\n  packages:\n    - org.spytwo.monitor\n", encoding="utf-8")
        self.watch.write_text("- name: WatchIt\n  packages:\n    - net.watchit.kids\n", encoding="utf-8")
        # 5 -> 2 packages is a 60 % drop
        self.assertEqual(b.REFUSED, self.run_build("202612180400", min_entries=1, ioc=small))
        self.assertEqual(before, self.out.read_bytes())
        self.assertEqual(b.WRITTEN, self.run_build("202612180400", min_entries=1, allow_drop=True, ioc=small))

    def test_bad_date_or_version_is_refused(self):
        self.assertEqual(b.REFUSED, b.build(self.ioc, self.watch, "20.10.2026", "202612110700", self.out, 3))
        self.assertEqual(b.REFUSED, b.build(self.ioc, self.watch, "2026-10-20", "", self.out, 3))

    def test_output_is_masked(self):
        self.run_build()
        raw = self.out.read_bytes()
        for name in (b"com.spyone.agent", b"spyone", b"stalkerware", b"Echap"):
            self.assertNotIn(name, raw)
        self.assertNotEqual(b"\x1f\x8b", raw[:2])  # not a plain gzip file either

    def test_check_command(self):
        self.run_build()
        self.assertEqual(b.WRITTEN, b.check(self.out, 5))
        self.assertEqual(b.REFUSED, b.check(self.out, 6))


if __name__ == "__main__":
    unittest.main()
