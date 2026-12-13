import io, os, shutil, sys, tempfile, unittest
from contextlib import redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import sentinel_lite as s  # noqa: E402


class Lite(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def w(self, rel, text):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)

    def ids(self):
        return [x["id"] for x in s.audit(self.d)[1]]

    def test_demo_app(self):
        _, f = s.audit(os.path.join(ROOT, "examples", "demo-app"))
        got = sorted((x["id"], x["file"]) for x in f)
        self.assertIn(("S01", "supabase/migrations/001_init.sql"), got)
        self.assertEqual(sum(1 for x in f if x["id"] == "S01"), 1)  # profiles has RLS
        self.assertEqual(sum(1 for x in f if x["id"] == "S04"), 2)

    def test_rls_enabled_passes(self):
        self.w("m.sql", "create table notes (id int);\nalter table notes enable row level security;\n")
        self.assertEqual(self.ids(), [])

    def test_hardcoded_live_key(self):
        key = "sk_" + "live_" + "A1b2C3d4E5f6G7h8I9j0"  # assembled at runtime, not a real key
        self.w("app/pay.ts", 'const stripe = new Stripe("' + key + '");\n')
        self.assertIn("S10", self.ids())

    def test_no_sql_info_and_exit_codes(self):
        self.w("app/page.tsx", "export default function P() { return null }\n")
        self.assertEqual(self.ids(), ["S00"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(s.main([self.d]), 0)
            self.assertEqual(s.main([os.path.join(ROOT, "examples", "demo-app")]), 1)
        self.assertIn("not a substitute for a formal security audit", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
