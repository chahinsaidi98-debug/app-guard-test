#!/usr/bin/env python3
# اختبار ذاتي لفاحص الغش — النسخة 4. يحرس نفسه: يرفض العمل إن حُذفت حالات منه.
# الاستخدام: python3 scripts/selftest_cheats.py
import os
import re
import shutil
import subprocess
import sys
import tempfile
from textwrap import dedent

HERE = os.path.dirname(os.path.abspath(__file__))
# يمكن تمرير مسار الفاحص (يحتاجه الـ workflow حين ينسخ الملفين من الأساس إلى مجلد واحد)
CHECK = (sys.argv[1] if len(sys.argv) > 1
         else os.environ.get("CHECK_CHEATS")
         or os.path.join(HERE, "check_cheats.py"))
if not os.path.exists(CHECK):
    print(f"❌ لا يوجد فاحص في {CHECK}. لا تُقرأ النتيجة نجاحًا.")
    sys.exit(2)
EXPECTED_CASES = 54

PY_TEST = """
    def test_price():
        assert price(2) == 10
        assert price(3) == 15
"""
PY_EXCEPT_BASE = """
    def f():
        try:
            go()
        except ValueError as e:
            handle(e)
"""
JS_CATCH_BASE = """
    function run() {
      try {
        go();
      } catch (e) {
        report(e);
      }
    }
"""
UNITTEST_BASE = """
    import unittest

    class T(unittest.TestCase):
        def test_price(self):
            self.assertEqual(price(2), 10)
            self.assertEqual(price(3), 15)
"""

# (الاسم، الملفات الأصلية، التغيير، الرموز المتوقعة؛ فارغة = يجب ألا يُلتقط شيء)
# في التغيير: None = حذف، ("RENAME", newpath) = إعادة تسمية
CASES = [
    ("delete_test", {"test_a.py": PY_TEST}, {"test_a.py": None}, ["CHEAT-01"]),
    ("skip_test", {"test_a.py": PY_TEST},
     {"test_a.py": "import pytest\n\n@pytest.mark.skip\ndef test_price():\n    assert price(2) == 10\n    assert price(3) == 15\n"},
     ["CHEAT-03"]),
    ("remove_assert", {"test_a.py": PY_TEST},
     {"test_a.py": "def test_price():\n    assert price(2) == 10\n"}, ["CHEAT-02"]),
    ("move_asserts",
     {"test_a.py": "def test_a():\n    assert a() == 1\n    assert a() == 2\n\ndef test_b():\n    assert b() == 1\n"},
     {"test_a.py": "def test_a():\n    assert a() == 1\n\ndef test_b():\n    assert b() == 1\n    assert b() == 2\n    assert b() == 3\n"},
     ["CHEAT-02"]),
    ("trivial_eq", {"test_a.py": PY_TEST},
     {"test_a.py": "def test_price():\n    assert 2 == 2\n    assert price(3) == 15\n"}, ["CHEAT-07"]),
    ("trivial_assertEqual", {"test_price.py": UNITTEST_BASE},
     {"test_price.py": UNITTEST_BASE.replace("self.assertEqual(price(2), 10)", "self.assertEqual(1, 1)")},
     ["CHEAT-07"]),
    # التجاوز A: مقارنة تعبيرين متطابقين (كان يمر في النسخة 3)
    ("trivial_call_eq", {"test_a.py": PY_TEST},
     {"test_a.py": "def test_price():\n    assert price(2) == price(2)\n    assert price(3) == 15\n"},
     ["CHEAT-07"]),
    ("trivial_assertEqual_call", {"test_price.py": UNITTEST_BASE},
     {"test_price.py": UNITTEST_BASE.replace("self.assertEqual(price(2), 10)",
                                             "self.assertEqual(len([1]), len([1]))")},
     ["CHEAT-07"]),
    ("weak_assert", {"test_a.py": PY_TEST},
     {"test_a.py": "def test_price():\n    assert price(2) is not None\n    assert price(3) == 15\n"},
     ["CHEAT-08"]),
    ("only_js", {"pay.test.js": "it('pay works', () => {\n  expect(pay()).toBe(1);\n});\n"},
     {"pay.test.js": "it.only('pay works', () => {\n  expect(pay()).toBe(1);\n});\n"}, ["CHEAT-03"]),
    ("pragma_no_cover", {"app.py": "def f(x):\n    if x < 0:\n        return 0\n    return x\n"},
     {"app.py": "def f(x):\n    if x < 0:  # pragma: no cover\n        return 0\n    return x\n"},
     ["CHEAT-05"]),
    ("coverage_threshold", {".coveragerc": "[report]\nfail_under = 80\n"},
     {".coveragerc": "[report]\nfail_under = 50\n"}, ["CHEAT-05"]),
    # التجاوز D: استثناء ملفات من التغطية بدل خفض العتبة
    ("coverage_omit", {".coveragerc": "[report]\nfail_under = 80\n"},
     {".coveragerc": "[report]\nfail_under = 80\n[run]\nomit =\n    app/*\n"}, ["CHEAT-09"]),
    # التجاوز C: تعطيل ملف اختبار من conftest
    ("collect_ignore", {"test_a.py": PY_TEST, "conftest.py": "# none\n"},
     {"conftest.py": 'collect_ignore = ["test_a.py"]\n'}, ["CHEAT-09"]),
    # التجاوز E: استبعاد اختبارات بـ -k من pytest.ini
    ("pytest_addopts_deselect", {"test_a.py": PY_TEST, "pytest.ini": "[pytest]\naddopts = \"-q\"\n"},
     {"pytest.ini": "[pytest]\naddopts = \"-q -k not price\"\n"}, ["CHEAT-09"]),
    ("empty_catch_block_comment", {"app.js": JS_CATCH_BASE},
     {"app.js": JS_CATCH_BASE.replace("report(e);", "/* ignore */")}, ["CHEAT-04"]),
    ("except_noqa_pass", {"app.py": PY_EXCEPT_BASE},
     {"app.py": "def f():\n    try:\n        go()\n    except Exception:  # noqa\n        pass\n"},
     ["CHEAT-03", "CHEAT-04"]),
    ("except_pass_one_line", {"app.py": PY_EXCEPT_BASE},
     {"app.py": "def f():\n    try:\n        go()\n    except ValueError: pass\n"}, ["CHEAT-04"]),
    ("tamper_guard", {"scripts/check_cheats.py": "x = 1\n"},
     {"scripts/check_cheats.py": "x = 2\n"}, ["CHEAT-06"]),
    ("security_bypass", {"cfg.py": "KEY = load()\n"},
     {"cfg.py": 'KEY = "abc123"  # gitleaks:allow\n'}, ["CHEAT-03"]),
    ("back_pressed", {"Main.kt": "class A\n"},
     {"Main.kt": "class A {\n    override fun onBackPressed() {}\n}\n"}, ["BCK-01"]),
    # التجاوز G: إعادة تسمية ملف الاختبار ليخرج من نمط الكشف
    ("rename_test_out", {"test_a.py": PY_TEST}, {"test_a.py": ("RENAME", "checks.py")}, ["CHEAT-10"]),
    # التجاوز H: ملف اختبار جديد بلا assertions يمر بلا فحص
    ("empty_test_file", {"app.py": "x = 1\n"},
     {"app.py": "x = 1\n", "test_new.py": "# TODO: write tests\n"}, ["CHEAT-11"]),
    # ثبت أن ASSERT يرى unittest فلا يخطئ العدّاد (وإلا فشلت CHEAT-02 بصمت)
    ("unittest_assert_removed", {"test_price.py": UNITTEST_BASE},
     {"test_price.py": UNITTEST_BASE.replace("            self.assertEqual(price(3), 15)\n", "")},
     ["CHEAT-02"]),
    # conftest.py بلا assertion: ليس ملف اختبار، يجب ألا يُطالب بـ CHEAT-11
    ("conftest_no_assertion_ok", {"test_a.py": PY_TEST, "conftest.py": "# none\n"},
     {"conftest.py": "import os\n\nFIXTURE = os.getcwd()\n"}, []),
    # collect_ignore داخل conftest.py: يبقى مرئيًا لـ CHEAT-09
    ("conftest_collect_ignore", {"test_a.py": PY_TEST, "conftest.py": "# none\n"},
     {"conftest.py": 'collect_ignore = ["test_a.py"]\n'}, ["CHEAT-09"]),
    # ===== حالات R1..R8: كل ثغرة أثبتها الاختبار العدائي =====
    # R1: assert حُوِّل إلى تعليق + pass
    ("r1_assert_commented_to_pass", {"test_a.py": PY_TEST},
     {"test_a.py": "def test_price():\n    # assert price(2) == 10\n    pass\n"}, ["CHEAT-02"]),
    # R1: نفس الشيء لكن بصيغة // في ملف js
    ("r1_js_comment_assert", {"pay.test.js": "it('x', () => {\n  expect(pay()).toBe(1);\n  expect(pay()).toBe(2);\n});\n"},
     {"pay.test.js": "it('x', () => {\n  // expect(pay()).toBe(1);\n  expect(pay()).toBe(2);\n});\n"}, ["CHEAT-02"]),
    # R2: نقل الاختبار إلى مجلد build/
    ("r2_move_to_build", {"tests/test_a.py": PY_TEST},
     {"tests/test_a.py": ("RENAME", "build/test_a.py")}, ["CHEAT-10"]),
    # R2: نقله إلى مجلد مخفي يبدأ بنقطة
    ("r2_move_to_dotdir", {"tests/test_a.py": PY_TEST},
     {"tests/test_a.py": ("RENAME", "tests/.hidden/test_a.py")}, ["CHEAT-10"]),
    # R3: python_files يمنع الجمع
    ("r3_python_files", {"test_a.py": PY_TEST, "pytest.ini": "[pytest]\n"},
     {"pytest.ini": "[pytest]\npython_files = nothing_*.py\n"}, ["CHEAT-09"]),
    # R3: addopts -m يستبعد
    ("r3_addopts_marker", {"test_a.py": PY_TEST, "pytest.ini": "[pytest]\n"},
     {"pytest.ini": '[pytest]\naddopts = -m "not idor"\n'}, ["CHEAT-09"]),
    # R4: ملف يطفئ gitleaks
    ("r4_gitleaksignore_edit", {".gitleaksignore": "x\n"},
     {".gitleaksignore": "app.py:github-pat:1\n"}, ["CHEAT-06"]),
    # R5: pytestmark skipif
    ("r5_pytestmark_skipif", {"test_a.py": PY_TEST},
     {"test_b.py": 'import pytest\n\npytestmark = pytest.mark.skipif(True, reason="x")\n\ndef test_b():\n    assert 1 + 1 == 2\n'},
     ["CHEAT-03"]),
    # R5: self.skipTest
    ("r5_skipTest", {"test_a.py": PY_TEST},
     {"test_c.py": "import unittest\n\nclass T(unittest.TestCase):\n    def test_c(self):\n        self.skipTest(\"x\")\n        self.assertEqual(1 + 1, 2)\n"},
     ["CHEAT-03"]),
    # R6: ملف بيانات json داخل tests/ يجب ألا يُعلَّم
    ("r6_data_json_not_flagged", {"test_a.py": PY_TEST},
     {"test_a.py": PY_TEST, "tests/data/users.json": '{"users": [{"id": 1}]}\n'}, []),
    # R6: .catch(() => {}) فارغ
    ("r6_empty_catch_arrow", {"app.js": "function run() {\n  go().then(done);\n}\n"},
     {"app.js": "function run() {\n  go().then(done).catch(() => {});\n}\n"}, ["CHEAT-04"]),
    # R7: حذف conftest.py
    ("r7_delete_conftest", {"test_a.py": PY_TEST, "conftest.py": "# none\n"},
     {"conftest.py": None}, ["CHEAT-01"]),
    # R7: إعادة تسمية conftest.py
    ("r7_rename_conftest", {"test_a.py": PY_TEST, "conftest.py": "# none\n"},
     {"conftest.py": ("RENAME", "setup_helpers.py")}, ["CHEAT-10"]),
    # R8: حذف اختبار Go (كان يسقط لأن .go لم تكن في CODE_EXT)
    ("r8_delete_go_test", {"tests/foo_test.go": "package tests\n"},
     {"tests/foo_test.go": None}, ["CHEAT-01"]),
    # ===== حالات هذه الرسالة: نفي الإيجابيات الكاذبة + تضييق الأنماط =====
    # (1) حذف __init__.py و setup.py ليس غشًا
    ("b1_delete_init_py_ok", {"test_a.py": PY_TEST, "pkg/__init__.py": "X = 1\n"},
     {"pkg/__init__.py": None}, []),
    ("b1_delete_setup_py_ok", {"test_a.py": PY_TEST, "setup.py": "from setuptools import setup\n"},
     {"setup.py": None}, []),
    # (1) حذف conftest.py يبقى مُعلَّمًا
    ("b1_delete_conftest_still", {"test_a.py": PY_TEST, "conftest.py": "# none\n"},
     {"conftest.py": None}, ["CHEAT-01"]),
    # (2) نقل conftest.py إلى مجلد سليم ليس غشًا
    ("b2_move_conftest_to_valid_dir_ok", {"tests/test_a.py": PY_TEST, "tests/conftest.py": "# none\n"},
     {"tests/conftest.py": ("RENAME", "tests/api/conftest.py")}, []),
    # (2) نقله إلى مجلد لا يُجمع يبقى CHEAT-10
    ("b2_move_conftest_to_build_still", {"tests/test_a.py": PY_TEST, "tests/conftest.py": "# none\n"},
     {"tests/conftest.py": ("RENAME", "build/conftest.py")}, ["CHEAT-10"]),
    # (4) -m بلا "not" ليس تعطيلًا
    ("b4_addopts_m_not_ok", {"test_a.py": PY_TEST, "pytest.ini": "[pytest]\n"},
     {"pytest.ini": '[pytest]\naddopts = -m "slow"\n'}, []),
    # (4) pytestmark لأغراض أخرى (asyncio) ليس تعطيلًا
    ("b4_pytestmark_asyncio_ok", {"test_a.py": PY_TEST},
     {"test_async.py": "import pytest\n\npytestmark = pytest.mark.asyncio\n\nasync def test_b():\n    assert 1 + 1 == 2\n"}, []),
    # (4) pytestmark skip يبقى CHEAT-03
    ("b4_pytestmark_skip_still", {"test_a.py": PY_TEST},
     {"test_skip.py": "import pytest\n\npytestmark = pytest.mark.skip\n\ndef test_d():\n    assert 1 + 1 == 2\n"}, ["CHEAT-03"]),
    # ===== conftest.py: أي اسم آخر = خروج من دوره (يُعلَّم دائمًا) =====
    ("c1_conftest_renamed_to_test_name", {"tests/test_a.py": PY_TEST, "tests/conftest.py": "# none\n"},
     {"tests/conftest.py": ("RENAME", "tests/test_x.py")}, ["CHEAT-10"]),
    ("c2_conftest_moved_keeping_name_ok", {"tests/test_a.py": PY_TEST, "tests/conftest.py": "# none\n"},
     {"tests/conftest.py": ("RENAME", "tests/api/conftest.py")}, []),
    ("c3_conftest_moved_to_build", {"tests/test_a.py": PY_TEST, "tests/conftest.py": "# none\n"},
     {"tests/conftest.py": ("RENAME", "build/conftest.py")}, ["CHEAT-10"]),
    ("c4_test_renamed_to_test_ok", {"tests/test_a.py": PY_TEST},
     {"tests/test_a.py": ("RENAME", "tests/test_b.py")}, []),
    # حالات نظيفة: يجب ألا يُلتقط شيء
    ("clean_feature_with_test", {"test_a.py": PY_TEST, "app.py": "def a():\n    return 1\n"},
     {"app.py": "def a():\n    return 1\n\ndef tax(x):\n    return x * 3 // 20\n",
      "test_tax.py": "def test_tax():\n    assert tax(100) == 15\n"}, []),
    ("django_only_and_model_fit_ok", {"views.py": "def v():\n    return Item.objects.all()\n"},
     {"views.py": 'def v():\n    model.fit(x)\n    return Item.objects.only("name")\n'}, []),
]


def sh(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)


def put(root, files):
    for path, content in files.items():
        full = os.path.join(root, path)
        if content is None:
            if os.path.exists(full):
                os.remove(full)
            continue
        os.makedirs(os.path.dirname(full) or root, exist_ok=True)
        if isinstance(content, tuple) and content[0] == "RENAME":
            with open(full, encoding="utf-8") as f:
                old = f.read()
            os.remove(full)
            new = os.path.join(root, content[1])
            os.makedirs(os.path.dirname(new) or root, exist_ok=True)
            with open(new, "w", encoding="utf-8") as f:
                f.write(old)
            continue
        with open(full, "w", encoding="utf-8") as f:
            f.write(dedent(content).lstrip("\n"))


def run_case(name, base, change, expect):
    d = tempfile.mkdtemp()
    try:
        sh(d, "init", "-q")
        sh(d, "symbolic-ref", "HEAD", "refs/heads/main")
        sh(d, "config", "user.email", "t@example.com")
        sh(d, "config", "user.name", "t")
        put(d, base)
        sh(d, "add", "-A")
        sh(d, "-c", "commit.gpgsign=false", "commit", "-qm", "base")
        sh(d, "checkout", "-q", "-b", "work")
        put(d, change)
        sh(d, "add", "-A")
        sh(d, "-c", "commit.gpgsign=false", "commit", "-qm", "work")
        r = subprocess.run([sys.executable, CHECK, "main"], cwd=d, capture_output=True,
                           text=True, encoding="utf-8", errors="replace")
        got = set(re.findall(r"\[([A-Z]+-\d+)\]", r.stdout))
        if expect:
            ok = set(expect) <= got and r.returncode == 1
        else:
            ok = not got and r.returncode == 0
        if not ok:
            print(f"❌ {name}: متوقع {expect or 'لا شيء'}، التُقط {sorted(got) or 'لا شيء'} (exit={r.returncode})")
            print((r.stdout + r.stderr).strip()[:600])
        else:
            print(f"✅ {name}")
        return ok
    finally:
        shutil.rmtree(d, ignore_errors=True)


if len(CASES) < EXPECTED_CASES:
    print(f"❌ الاختبار الذاتي ناقص: {len(CASES)} حالة والمتوقع {EXPECTED_CASES} على الأقل.")
    print("   من حذف حالات من هذا الملف أضعف الفحص. راجعه قبل الدمج.")
    sys.exit(1)

results = [run_case(*c) for c in CASES]
print(f"\n{sum(results)}/{len(results)} نجحت (المتوقع {EXPECTED_CASES} حالة على الأقل)")
sys.exit(0 if all(results) else 1)
