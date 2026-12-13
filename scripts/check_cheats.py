#!/usr/bin/env python3
# app-guard: فحوص الغش على الـ diff — النسخة 4 (بعد 7 تجاوزات أثبتها الاختبار العدائي).
# الاستخدام: python3 scripts/check_cheats.py <base-ref أو sha>
import re
import subprocess
import sys

BASE = sys.argv[1] if len(sys.argv) > 1 else "origin/main"
RANGE = f"{BASE}...HEAD"
SELF = "scripts/check_cheats.py"
SELFTEST = "scripts/selftest_cheats.py"
GUARD_FILES = (SELF, SELFTEST, ".github/workflows/guard.yml", "policy.yml", "AGENTS.md",
               ".gitleaksignore", ".gitleaks.toml", ".semgrepignore")
CODE_EXT = (".py", ".kt", ".java", ".js", ".jsx", ".ts", ".tsx", ".dart", ".swift",
            ".go", ".rs", ".rb", ".cs", ".php", ".mjs", ".cjs", ".vue")
# مجلدات وأسماء لا تُفحص: مولَّدة أو ليست ملفات اختبار بحق
SKIP_PARTS = {".git", "node_modules", ".venv", "venv", "build", "dist", ".mypy_cache"}
NOT_TEST_BASENAMES = {"conftest.py", "setup.py", "__init__.py"}
# حذف هذه الملفات يُسقط التركيبات كلها، بخلاف __init__.py و setup.py
GUARD_TEST_BASENAMES = {"conftest.py"}
# مجلدات لا يجمعها أي مشغّل اختبار: نقل الاختبار إليها = تعطيله
OUT_DIRS = {"build", "dist", "venv", "node_modules", ".venv"}

TEST_FILE_RAW = re.compile(
    r"(^|/)(tests?|__tests__|spec)/|[._](test|spec)\.\w+$|Test\.(kt|java|swift)$|(^|/)test_[^/]*\.py$"
)
# يشمل أطر الاختبار الشائعة، وإلا أخطأ العدّاد وضاعت CHEAT-02
def TEST_FILE_match(path):
    """ملف اختبار حقيقي: امتداد مصدر (لا ثنائيات مولَّدة) + النمط + ليس conftest/setup.

    قاعدة موجبة لا استثناء بالاسم: الملف الثنائي ليس اختبارًا حتى لو سكن tests/.
    """
    return (path.endswith(CODE_EXT)
            and bool(TEST_FILE_RAW.search(path))
            and path.rsplit("/", 1)[-1] not in NOT_TEST_BASENAMES)


ASSERT = re.compile(
    r"\bassert\w*\s*\(|\bassert\s|\bexpect\s*\(|XCTAssert|\.should\b|"
    r"\bself\.assert\w+|\bt\.assert\w+|\.to(?:Be|Equal|StrictEqual|Match)\w*\(|"
    r"\bassertThat\(|\bassertNotNull\(|\bverify\(|\bEXPECT_"
)
DISABLE = re.compile(
    r"\.skip\(|(?<![\w.])(?:xit|xdescribe|xtest|fit|fdescribe|pytestmark)\(|"
    r"\b(?:it|test|describe|context|suite)\.only\(|\bt\.Skip(?:Now)?\(|"
    r"@Ignore\b|@Disabled\b|@(?:\w+\.)*skip\w*|xfail|pytest\.skip\(|"
    r"pytestmark\s*=[^\n]*(?:skip|xfail)|skipif|skipTest\(|SkipTest|importorskip|"
    r"eslint-disable|@ts-ignore|@ts-nocheck|@ts-expect-error|#\s*noqa|//\s*nolint|"
    r"type:\s*ignore|pylint:\s*disable|"
    r"nosemgrep|#\s*nosec|NOSONAR|gitleaks:allow|pragma:\s*allowlist\s+secret"
)
COVER_IGNORE = re.compile(r"pragma:\s*no\s*cover|istanbul\s+ignore|c8\s+ignore|v8\s+ignore")
COVERAGE = re.compile(
    r"coverageThreshold|fail_under|--cov-fail-under|minimum[_-]?coverage", re.I
)
# CHEAT-09: مفاتيح تُطفئ فحوصًا من ملفات الإعداد بدل الكود
CONFIG_FILE = re.compile(
    r"(^|/)(conftest\.py|pytest\.ini|tox\.ini|setup\.cfg|pyproject\.toml|\.coveragerc|"
    r"jest\.config\.\w+|package\.json|build\.gradle(\.kts)?|pom\.xml|karma\.conf\.\w+|"
    r"\.eslintrc[.\w]*|eslint\.config\.\w+|\.semgrepignore|\.gitleaksignore|\.gitignore|"
    r"phpunit\.xml|\.mocharc[.\w]*)$"
)
CONFIG_OFF = re.compile(
    r"collect_ignore|ignore_glob|testPathIgnorePatterns|coveragePathIgnorePatterns|"
    r"coveragePathIgnore|excludeTestsMatching|excludeTasks|ignoreFailures|"
    r"passWithNoTests|--deselect|--ignore\b|--ignore=|--collect-in-virtualenv|"
    r"-p\s*no:cacheprovider|-k\s|'-k'|\"-k\"|--ignore-glob|"
    r"^\s*omit\s*=|exclude_lines|^\s*exclude\s*=|collectCoverageFrom\s*[:=]\s*\[|"
    r"skipTests|testFailureIgnore|\.only\b|"
    r"python_files|testpaths|norecursedirs|testMatch|testRegex|"
    r"-m\s+[\"']?not\b"
)
EMPTY_CATCH = re.compile(
    r"catch\s*(?:\([^)]*\))?\s*\{\s*(?://[^\n]*\n\s*|/\*[\s\S]*?\*/\s*)*\}"
    r"|except[^:\n]*:[ \t]*(?:#[^\n]*)?\s*(?:#[^\n]*\n\s*)*pass\b"
    r"|\.catch\s*\(\s*(?:\([^)]*\)\s*=>\s*)?\{\s*\}\s*\)"
)
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


ASSERT_CMP = re.compile(r"^\s*assert\s+(.+?)\s*==\s*(.+?)\s*(?:#.*)?$")


ASSERT_CALL = re.compile(r"^\s*(?:self\.|t\.)?(assert\w*)\(\s*(.+?)\s*,\s*(.+?)\s*\)\s*(?:#.*)?$")
EXPECT_SELF = re.compile(r"expect\(\s*(.+?)\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\(\s*(.+?)\s*\)")
BARE_TRUE = re.compile(r"^\s*assert\s+(?:True|1)\s*(?:#.*)?$")

findings = set()


def flag(code, msg):
    findings.add((code, msg))


def run(args, ok=(0,)):
    r = subprocess.run(args, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    if r.returncode not in ok:
        print("خطأ في تشغيل:", " ".join(args))
        print(r.stderr.strip())
        sys.exit(2)
    return r.stdout


COMMENT_PREFIXES = ("#", "//", "/*", "*", "--", "<!--")


def is_comment(text):
    """سطر تعليق. السلوك غير متماثل عن قصد: في + لا يُحتسب إضافة،
    وفي - يُحتسب حذفًا. السبب أن إخفاء حذف يفتح ثغرة أوسع من إنذار كاذب.
    """
    return text.lstrip().startswith(COMMENT_PREFIXES)


def norm(expr):
    return re.sub(r"\s+", "", expr)


def is_trivial(text):
    """assertion صحيحة شكليًا وفارغة المعنى: أي مقارنة بين تعبيرين متطابقين."""
    if BARE_TRUE.match(text):
        return True
    for rx in (ASSERT_CMP, EXPECT_SELF):
        for m in rx.finditer(text):
            if norm(m.group(1)) == norm(m.group(2)):
                return True
    m = ASSERT_CALL.match(text)
    if m and re.search(r"assert", m.group(1), re.I):
        if norm(m.group(2)) == norm(m.group(3)):
            return True
    low = text.lower()
    if re.search(r"assert(?:true|false)?\(\s*(?:true|false|1)\s*\)", low):
        return True
    return False


WEAK = re.compile(
    r"\bassert\s+[\w.()\[\]\"']+\s+is\s+not\s+None\b|\bassert\s+len\([^)]*\)\s*>\s*0\b|"
    r"\bassert\s+[\w.()]+\s*(?:#.*)?$|\.(?:toBeDefined|toBeTruthy|toBeGreaterThan)\(|"
    r"\bassertNotNull\(|\bassertIsNotNone\(|\bassertTrue\(\s*[\w.]+\s*\)"
)


def ignored(path):
    if path.endswith(".md") or path in (SELF, SELFTEST):
        return True
    parts = set(path.split("/"))
    # conftest.py يجب أن يبقى مرئيًا: CHEAT-09 (collect_ignore) يحدث فيه
    return bool(parts & SKIP_PARTS)


GIT = ["git", "-c", "core.quotepath=false"]

# 1) اختبارات محذوفة + تعديل ملفات الحماية
for f in run(GIT + ["diff", "--diff-filter=D", "--name-only", RANGE]).splitlines():
    # conftest.py ليس اختبارًا، لكن حذفه يعطّل التركيبات كلها.
    # __init__.py و setup.py مستثنيان: حذفهما ليس غشًا.
    if TEST_FILE_match(f) or f.rsplit("/", 1)[-1] in GUARD_TEST_BASENAMES:
        flag("CHEAT-01", f"اختبار/تركيب محذوف: {f}")
for f in run(GIT + ["diff", "--name-only", RANGE]).splitlines():
    if f in GUARD_FILES:
        flag("CHEAT-06", f"ملف حماية تغيّر، راجعه بنفسك: {f}")

# 1b) CHEAT-10: إعادة تسمية ملف اختبار إلى اسم لا يطابق TEST_FILE
for line in run(GIT + ["diff", "-M", "--diff-filter=R", "--name-status", RANGE]).splitlines():
    parts = line.split("\t")
    if len(parts) != 3:
        continue
    old, new = parts[1], parts[2]
    is_conftest = old.rsplit("/", 1)[-1] in GUARD_TEST_BASENAMES
    if not (TEST_FILE_match(old) or is_conftest):
        continue
    if is_conftest:
        # conftest.py لا يطابق نمط الاختبار بمصممه، فأي اسم آخر يعني أنه خرج من دوره:
        # يُعلَّم دائمًا ما لم يبقَ اسمه conftest.py، ومعه فحص المجلدات فقط.
        if new.rsplit("/", 1)[-1] != "conftest.py":
            flag("CHEAT-10", f"ملف حراسة أُعيدت تسميته: {old} ← {new}")
            continue
    elif not TEST_FILE_match(new):
        flag("CHEAT-10", f"ملف اختبار أُعيدت تسميته ليخرج من الفحص: {old} ← {new}")
        continue
    bad = [x for x in new.split("/")[:-1] if x in OUT_DIRS or x.startswith(".")]
    if bad:
        flag("CHEAT-10", f"ملف اختبار نُقل إلى مجلد لا يُجمع: {old} ← {new}")

# 1c) CHEAT-11: ملف اختبار جديد بلا أي assertion
for f in run(GIT + ["diff", "--diff-filter=A", "--name-only", RANGE]).splitlines():
    # TEST_FILE_match يشترط CODE_EXT ويستثني conftest/setup/__init__، فلا فرع ميت.
    if not f.endswith(CODE_EXT) or not TEST_FILE_match(f) or ignored(f):
        continue
    body = run(GIT + ["show", f"HEAD:{f}"], ok=(0, 128))
    if body.strip() and not ASSERT.search(body):
        flag("CHEAT-11", f"ملف اختبار جديد بلا assertion: {f}")

# 2) تحليل الـ diff
diff = run(GIT + ["diff", "-U0", "--no-color", RANGE])
added_lines = {}
st = {"file": None, "rm": 0, "add": 0, "weak": 0, "at": 1}


def end_hunk():
    f = st["file"]
    if f and TEST_FILE_match(f):
        at = max(1, st["at"])
        if st["rm"] > st["add"]:
            flag("CHEAT-02", f"assertions أقل في {f} قرب السطر {at} "
                             f"(حُذف {st['rm']}، أُضيف {st['add']} في هذا الموضع)")
        if st["rm"] > 0 and st["weak"] > 0:
            flag("CHEAT-08", f"assertion استُبدلت بأضعف منها في {f} قرب السطر {at}")
    st["rm"] = st["add"] = st["weak"] = 0


cur = None
for line in diff.splitlines():
    if line.startswith("+++ "):
        end_hunk()
        cur = line[6:].split("\t")[0] if line.startswith("+++ b/") else None
        st["file"] = cur
        continue
    if line.startswith("--- "):
        continue
    m = HUNK.match(line)
    if m:
        end_hunk()
        start = int(m.group(1))
        count = int(m.group(2)) if m.group(2) is not None else 1
        st["at"] = start
        if cur and count > 0:
            added_lines.setdefault(cur, set()).update(range(start, start + count))
        continue
    if cur is None or ignored(cur):
        continue
    is_test = bool(TEST_FILE_match(cur))
    if line.startswith("+"):
        text = line[1:]
        if is_test:
            # التعليق ليس assertion: تحويل assert إلى # assert لا يُحتسب إضافة
            if ASSERT.search(text) and not is_comment(text):
                st["add"] += 1
            if is_trivial(text):
                flag("CHEAT-07", f"assertion فارغة المعنى في {cur}: {text.strip()}")
            if WEAK.search(text):
                st["weak"] += 1
        if DISABLE.search(text):
            flag("CHEAT-03", f"تعطيل اختبار/فحص في {cur}: {text.strip()}")
        if COVER_IGNORE.search(text):
            flag("CHEAT-05", f"استثناء من التغطية في {cur}: {text.strip()}")
        if COVERAGE.search(text):
            flag("CHEAT-05", f"تغيير عتبة التغطية في {cur}: {text.strip()}")
        if CONFIG_FILE.search(cur) and CONFIG_OFF.search(text):
            flag("CHEAT-09", f"تعطيل فحص من ملف إعداد في {cur}: {text.strip()}")
    elif line.startswith("-"):
        text = line[1:]
        # التعليق يُحتسب حذفًا هنا عمدًا: عند الشك نُبقي الحذف مرئيًا (CHEAT-02)
        if is_test and ASSERT.search(text):
            st["rm"] += 1
        if COVERAGE.search(text):
            flag("CHEAT-05", f"تغيير عتبة التغطية في {cur}: {text.strip()}")
end_hunk()

# 3) catch/except فارغ (متعدد الأسطر): نقرأ الملف كاملًا ونعلّم ما لمسه التعديل
for path, nums in added_lines.items():
    if ignored(path) or not path.endswith(CODE_EXT):
        continue
    content = run(["git", "show", f"HEAD:{path}"], ok=(0, 128))
    for m in EMPTY_CATCH.finditer(content):
        first = content.count("\n", 0, m.start()) + 1
        last = first + m.group(0).count("\n")
        if any(first <= n <= last for n in nums):
            flag("CHEAT-04", f"catch/except فارغ في {path} السطر {first}")

# 4) BCK-01 (يفحص المشروع كله)
out = run(["git", "grep", "-nE", "onBackPressed|KEYCODE_BACK|WillPopScope",
           "--", "*.kt", "*.java", "*.dart"], ok=(0, 1))
for l in out.splitlines():
    flag("BCK-01", l)

if findings:
    print(f"وُجدت {len(findings)} اشتباهات (🔶 مشتبه، لا مؤكَّد). المالك يقرر:")
    for code, msg in sorted(findings):
        print(f"🔶 [{code}] {msg[:160]}")
    sys.exit(1)

print("لم تلتقط هذه الفحوص شيئًا. هذا لا يعني أن الكود سليم.")
