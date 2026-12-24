#!/usr/bin/env python3
"""Runs the original gitleaks and this one on the same input and compares everything they do:
output, messages, exit code and reports. The original finds secrets in random order, so both
sides are sorted first.

    compare/run.py --ref PATH [--new PATH] [--src GITLEAKS_SOURCE] [--seed N] [--count N] [GROUP...]
"""
import argparse, base64, bz2, csv, functools, gzip, io, json, lzma, multiprocessing, os, random, re, shutil, string, struct, subprocess, sys, tarfile, tempfile, time, urllib.parse, zipfile, zlib

import certificates

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FORMATS = ["json", "csv", "junit", "sarif"]

class Case:
    """`setup` are shell commands that run before each program, in a fresh folder."""
    def __init__(self, argv, files=None, env=None, stdin=b"", setup="", links=(), modes=(), only=None, wait=60):
        self.argv, self.files, self.env, self.stdin = argv, files or {}, env or {}, stdin
        self.setup, self.links, self.modes, self.only, self.wait = setup, links, modes, only, wait

    def __str__(self):
        shown = {k: v for k, v in vars(self).items() if v and k not in ("argv", "wait")}
        return f"gitleaks {' '.join(repr(a) for a in self.argv)}  {str(shown)[:1500]}"

GIT_ENV = {f"GIT_{who}_{what}": value for who in ("AUTHOR", "COMMITTER") for what, value in
           (("NAME", "Ann Żuk"), ("EMAIL", "ann@example.com"), ("DATE", "2024-03-05T10:20:30+0230"))}

def run(binary, case, home):
    if os.path.exists(home):
        subprocess.run(["chmod", "-R", "u+rwx", home], stderr=subprocess.DEVNULL)
        shutil.rmtree(home)
    os.makedirs(home + "/w")
    os.makedirs(home + "/bin")
    # The help and some messages show the name it was started with.
    os.symlink(binary, home + "/bin/gitleaks")
    for name, data in case.files.items():
        path = os.path.join(home, "w", name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f: f.write(data if isinstance(data, bytes) else data.encode())
    for name, target in case.links: os.symlink(target, os.path.join(home, "w", name))
    env = {"HOME": home, "PATH": "/opt/homebrew/bin:/usr/bin:/bin", "TERM": "xterm", "TZ": "Europe/Warsaw", "GIT_CONFIG_NOSYSTEM": "1", **GIT_ENV}
    if case.setup: subprocess.run(["sh", "-ec", case.setup], cwd=home + "/w", env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    for name, mode in case.modes: os.chmod(os.path.join(home, "w", name), mode)
    env.update(case.env)
    try:
        # From a pipe, the original reads whatever is there at the moment.
        with open(home + "/stdin", "wb") as f: f.write(case.stdin)
        p = subprocess.run([home + "/bin/gitleaks"] + case.argv, env=env, cwd=home + "/w", stdin=open(home + "/stdin", "rb"), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=case.wait)
        out, err, code = p.stdout, p.stderr, p.returncode
    except subprocess.TimeoutExpired:
        out, err, code = b"", b"", "timeout"
    subprocess.run(["chmod", "-R", "u+rwx", home], stderr=subprocess.DEVNULL)
    left = {}
    for base, dirs, names in os.walk(home + "/w"):
        if ".git" in dirs: dirs.remove(".git")
        for n in names:
            path = os.path.join(base, n)
            name = os.path.relpath(path, home + "/w")
            if name in case.files or os.path.islink(path) or not name.startswith("report"): continue
            with open(path, "rb") as f: left[name] = tidy_report(f.read())
    return {"code": code, "stdout": tidy_output(out), "stderr": tidy_errors(err), "files": left}

def tidy_errors(err):
    err = certificates.tidy(err)
    err = re.sub(rb"\d+:\d\d[AP]M", b"<time>", err)
    err = re.sub(rb"\) in (\d+h)?(\d+m)?[\d.]+(\xc2\xb5|m|n)?s", b") in <took>", err)
    err = re.sub(rb"completed in (\d+h)?(\d+m)?[\d.]+(\xc2\xb5|m|n)?s", b"completed in <took>", err)
    # A crash shows where it happened in the Go code.
    err = re.sub(rb"(?s)(panic: [^\n]*\n).*", rb"\1", err)
    # The original picks one of these at random.
    err = re.sub(rb"application/(vnd.ms-powerpoint|vnd.ms-excel|msword)", b"application/<office>", err)
    err = re.sub(rb"application/(x-unix-archive|vnd.debian.binary-package)", b"application/<ar>", err)
    # Only said when the machine is busy.
    lines = [l for l in err.split(b"<time>") if b"Taking longer than" not in l]
    return [lines[0]] + sorted(l for l in lines[1:])

def tidy_output(out):
    out = certificates.tidy(out)
    if out[:1] in (b"[", b"{", b"<") or out.startswith(b"RuleID,"): return tidy_report(out)
    if b"Finding:" not in out: return out
    return sorted(re.split(rb"(?m)^(?=Finding: )", out))

def tidy_report(data):
    try:
        if data.startswith(b"["):
            found = json.loads(data)
            # The exact text matters too, so findings are cut out of it instead of written again.
            parts = re.split(rb"(?m)^ (?=\{)", data)
            return [len(found)] + sorted(p.rstrip(b",\n]") for p in parts)
        if data.startswith(b"{"):
            head, _, rest = data.partition(b'"results": [')
            return [head] + sorted(p.rstrip(b",\n ]}") for p in re.split(rb"(?m)^    (?=\{)", rest))
        if data.startswith(b"<"): return sorted(p.replace(b"</testsuite>\n</testsuites>", b"").rstrip() for p in re.split(rb"(?m)^\t\t(?=<testcase )", data))
        if data.startswith(b"RuleID,"): return sorted(csv.reader(io.StringIO(data.decode("utf8", "surrogateescape"), newline=""))), len(data)
    except ValueError: pass
    return data

# On Linux the original reads archives in git history from a pipe and takes what is there at the moment, so where its
# chunks end, and with that a few findings, changes from run to run. Ours then has to match one of its runs.
RUNS = 40
OTHER_RUN = "matches another run of the original"

# The original never ends with some RAR archives that are cut short, and crashes with others. Ours just has to end.
GAVE_UP = "end here but not in the original"

def gives_up(case, a, b): return case.wait < 60 and (a["code"] == "timeout" or b"panic: " in b"".join(a["stderr"])) and b["code"] in (0, 1)

def varies(case): return sys.platform == "linux" and case.argv[0] == "git" and "--max-archive-depth" in case.argv

def tells_time(args, case, home, a, b):
    """Whether the output only differs in the clock: the original's changes too, and only in numbers."""
    if "template" not in case.argv: return False
    time.sleep(1.1)
    again = run(args.ref, case, home)
    blank = lambda r: re.sub(r"0x[0-9a-f]+|[0-9]+", "0", str(r))
    return again != a and blank(again) == blank(a) == blank(b)

def check(job):
    index, case, args = job
    home = os.path.join(args.work, f"c{os.getpid()}")
    try: a, b = run(args.ref, case, home), run(args.new, case, home)
    except subprocess.CalledProcessError as e: return index, f"setup failed: {e.stderr.decode()}"
    if a == b: return index, None
    if gives_up(case, a, b): return index, GAVE_UP
    if varies(case) and any(run(args.ref, case, home) == b for _ in range(RUNS)): return index, OTHER_RUN
    if tells_time(args, case, home, a, b): return index, None
    text = [str(case)]
    for key in a:
        if a[key] == b[key]: continue
        x, y = a[key], b[key]
        if isinstance(x, list) and isinstance(y, list):
            x, y = [i for i in x if i not in y], [i for i in y if i not in x]
        text.append(f"  {key}\n    ref {str(x)[:args.width]}\n    new {str(y)[:args.width]}")
    return index, "\n".join(text)

# What the cases are made of.

AWS = "AKIAIMNOJVGFDXXXE4OA"
SAMPLE = f'aws_key = "{AWS}" # <x> & \'q\'\n'

def complete_cases(rng, args):
    """What `gitleaks __complete` offers for half a command line."""
    commands = [[], [], ["dir"], ["file"], ["git"], ["stdin"], ["version"], ["detect"], ["protect"], ["help"], ["help", "completion"], ["completion"], ["completion", "bash"], ["nope"], ["help", "nope"]]
    pieces = ["-v", "--verbose", "--no-banner", "-l", "--log-level", "--log-level=debug", "-ldebug", "--exit-code", "--exit-code=1", "--exit-code=x", "5", "x", "--", "-", "--redact", "--redact=5", "-c", "-vc",
              "--enable-rule", "--enable-rule=a", "a,b", "--source", "-s", "--staged", "--platform", "--nope", "-x", "--help", "-h", "--version", "--no-descriptions", "dir", "completion", ""]
    ends = ["", "", "-", "-", "--", "--", "--r", "--no", "--s", "--exit-code", "--exit-code=", "--log-level=d", "-l", "-l=", "-vl=x", "-x=", "--nope=", "--nope", "d", "g", "x", "./", "b", "-v", "--=", "-=", "---", "--h", "co", "a b", "\u017c"]
    yield Case(["__complete"])
    yield Case(["__completeNoDesc"])
    for v in ("0", "f", "false", "1", "true", "nope", ""):
        yield Case(["__complete", "g"], env={"GITLEAKS_COMPLETION_DESCRIPTIONS": v})
        yield Case(["__complete", "g"], env={"COBRA_COMPLETION_DESCRIPTIONS": v})
        yield Case(["__complete", "g"], env={"COBRA_COMPLETION_DESCRIPTIONS": "0", "GITLEAKS_COMPLETION_DESCRIPTIONS": v})
    for _ in range(args.count):
        words = rng.choice(commands) + [rng.choice(pieces) for _ in range(rng.choice((0, 0, 1, 1, 2, 3)))]
        if rng.random() < 0.1: rng.shuffle(words)
        yield Case([rng.choice(["__complete", "__complete", "__completeNoDesc"])] + words + [rng.choice(ends)])

TEMPLATE_BITS = ["{{", "}}", "{{", "}}", "{{-", "-}}", "{{- ", " -}}", " ", " ", " ", "\n", "text", "\\n", "|", ",", ":=", "=", ":", "(", ")", "(", ")", ".", ".File", ".Tags", ".File.x", "$", "$x", "$x", "$y", "$.File", "$x.y",
    "if", "if", "else", "else if", "else with", "end", "end", "end", "range", "range", "with", "with", "define", "block", "template", "break", "continue", "nil", "true", "false", '"a"', '"a b\\n"', '"\\q"', '"\\x41\\u0142"', "`raw`", "`ra\nw`", '"open',
    "'c'", "'\\n'", "'ab'", "''", "1", "0x1f", "1.5", "1e3", "1_000", "0b12", "1i", "1+2i", "99999999999999999999", "18446744073709551615", "-5", "+3", "1.", ".5", "0x1p4", "12ab", "08", "len", "quote", "printf", "nope", "env", "and", "eq",
    "/* note */", "/*", "*/", "\u017c", "\u0142x", "@", "#", "%", "\x01", "\t", ".5.File", "..", "a.b", "a:b"]

def broken_template(rng):
    """A template that may not even be one."""
    if rng.random() < 0.3: return "".join(rng.choice(TEMPLATE_BITS) for _ in range(rng.randint(1, 12)))
    words = TEMPLATE_BITS[13:]
    def action(): return rng.choice(["{{", "{{", "{{- "]) + " ".join(rng.choice(words) for _ in range(rng.choice((1, 1, 2, 2, 3, 4, 6)))) + rng.choice(["}}", "}}", " -}}"])
    def good(depth=0):
        kind = rng.randrange(9) if depth < 3 else rng.randrange(3)
        if kind == 0: return rng.choice(["text", "\n", " \n ", "a\n\nb"])
        if kind == 1: return rng.choice(["{{.}}", "{{ $x := 1 }}", "{{len .}}", "{{/* c */}}", "{{- /* c\n */ -}}", "{{ `a\nb` }}"])
        if kind == 2: return action()
        body = "".join(good(depth + 1) for _ in range(rng.randint(0, 3)))
        head = rng.choice(["if .", "range .", "with .", "range $x := .", "range $i, $x := .", "range $i, $x, $y := .", "define \"a\"", "define \"custom\"", "block \"b\" .", "if", "with $y := 1", "range $i, 5"])
        other = rng.choice(["", "", "", "{{else}}", "{{else if .}}", "{{else with .}}", "{{else}}a{{else}}"])
        return "{{" + head + "}}" + body + other + rng.choice(["b", ""]) + rng.choice(["{{end}}"] * 9 + [""])
    return "".join(good() for _ in range(rng.randint(1, 4)))

def broken_cases(rng, args):
    for path in ("nope", "", "."):
        yield Case(["dir", "-r", "-", "-f", "template", "--report-template", path], {"a.py": SAMPLE})
    for _ in range(args.count):
        yield Case(["dir", "-r", "-", "-f", "template", "--report-template", "t.tmpl"], {"a.py": SAMPLE, "t.tmpl": broken_template(rng)})

# Functions with what they take: s text, i number, a anything, l list, d map, f fraction, b yes or no, r pattern, t time, * any number of the last.
TEMPLATE_CALLS = """and:aa* or:aa* not:a len:a index:la index:di index:si index:laa html:a* js:a* urlquery:a* print:a* println:a* eq:aa* ne:aa lt:aa le:aa gt:aa ge:aa lt:ii gt:ff eq:ii eq:ss le:ss hello:
abbrev:is abbrevboth:iis trunc:is trim:s upper:s lower:s title:s untitle:s substr:iis repeat:is trimall:ss trimAll:ss trimSuffix:ss trimPrefix:ss nospace:s initials:s swapcase:s snakecase:s camelcase:s kebabcase:s wrap:is wrapWith:iss
contains:ss hasPrefix:ss hasSuffix:ss quote:a* squote:a* cat:a* indent:is nindent:is replace:sss plural:ssi toString:a atoi:s int64:a int:a float64:a seq:i* seq:iii toDecimal:a split:ss splitn:sis splitList:ss toStrings:a join:sl join:sa
until:i untilStep:iii add1:a add:a* sub:aa div:aa mod:aa mul:aa* biggest:aa* max:aa* min:aa* maxf:aa* minf:aa* ceil:a floor:a round:ai round:aif default:aa empty:a coalesce:a* all:a* any:a* ternary:aab typeOf:a kindOf:a typeIs:sa typeIsLike:sa
kindIs:sa deepEqual:aa toJson:a mustToJson:a toRawJson:a toPrettyJson:a base:s dir:s clean:s ext:s isAbs:s osBase:s b64enc:s tuple:a* list:a* dict:sasa dict:a* get:ds set:dsa unset:ds hasKey:ds pluck:sdd pick:dss omit:dss dig:ssad append:la push:aa
prepend:la first:l first:a mustFirst:a rest:l last:l initial:l reverse:l compact:l uniq:l without:laa has:al slice:li slice:lii mustSlice:lii concat:ll concat:aa chunk:il sortAlpha:l sortAlpha:a fail:s call:a call:aa
date:yt date:yt date:yt date_in_zone:ytz dateInZone:ytz htmlDate:t htmlDateInZone:tz date_modify:wt mustDateModify:wt toDate:yh toDate:yh mustToDate:yh mustToDate:yh unixEpoch:t duration:a duration:s durationRound:a durationRound:w
regexMatch:ps mustRegexMatch:ps regexFind:ps mustRegexFind:ps regexFindAll:psi mustRegexFindAll:psi regexSplit:psi mustRegexSplit:psi regexReplaceAll:pso mustRegexReplaceAll:pso regexReplaceAllLiteral:pso regexQuoteMeta:p regexReplaceAll:pso
urlParse:u urlParse:u urlJoin:U urlJoin:d urlJoin:U semver:e semver:e semverCompare:qe semverCompare:qe semverCompare:qe fromJson:j fromJson:j mustFromJson:j mustFromJson:j mustFromJson:s
add1f:a addf:a* subf:aa* divf:aa* mulf:aa* divf:ff mulf:ff addf:ff subf:ff merge:dd* merge:dd mergeOverwrite:dd* mustMerge:dd mustMergeOverwrite:dd merge:DD mergeOverwrite:DD deepCopy:a mustDeepCopy:a
sha1sum:s sha256sum:s sha512sum:s adler32sum:s b32enc:s b64dec:x b32dec:X""".split()
TEMPLATE_VERBS = ["%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X", "% x", "%#x", "% #x", "%5v", "%-5v|", "%05d", "%+d", "% d", "%.2f", "%8.3f", "%-8.2f|", "%08.2f", "%+.1e", "%g", "%.3g", "%G", "%#g", "%b", "%o", "%#o", "%O", "%c", "%#q", "%+q", "%U", "%#U", "%t", "%T",
    "%*d", "%-*d|", "%.*f", "%[2]v", "%[1]d %[1]v", "%[3]*.[2]*[1]f", "%[9]d", "%!", "%", "%%", "%z", "%5%", "%.3s", "%.0f", "%6.2v", "%[x]d", "%[1", "%.d", "%x %X", "%e", "%E", "%F", "%w", "%-010d|", "%+05d", "%\u017c", "%#.3x", "%+#v", "%99.1f", "%.30f", "%.17g"]

TEMPLATE_WORDS = {
    "p": ["`a`", "`[a-z]+`", "`(\\w)(\\w*)`", "`(?P<first>[A-Z])(?P<rest>[a-z]*)`", "`x*`", "``", "`^`", "`$`", "`(`", "`[b-a]`", "`\\bw?`", "`(?i)HELLO|b`", "`,`", "`\\s+`", '"\\xff"', "`(a)|(b)`", "`\\d{2,3}?`", "`.`", "`*`", "`(?s).+`", "`\\pL`"],
    "o": ['"$1"', '"[$0]"', '"${2}-${1}x"', '"$1x"', '"$first $rest"', '"${rest}${first}"', '"$$1"', '"$"', '"${"', '"$9"', '"-"', '""', '"$01"', '"${1"', '"a$b"'],
    "z": ['"UTC"', '"Local"', '""', '"Europe/Warsaw"', '"America/New_York"', '"Asia/Kolkata"', '"Nope/Zone"', '"Australia/Lord_Howe"', '"../UTC"', '"/etc/localtime"', '"EST"', '"Africa/Monrovia"', '"America/St_Johns"', '"Etc/GMT+5"'],
    "w": ['"1h"', '"-90m"', '"1.5h30m"', '"100ms"', '"1us2ns"', '"3\u00b5s"', '"x"', '""', '"5"', '"1d"', '"-1h1h"', '".5s"', '"2562047h47m16.854775807s"', '"2562047h47m16.854775808s"', '"9999999h"', '"+0"', '"-."', '"8760h1s"', '"800h"', '"25h"', '"1.0000000001s"'],
    "t": ["1700000000", "0", "-1", "86399", "1711846800", "1711850400", "1729990800", "1729994399", "(int64 253402300799)", "(int64 253402300800)", "(int64 -62135596801)", "-5000000000", "951782400", "1078012800", "4102444800", "1e9", '(toDate "2006-01-02 15:04:05.000" "2024-02-29 23:59:59.120")',
        '(toDate "2006-01-02T15:04:05Z07:00" "2020-07-01T10:20:30+05:30")', '(toDate "2006 MST" "2021 CEST")', "(int64 9223372036854775807)", '(toDate "x" "y")', '(toDate "2006-01-02 MST" "2024-12-31 ABC")'],
    "y": ['"2006-01-02"', '"Jan 02, 2006 15:04:05 MST"', '"Mon Jan _2 15:04:05 2006"', '"Monday, 02-Jan-06 3:04PM"', '"2006-01-02T15:04:05Z07:00"', '"2006-01-02T15:04:05.999999999Z07:00"', '"Mon, 02 Jan 2006 15:04:05 -0700"', '"002 __2 _2006 Januaryx Janx Mondays Mons"', '"15h4m5s .000 ,999 .00001 .0x"',
        '"-07 -07:00 -070000 -07:00:00 Z07 Z0700 Z070000 Z07:00:00"', '"1/2/06 03:04:05 pm"', '""', '"no parts"', '"3 1 5 4 2 01 06 07"', '"\u017c 2006"', '"MSTMST P p PMpm"'],
    "e": ['"1.2.3"', '"v1.2.3"', '"1"', '"1.2"', '"1.2.3-alpha.1"', '"1.2.3-beta+build.5"', '"2.0.0-rc.10"', '"2.0.0-rc.9"', '"01.2.3"', '"1.2.3-01"', '"x"', '""', '"1.2.3.4"', '"99999999999999999999.1"', '"0.0.3"', '"0.2.5"', '"0.2.0-a"', '"1.2.3-a_b"', '"10.20.30+m"', '" 1.2.3"', '"1.10.0"'],
    "q": ['"1.2.3"', '"=1.2"', '"^1.2.3"', '"^0.2"', '"^0.0.3"', '"^0"', '"^0.0"', '"~1.2.3"', '"~1"', '"~>1.2"', '">= 1.2, < 3.0.0"', '">1.2"', '">1"', '"<=1.2"', '"<=1"', '"<2.0.0-rc.9.5"', '"!=1.2"', '"!=1.2.3"', '"!=1.x"', '"1.x"', '"*"', '"1.2.x || 2.0.0-0"', '"1.2 - 2"', '"1.0.0 - 1.9 || >=10"', '"bad"', '""', '"=>1.2.3-alpha"', '"=<1.2.3"',
        '"0.0.0"', '"~0.0.0"', '">=1.2.3-0 <2"', '"!=1.2.x-a"', '"~1.2.3-alpha"', '"x.1"', '"1||2"', '"1 2"', '">"'],
    "u": ['"https://user:pa%20ss@example.com:8080/a%2Fb/c?q=1&r=2#fr%41g"', '"http://example.com"', '"//host/path"', '"///path"', '"mailto:a@b.c"', '"/just/path?x"', '"a:b/c"', '"1a:b"', '":x"', '"http://[::1]:80/"', '"http://[::1%25en0]/"', '"http://[1::2::3]/"', '"http://[fe80::zz]/"', '"http://[1.2.3.4]/"', '"http://[1:2:3]/"', '"http://a b/"',
        '"http://h:8x/"', '"http://h%41/"', '"http://h/%zz"', '"http://h/%4"', '"HTTP://EXAMPLE.com?"', '"http://u@h#"', '"http://u ser@h"', '"*"', '""', '"a?b?c#d#e"', '"\\x01"', '"http://[::1"', '"http://z\u017c/\u0142"', '"x://a:b:c@h:"', '"http://[::ffff:1.2.3.4]/x"', '"http://[::1.2.3.400]"', '"http://h/#%zz"', '"\\xff"', '"http://a:1:2/"'],
    "U": ['(urlParse "https://us%3Aer:p%40w@ex.com:1/a b%2F?q#f g")', '(dict "scheme" "http" "host" "h" "path" "p q" "query" "a b" "opaque" "" "fragment" "x^" "userinfo" "a:b@c")', '(dict "path" "a:b/c")', '(dict "scheme" "x" "opaque" "o" "fragment" "")', '(dict "scheme" 1)', '(dict "host" nil)', '(dict "scheme" "s" "path" "/p")', '(dict "path" "*")', '(dict "userinfo" "a%zz")', '(dict "host" "h<>" "userinfo" "me")'],
    "j": ["`null`", "`true`", "`tru`", "`trux`", "`[1, 2.50, -3e2, 1E+400]`", "`{\"a\": {\"b\": [null, \"x\\\\n\\\\u017c\"]}, \"a\": 2}`".replace('\\\"', '"'), "`{\"a\" 1}`", "`{\"a\":1,}`", "`{a:1}`", "`[1,]`", "`[1 2]`", "`{\"a\":1 \"b\"}`", "`01`", "`-`", "`-x`", "`1.`", "`1.x`", "`1e`", "`1ex`", "``", "`  `", "` 5 `", "`5 6`", "`\"abc`", "`\"\\ud83d\\ude00 \\ud800 \\udc00x\"`", "`\"\\q\"`", "`\"\\u12x4\"`", "`\"a\tb\"`", "`'`", "`\u017c`", '"\\xff"', '"\"\\xff\""', "`{}`", "`[]`", "`[{}, [], \"\"]`", "`nul`", "`{\"a\"`", "`{\"a\":`", "`[`", "`1e5`", "`123456789012345678901234567890`"],
    "x": ['"YWJj"', '"YWI="', '"YQ=="', '"YQ="', '"YQ"', '"YQ=x"', '"Y"', '"YWJj!"', '"YW Jj"', '"YW\\nJj\\r\\n"', '"YQ==\\n"', '"YQ==YQ=="', '"="', '""', '"YQ=\\n="', '"_-__"', '"/+//"', '(b64enc "za\u017c")', '"Y=Q="', '"YWJjY"'],
    "X": ['"MFRGG==="', '"MFRGG"', '"MFRGGZDF"', '"ME======"', '"MFRA===="', '"MFRGGZA="', '"mfrgg==="', '"M"', '"MF=A===="', '"MFR====="', '"ME=====x"', '""', '"MFRG\\nG===\\n"', '"MFRGG===ME======"', '"1"', '(b32enc "hello")', '"MFRGG=="', '"ME=x===="'],
    "h": ['"2024-02-29"', '"2023-02-29"', '"Feb 03, 2020 04:05:06 CET"', '"Feb 03, 2020 04:05:06 PST"', '"Mon Jan  2 15:04:05 2006"', '"Tuesday, 02-Jan-06 3:04PM"', '"2020-07-01T10:20:30+05:30"', '"2020-07-01T10:20:30Z"', '"2020-07-01T10:20:30.123456Z"', '"2020-07-01T25:20:30Z"', '"2020-13-01"', '"2020-7-1"', '"Mon, 02 Jan 2006 15:04:05 -0700"',
        '"Mon, 02 Jan 2006 15:04:05 +2500"', '"1/2/69 03:04:05 am"', '"12/31/68 12:04:05 pm"', '"12/31/68 13:04:05 pm"', '"2024-03-31T02:30:00+01:00"', '"060 60  2020 January Jan Monday Mon"', '"x"', '""', '"2020-01-01 extra"', '"no parts"', '"Jul 03, 2020 04:05:06 GMT+3"', '"Jul 03, 2020 04:05:06 +03"', '"Jul 03, 2020 04:05:60 UTC"', '"Jul 32, 2020 04:05:06 UTC"', '"Jul 03, 2020 04:05:06 CEST"', '"Jul 03, 2020 04:05:06 ABCDEF"', '"\u017c 2006"', '"jan 02, 2006 15:04:05.5 MST"', '"-07 -07:00 -070000 -07:00:00 Z Z Z Z"', '"+01 +01:30 +013015 +01:30:15 +01 +0130 +013015 +01:30:15"'],
}
TEMPLATE_WORDS["D"] = ['(dict "a" 1 "b" (dict "c" 1 "d" "") "l" (list 1) "e" "")', '(dict "a" 0 "b" (dict "c" 2 "x" 3) "l" (list) "e" (dict "z" 1))', '(dict "b" 5 "l" "text" "n" nil)', '(dict "b" (dict) "n" 1)', '(dict "b" nil "l" nil "a" nil)', "(dict)", '(dict "l" (list 2 3) "b" (dict "d" (dict "q" 1)) "f" (index . 0))', "nil"]
# What can follow a time, a duration or a version.
TEMPLATE_METHODS = {
    "t": ["Year", "Month", "Day", "Hour", "Minute", "Second", "Nanosecond", "Weekday", "YearDay", "Unix", "UnixMilli", "UnixNano", "UTC", "Local", "IsZero", "IsDST", "String", "GoString", "Clock", "ISOWeek", "Zone", "Nope", "Format 5", 'Format "Jan 2006 MST"', "Add 5", "Add 90000000000", "AddDate 1 -2 40", "Round 3600000000000", "Truncate 7000000000", "Sub", "Month.String", "UTC.Year",
        "Weekday.String", "Local.Hour", "Sub $t", "After $t", "Equal $t", "Before $t", "Compare $t", "Year 1"],
    "e": ["Major", "Minor", "Patch", "Prerelease", "Metadata", "Original", "String", "IncMajor", "IncMinor", "IncPatch", "IncPatch.Original", 'SetPrerelease "rc.1"', 'SetPrerelease "0_1"', 'SetMetadata "x"', "Compare $v", "LessThan $v", "GreaterThanEqual $v", "Equal $v", "major", "IncMinor.Major"],
}

def template_value(rng, kind, depth=0):
    """Something of a kind, as it is written in a template."""
    if rng.random() < 0.05: kind = rng.choice("asildfb")
    if kind in TEMPLATE_WORDS and not (kind == "x" and depth): return rng.choice(TEMPLATE_WORDS[kind])
    if kind == "a" and rng.random() < 0.06: return rng.choice(["(semver " + rng.choice(TEMPLATE_WORDS["e"][:8]) + ")", "$t", "$v", "$t.Month", "$t.Weekday", "($t.Sub (toDate \"\" \"\"))", "$v.Major", "(fromJson `[1,{\"a\":[2]}]`)"])
    if kind == "a": kind = rng.choice("ssiiilldfbnvvc")
    if kind == "s": return rng.choice(['"abc"', '""', '"a b  c"', '"Hello World"', '"HTTPServer2xx"', '"foo_bar-baz"', '"za\u017c\u00f3\u0142\u0107 G\u0118\u015aL\u0104"', '"a,b,,c"', '","', '"a"', '"b"', '" "', '"_"', '"/a/../b//c.txt"', '"../x/."', '"/"', '"12"', '"-7"', '"0x1f"', '"010"',
        '"3.00"', '"1.5"', '"true"', '"<a href=\'x\'>&amp;=</a>"', '"\\xff\\xfeab"', '"\\x00\\t\\n\\x7f"', '"\\u2028\\U0001F600"', '`a"b\\c`', '"string"', '"int"', '"slice"', '"[]interface {}"', '"\u4e2d\u6587Abc12"', '"\u01c6x \u00df\u0131\u0130"', '".File"', '(index . 0).File', '(index . 0).Secret', '(index . 0).Line', '(printf "%s%s" "ab" "C d")', '"line one is long enough\\nand two"'])
    if kind == "i": return rng.choice(["0", "1", "2", "3", "5", "7", "10", "-1", "-3", "100", "0x1f", "'c'", "(len .)", "(index . 0).StartLine", "(len (index . 0).File)", "1e3", "255", "8364"])
    if kind == "f": return rng.choice(["1.5", "0.1", "-2.5", "3.14159", "1e21", "1e-7", "123456789.125", "(index . 0).Entropy", "0.5", "2.0", "1e100", "5e-324", "(divf_ 1 3)".replace("(divf_ 1 3)", "(float64 7)"), "100000.0", "1234567.0", "0.3"])
    if kind == "b": return rng.choice(["true", "false", "(eq 1 1)", "(not true)"])
    if kind == "n": return "nil"
    if kind == "c": return rng.choice(["1i", "1+2i", "0i", "(1.5+0i)".strip("()")])
    if kind == "v": return rng.choice(["$", ".", "$.File", "(index . 0)", "(index . 0).Tags", "(index . 0).Fragment", "$x", "(first (list))", "(index \"abc\" 1)", "(int64 5)", "(split \",\" \"b,a\")"])
    if kind == "d": return rng.choice(["(dict)", '(dict "a" 1 "b" "x")', '(dict "abc" (dict "a" nil) "" 2.5)', '(dict "z" 1 "a" (list 1 2) "b" true)', "$d", "nil" if depth else "(dict 1 2 3)"])
    if kind == "l":
        if depth > 2 or rng.random() < 0.4: return rng.choice(["(list)", "(list 1 2 3)", '(list "b" "a" "" nil "b")', "(until 5)", "(index . 0).Tags", "$", '(splitList "," "c,a,b")', "(list 1 1.5 true (list) nil 0)", "$l"])
        return "(list" + "".join(" " + template_value(rng, "a", depth + 1) for _ in range(rng.randint(0, 4))) + ")"
    return kind

def template_call(rng, depth=0):
    if rng.random() < 0.2:
        verbs = "".join(rng.choice(TEMPLATE_VERBS) + rng.choice(["", " ", "x"]) for _ in range(rng.randint(1, 3)))
        return 'printf "' + verbs + '"' + "".join(" " + template_value(rng, "a") for _ in range(rng.randint(0, 4)))
    name, kinds = rng.choice(TEMPLATE_CALLS).split(":")
    if kinds.endswith("*"): kinds = kinds[:-1] + kinds[-2] * rng.choice((0, 0, 1, 2))
    if rng.random() < 0.04: kinds = kinds[:-1] if rng.random() < 0.5 else kinds + "a"
    values = [template_value(rng, k) for k in kinds]
    if depth < 2 and values and rng.random() < 0.25: values[rng.randrange(len(values))] = "(" + template_call(rng, depth + 1) + ")"
    if values and rng.random() < 0.2 and values[-1] != "nil": return values[-1].strip() + " | " + " ".join([name] + values[:-1])
    return " ".join([name] + values)

def template_text(rng):
    parts = ['{{$x := 1}}{{$d := dict "a" 1 "k" (list 1 "b")}}{{$l := list 3 1 2}}']
    parts.append("{{$t := toDate \"2006-01-02 15:04:05.000 MST\" " + rng.choice(['"2024-02-29 23:59:59.120 UTC"', '"1999-12-31 01:02:03.000 CET"', '"2021-07-04 10:00:00.999 XYZ"', '"2020-03-29 02:30:00.000 CET"']) + "}}{{$v := semver " + rng.choice(['"1.2.3"', '"v2.0.0-rc.1+b"', '"0.1"']) + "}}")
    for _ in range(rng.randint(1, 3)):
        kind = rng.randrange(11)
        if kind == 10:
            if rng.random() < 0.6: parts.append("{{(" + rng.choice(["$t", "($t)", "toDate " + template_value(rng, "y") + " " + template_value(rng, "h")]) + ")." + rng.choice(TEMPLATE_METHODS["t"]) + "}}\n")
            else: parts.append("{{(" + rng.choice(["$v", "semver " + template_value(rng, "e")]) + ")." + rng.choice(TEMPLATE_METHODS["e"]) + "}}\n")
            continue
        if kind < 6: parts.append("{{" + template_call(rng) + "}}\n")
        elif kind == 6: parts.append("{{range $i, $e := " + template_value(rng, rng.choice("lldiav")) + "}}{{$i}}={{$e}}" + rng.choice(["", "{{if $i}}{{break}}{{end}}", "{{continue}}x", "{{$x = $e}}"]) + ";{{else}}none{{end}}{{$x}}\n")
        elif kind == 7: parts.append("{{with " + template_call(rng) + "}}yes {{.}}{{else}}no{{end}}\n")
        elif kind == 8: parts.append("{{$y := " + template_call(rng) + "}}{{typeOf $y}} {{$y}} {{kindOf $y}}\n")
        else: parts.append(rng.choice(["{{(index . 0)", "{{$d", "{{.", "{{$x", "{{(first .)", "{{nil", "{{(index . 0).Fragment"]) + rng.choice([".File", ".Nope", ".a", ".k.b", ".Raw", ".Redact", ".requiredFindings", ".Tags 1", ".File.x", ".PrintRequiredFindings", ""]) + "}}\n")
    if rng.random() < 0.05: parts.append(rng.choice(['{{define "t"}}<{{.}}{{$}}>{{end}}{{template "t" 5}}{{template "t"}}', '{{template "none" .}}', '{{block "b" $d}}{{.a}}{{end}}', '{{define "r"}}{{template "r" .}}{{end}}{{template "r" .}}', '{{define "q"}}{{index . 9}}{{end}}a{{template "q" .}}']))
    return "".join(parts)

def template_cases(rng, args):
    for _ in range(args.count):
        zone = rng.choice([None, None, "Europe/Warsaw", "America/New_York", "UTC", "", ":Asia/Kolkata", "/etc/localtime", "/usr/share/zoneinfo/Australia/Lord_Howe", "Nope"])
        yield Case(["dir", "--no-banner", "-r", "-", "-f", "template", "--report-template", "t.tmpl"], {"a.py": SAMPLE, "t.tmpl": template_text(rng)}, env={} if zone is None else {"TZ": zone})

def certificate_cases(rng, args):
    seeds = certificates.seeds(args.ref)
    for _ in range(args.count):
        yield Case(["dir", "--no-banner", "-r", "-", "-f", "template", "--report-template", "t.tmpl"], {"a.py": SAMPLE, "t.tmpl": certificates.template(rng, seeds)})

def flag_cases(rng, args):
    f = {"a.py": SAMPLE}
    commands = [[], ["dir"], ["file"], ["directory"], ["git"], ["stdin"], ["version"], ["detect"], ["protect"], ["help"], ["completion"]]
    commands += [["completion", s] for s in ("bash", "zsh", "fish", "powershell")]
    for c in commands:
        for more in (["--help"], ["-h"], ["--nope"], ["-x"], ["--exit-code"], ["-c"], ["--=x"], ["---x"], ["-vz"], ["--verbose=maybe"], ["-v=x"], ["--redact=-1"], ["--redact="],
                     ["--exit-code=a"], ["--max-decode-depth=99999999999999999999"], ["--exit-code", "0x"], ["-l"], ["--version"], ["-hv"], ["-cv", "-h"], ["--no-descriptions", "-h"]):
            yield Case(c + more, f)
        yield Case(["help"] + c, f)
    for c in (["nope"], ["gti"], ["di"], ["GIT"], ["ver"], ["stdn"], ["nope", "--nope"], ["--nope", "nope"], ["-c", "x", "nope"], ["help", "nope"], ["help", "nope", "x"], ["help", "dir", "git"],
              ["git", "a", "b"], ["version", "x"], ["completion", "bash", "x"], ["completion", "foo"], ["-v"], [""], ["", "dir"], ["--", "dir"], ["-l", "debug"], ["żółw"], ["a b\"c"],
              ["-l", "nope"], ["dir", "-ż"], ["dir", "--ż"], ["dir", "-'"], ["dir", "--enable-rule", 'a,"b'], ["dir", "--enable-rule", 'a"b'], ["dir", "--enable-rule", '"a"b'],
              ["completion", "bash"], ["completion", "zsh"], ["completion", "fish"], ["completion", "powershell"], ["completion", "bash", "--no-descriptions"], ["completion", "zsh", "--no-descriptions"],
              ["completion", "fish", "--no-descriptions"], ["completion", "powershell", "--no-descriptions"]): yield Case(c, f)
    for v in ("0", "7", "0x10", "0b11", "017", "0o17", "1_0", "300", "-1", "+5", "08", "_1", "1_", "1__0", "0_7", "0x", "0x_f", "9223372036854775807", "9223372036854775808", "-9223372036854775808"):
        yield Case(["dir", "--exit-code", v, "--no-banner"], f)
    for v in ("t", "T", "TRUE", "True", "true", "1", "f", "0", "False", "tRUE", "yes", ""): yield Case(["dir", "--no-banner=" + v], f)
    for v in ("trace", "TRACE", "debug", "info", "warn", "err", "error", "fatal", "nope", ""): yield Case(["dir", "-l", v], f)
    for more in (["-v"], ["-v", "--no-color"], ["-v", "--redact"], ["-v", "--redact=20"], ["-v", "--redact=0"], ["-v", "--redact=250"], ["--no-banner"], ["a.py"], ["."], ["./"], ["a.py", "b"], [""], ["nope"],
                 ["-r", "x.foo"], ["-r", "no/x.json"], ["-r", "x"], ["-r", ".json"], ["-r", "x.json", "-f", "nope"], ["-r", "x.json", "-f", " JSON "], ["-f", "csv"], ["-r", "x", "-f", "template"],
                 ["-r", "x", "-f", "json", "--report-template", "t"], ["-r", "x", "-f", "template", "--report-template", "nope"], ["--enable-rule", "aws-access-token"], ["--enable-rule", "nope"],
                 ["--enable-rule", "aws-access-token,nope"], ["--enable-rule", "aws-access-token", "--enable-rule=generic-api-key"], ["--enable-rule", ""], ["--max-target-megabytes", "1"], ["--max-decode-depth", "0"],
                 ["-b", "nope"], ["-b", "a.py"], ["-i", "nope"], ["--ignore-gitleaks-allow"], ["-c", "nope.toml"], ["-c", "a.py"], ["-c", "."], ["--exit-code=0"], ["-l", "trace"], ["-l", "debug", "--no-color"]):
        yield Case(["dir"] + more, f)
    for env in ({"NO_COLOR": "1"}, {"CLICOLOR_FORCE": "1"}, {"CLICOLOR": "0"}, {"CLICOLOR_FORCE": "0"}, {"CLICOLOR": "0", "CLICOLOR_FORCE": "1"}): yield Case(["dir", "-v", "-l", "debug"], f, env)

def text_cases(rng, args):
    """What `--verbose` and the reports make of odd text."""
    lines = [f"x{'y' * n} {AWS}{' ' * m}z{'w' * m}" for n in (0, 5, 19, 20, 21, 60) for m in (0, 1, 2, 18, 19, 20, 21, 50)]
    lines += [f"\t\t  {AWS}", f"żółć \"{AWS}\" 日本語日本語日本語日本語", f"\x01\x7f\x00 {AWS} \x1b[0m", f"{AWS}\r", f"a\n\n{AWS}\n\n", f"{AWS} {AWS}", f"{AWS} gitleaks:allow", f"\u2028 {AWS} \u2029<&>\"'\\/",
              f"<!-- {AWS} -->]]>", f"=cmd {AWS}, \"q\"", f" lead {AWS}", "\ufeff" + AWS, f"\ue000 \U0001f600 {AWS} \U0010ffff \u0085 \u200b"]
    raw = [l.encode() for l in lines] + [b"\xff\xfe " + AWS.encode() + b" \xc3( \xf0\x9f\x98", b"\xed\xa0\x80 " + AWS.encode()]
    key = "-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join("MIIEowIBAAKCAQEA" + "abcdefgh" * 6 for _ in range(4)) + "\n-----END RSA PRIVATE KEY-----"
    raw += [key.encode(), ("  k = '''" + key.replace("\n", "\r\n") + "'''").encode(), ('{"k": "' + key.replace("\n", "\\n") + '"}').encode()]
    for line in raw:
        yield Case(["dir", "-v"], {"d/a b.txt": line})
        yield Case(["dir", "-v", "--redact=30"], {"a.txt": line}, {"CLICOLOR_FORCE": "1"})
        for f in FORMATS: yield Case(["dir", "-r", "-", "-f", f, "--no-banner"], {"ż/a,b.txt": line})
    for f in FORMATS:
        yield Case(["dir", "-r", "report." + f, "-f", f], {"a.txt": "nothing"})
        yield Case(["dir", "-r", "report." + f, "-f", f], {"a.txt": SAMPLE, "b/c.txt": SAMPLE * 2, "x.p12": "x"})

def config_cases(rng, args):
    """The configs of gitleaks' own tests, and some that are wrong."""
    sample = {"a.py": SAMPLE + 'token = "ghp_xK3m9QpL7vRt2WzY8nBc5DfG1hJk4sA6eU0i"\npassword: 5up3r-S3cret-Pa55word\n'}
    folder = os.path.join(args.src, "testdata", "config")
    for base, _, names in os.walk(folder):
        for n in sorted(names):
            with open(os.path.join(base, n)) as f: text = f.read()
            yield Case(["dir", "-v", "-l", "debug", "-c", ".c.toml"], {".c.toml": text, **sample})
            yield Case(["dir", "-l", "trace"], {".gitleaks.toml": text, **sample})
    rule = '[[rules]]\nid = "r"\nregex = \'\'\'AKIA[A-Z0-9]+\'\'\'\n'
    texts = ["", "x", "title = 1", "[extend]\nuseDefault = true", "[extend]\nuseDefault = true\ndisabledRules = ['aws-access-token']", "[extend]\npath = 'nope.toml'", "[extend]\npath = 'b.toml'", "[[rules]]\nid='x'",
             rule, rule + "keywords = ['akia']", rule + "keywords = 'akia,b'", rule + "keywords = ['nope']", rule + "entropy = 9", rule + "entropy = '3'", rule + "entropy = 'x'", rule + "secretGroup = 3", rule + "secretGroup = -1",
             rule + "path = 'a.py'", rule + "path = 'b'", "[[rules]]\nid='p'\npath='a.*'", rule + "tags = ['a', 'b c']", rule + rule, rule + "[rules.allowlist]\nregexes=['AKIA']", rule + "[[rules.allowlists]]\nregexes=['AKIA']",
             rule + "[[rules.allowlists]]\nregexTarget='line'\nregexes=['aws']", rule + "[[rules.allowlists]]\nregexTarget='match'\nstopwords=['imno']", rule + "[[rules.allowlists]]\ncondition='AND'\nregexes=['AKIA']\npaths=['b']",
             rule + "[[rules.allowlists]]\ncondition='AND'\nregexes=['AKIA']\npaths=['a']", rule + "[[rules.allowlists]]", rule + "[[rules.allowlists]]\ncondition='x'\npaths=['a']", rule + "[[rules.allowlists]]\nregexTarget='x'\npaths=['q']",
             rule + "[allowlist]\npaths=['a.py']", rule + "[[allowlists]]\npaths=['a.py']", rule + "[[allowlists]]\ntargetRules=['r']\npaths=['a.py']", rule + "[[allowlists]]\ntargetRules=['nope']\npaths=['a.py']",
             rule + "[allowlist]\npaths=['a']\n[[allowlists]]\npaths=['b']", rule.replace("'''AKIA", "'''(AKIA"), rule.replace("'''AKIA", "'''(?<x>AKIA)"), rule.replace("'''AKIA", "'''(?=AKIA)"), rule.replace("'''AKIA", "'''\\\\pX"),
             'minVersion = "v9.0.0"\n' + rule, 'minVersion = "8.0.0"\n' + rule, 'minVersion = "x"\n' + rule, 'minVersion = ""\n' + rule, "[[rules]]\nregex='x'", "[[rules]]\ndescription='d'\nregex='x'", rule + "skipReport = true",
             rule + "[[rules.required]]\nid='r'", rule + "[[rules.required]]\nid='q'", rule + "[[rules.required]]\nid='q'\nwithinLines=3\n[[rules]]\nid='q'\nregex='aws'", rule + "[[rules.required]]\nid='q'\nwithinColumns=3\n[[rules]]\nid='q'\nregex='aws'",
             "RULES = 1", rule.upper().replace("AKIA", "AKIA"), "[[rules]]\nid = 5\nregex = 'x'", "[rules]\nid='x'\nregex='AKIA.*'", "[[rules]]\nid='x'\nregex='AKIA.*'\nkeywords=5", "a = [1,", "\ufeff" + rule, "a = 1\na = 2"]
    for t in texts:
        yield Case(["dir", "-v", "-l", "debug"], {".gitleaks.toml": t, "b.toml": rule.replace('"r"', '"b"'), **sample})
        yield Case(["dir", "-c", "c.toml", "-l", "trace"], {"c.toml": t, "b.toml": rule.replace('"r"', '"b"'), **sample})
        yield Case(["dir", "-l", "debug"], {"b.toml": rule.replace('"r"', '"b"'), **sample}, {"GITLEAKS_CONFIG_TOML": t})
        yield Case(["stdin", "-r", "-", "-f", "sarif"], {".gitleaks.toml": t, "b.toml": rule, **sample}, stdin=SAMPLE.encode())
    yield Case(["dir", "-l", "debug"], {"c.toml": rule, **sample}, {"GITLEAKS_CONFIG": "c.toml"})
    yield Case(["dir", "-l", "debug"], sample, {"GITLEAKS_CONFIG": "nope.toml"})
    yield Case(["dir", "-l", "debug"], {".gitleaks.json": rule, ".gitleaks.toml": "x", **sample})
    yield Case(["dir", "-l", "debug"], {".gitleaks.toml/x": rule, **sample})
    yield Case(["dir", "-l", "debug", "a.py"], {".gitleaks.toml": rule, **sample})

TOML_VALUES = ["1", "0", "-1", "+5", "1_000", "0x1F", "0o17", "0b11", "1.5", "-0.0", "1e3", "3.5", "inf", "-inf", "nan", "true", "false", "''", '""', '"r"', "'AKIA[A-Z0-9]+'", "\'\'\'AKIA[A-Z0-9]{16}\'\'\'", '"""AKIA.*"""', "'aws'",
    '"a\\nb"', '"\\u00e9\\U0001F600"', '"\\x"', '"\\uD800"', '"""\nAKIA\\\n   I"""', "\'\'\'\n(?i)secret\'\'\'", "[]", "['akia']", "['AWS', 'key']", "[1, 2]", "[1, 'a']", "[['a'], ['b']]", "[ 'a',\n 'b', # c\n ]", "[,]", "['a',,]", "{}", "{ id = 'x' }", "{ regexes = ['AKIA'] }", "{ paths = ['a.py'], }", "[{ paths = ['b.py'] }]",
    "[{ id = 'q', regex = 'aws' }]", "2024-01-02", "2024-01-02T03:04:05Z", "2024-01-02 03:04:05.123+01:00", "03:04:05", "2024-13-01", "2024-01-02T03:04", "'and'", "'OR'", "'line'", "'match'", "'8.0.0'", "'v9.1'", "'(x'", "'a.py'", "'\u017c'", "01", "1__0", ".5", "5.", "1e", "0x", "tru", "'open", '"open', "[1", "{ a = 1", "@", "", "99999999999999999999", "9223372036854775807", "\'\'\'open"]
TOML_KEYS = {"": ["title", "description", "minVersion", "version", "rules", "allowlist", "allowlists", "extend", "x"], "rules": ["id", "ID", "description", "regex", "path", "entropy", "secretGroup", "keywords", "tags", "skipReport", "allowlist", "allowlists", "required", "nope"],
    "allowlist": ["description", "condition", "commits", "paths", "regexTarget", "regexes", "stopwords", "targetRules"], "extend": ["path", "url", "useDefault", "disabledRules"], "required": ["id", "withinLines", "withinColumns"]}
TOML_FITTING = {"id": ["'r'", "'q'"], "regex": ["'AKIA[A-Z0-9]+'", "'(aws)(_)'"], "path": ["'a.*'"], "keywords": ["['akia']"], "tags": ["['a']"], "entropy": ["2", "3.5"], "secretGroup": ["0", "1", "2"], "regexes": ["['AKIA']"], "paths": ["['a.py']", "['b']"], "commits": ["['abc']"], "stopwords": ["['imno']"], "condition": ["'AND'"],
    "regexTarget": ["'line'", "'match'"], "useDefault": ["true"], "disabledRules": ["['aws-access-token']"], "targetRules": ["['r']"], "withinLines": ["3"], "withinColumns": ["10"], "minVersion": ["'8.0.0'"], "title": ["'t'"], "description": ["'d'"], "skipReport": ["true", "false"]}

def toml_text(rng):
    out, kind = [], ""
    for _ in range(rng.randint(1, 5)):
        for _ in range(rng.randint(0, 4) if kind else rng.randint(0, 2)):
            key = rng.choice(TOML_KEYS[kind])
            value = rng.choice(TOML_FITTING[key]) if key in TOML_FITTING and rng.random() < 0.8 else rng.choice(TOML_VALUES)
            if rng.random() < 0.05: key = rng.choice([f'"{key}"', f"'{key}'", key + ".a", key.upper(), key + " . b", "", "a b", "\u017c", f"allowlist.{key}", "'a.b'", "\"\\u0061\""])
            out.append(key + rng.choice([" = "] * 12 + ["=", " =\n", "  =  ", " "]) + value + rng.choice([""] * 12 + [" # note", " x", "\r", "\t", " \0", " # \x01"]))
        header, kind = rng.choice([("[[rules]]", "rules")] * 5 + [("[[rules.allowlists]]", "allowlist")] * 3 + [("[rules.allowlist]", "allowlist"), ("[allowlist]", "allowlist"), ("[[allowlists]]", "allowlist"), ("[[allowlists]]", "allowlist"), ("[extend]", "extend"), ("[[rules.required]]", "required"),
            ("[rules]", "rules"), ("[[rules.allowlist]]", "allowlist"), ("[allowlists]", "allowlist"), ("[[extend]]", "extend"), ("[rules.x.y]", "rules"), ("[ a . 'b' ]", ""), ("[", ""), ("[[rules]", "rules"), ("[]", ""), ("[[ rules ]] # x", "rules"), ("[title]", ""), ("[Rules]", "rules")])
        out.append(header)
        if kind == "rules" and rng.random() < 0.8: out += [f"id = '{rng.choice('rrq')}'", "regex = 'AKIA[A-Z0-9]+'"]
        if kind == "allowlist" and rng.random() < 0.6: out.append("paths = ['zzz']")
    text = "\n".join(out) + rng.choice(["\n", "", "\r\n"])
    if rng.random() < 0.15:
        at = rng.randrange(len(text) + 1)
        text = text[:at] + rng.choice(["", "\n", "'", '"', "]", "[", "=", ".", "\x7f", "\ufeff", " "]) + text[at + rng.randint(0, 2):]
    return text

def toml_cases(rng, args):
    """Configs with random keys and values, some of them wrong."""
    for _ in range(args.count):
        yield Case(["dir", "--no-banner", "-v", "-c", ".c.toml", "-l", rng.choice(["info", "debug", "debug", "trace"])], {".c.toml": toml_text(rng), "a.py": SAMPLE})

def mixed_bytes(rng, size):
    """Text and binary data with secrets, encoded values and letters that only look like others."""
    keys = [b"AKIAIMNOJVGFDXXXE4OA", b"A\xc5\xbfIAIMNOJVGFDXXXE4OA", b"ghp_R7nK2pQ9xW4mZ8vB3cT6yL1sD5fG0hJ4aE8u", b"api_key = 'x8Kd03mNq7Lz2Rt5Vw9Yb4Pc6'", b"to\xe2\x84\xaaen: 'x8Kd03mNq7Lz2Rt5Vw9Yb4Pc6'",
        b"ap\xc4\xb0_\xe2\x84\xaaey = 'x8Kd03mNq7Lz2Rt5Vw9Yb4Pc6'", b"\xc5\xbfecret='x8Kd03mNq7Lz2Rt5Vw9Yb4Pc6'", b"pa\xc5\xbf\xc5\xbfword: \"x8Kd03mNq7Lz2Rt5Vw9Yb4Pc6\""]
    out = bytearray()
    while len(out) < size:
        kind = rng.randrange(14)
        if kind < 3: out += rng.choice(keys)
        elif kind == 3: out += rng.randbytes(rng.choice([1, 5, 40, 700]))
        elif kind == 4: out += base64.b64encode(b"key = '" + rng.choice(keys) + b"'")
        elif kind == 5: out += rng.choice(keys).hex().encode()
        elif kind == 6: out += b"".join(b"%%%02x" % c for c in rng.choice(keys))
        elif kind == 7: out += b"".join(b"\\\\u00%02x" % c for c in rng.choice(keys)) if rng.random() < 0.5 else b"".join(b"U+00%02X " % c for c in rng.choice(keys))
        elif kind == 8: out += bytes(rng.choice(b"abcXYZ019+/-_") for _ in range(rng.randint(1, 40)))
        elif kind == 9: out += rng.choice(["ż", "ſ", "\u212a", "İ", "漢", "\U0001f600", "\ud7ff", "é"]).encode()
        elif kind == 10: out += rng.choice([b"\xed\xa0\x80", b"\xe0\x80\x80", b"\xf4\x90\x80\x80", b"\xf0\x8f\xbf\xbf", b"\xc1\xbf", b"\xe2\x84", b"\xf0\x9f\x98", b"\xff", b"\x80"])
        elif kind == 11: out += b" " * rng.randint(1, 70)
        elif kind == 12: out += rng.choice([b"\n", b"\n\n", b"\r\n", b"\n \n"])
        else: out += b"x" * rng.choice([1, 15, 16, 17, 64]) + b"."
    return bytes(out)

def mixed_cases(rng, args):
    for _ in range(args.count):
        size = rng.choice([50, 300, 1000, 5000]) if rng.random() < 0.9 else rng.choice([99_000, 130_000, 400_000])
        flags = ["dir", "--no-banner", "-v", "-l", rng.choice(["info", "debug", "trace"])] + rng.choice([[], [], ["--max-decode-depth", "0"], ["--max-decode-depth", "2"]])
        yield Case(flags, {"a.txt": mixed_bytes(rng, size)})

def long_cases(rng, args):
    """Files that several workers share."""
    for _ in range(args.count):
        piece = mixed_bytes(rng, rng.choice([3_000, 90_000, 200_000]))
        if rng.random() < 0.5: piece = piece.replace(b"\n", b" ")
        yield Case(["dir", "--no-banner", "-v", "-l", rng.choice(["info", "debug", "trace"])], {"a.txt": b"text\n" + (piece * (9_000_000 // len(piece)))[:rng.choice([4_194_290, 4_194_304, 4_194_305, 6_000_000, 8_900_000])], "b.txt": SAMPLE})

def file_cases(rng, args):
    """Folders, links, rights, ignored findings and baselines."""
    f = {"b/a.py": SAMPLE, "b-c": SAMPLE, "b/z/q": SAMPLE, "a.txt": "", "x.browser.js": SAMPLE, "c.png": SAMPLE, "node_modules/x.js": SAMPLE, ".git/config": SAMPLE, "d.bin": b"\x7fELF" + b"\0" * 60 + SAMPLE.encode()}
    links = [("l", "b/a.py"), ("ld", "b"), ("broken", "nope"), ("loop", "loop"), ("up", "../w/b-c")]
    for more in ([], ["--follow-symlinks"], ["b"], ["./b/"], ["b/../b"], ["l"], ["ld"], ["ld/"], ["l", "--follow-symlinks"], ["ld", "--follow-symlinks"], ["broken", "--follow-symlinks"], ["b//a.py"]):
        yield Case(["dir", "-l", "trace", "-v"] + more, f, links=links)
        yield Case(["dir", "-r", "-", "-f", "json"] + more, f, links=links)
        yield Case(["detect", "--no-git", "-l", "debug", "-s"] + (more if more and more[0] != "--follow-symlinks" else ["."] + more), f, links=links)
    yield Case(["dir", "-l", "debug"], f, modes=[("b/a.py", 0), ("b/z", 0)])
    yield Case(["dir"], f, modes=[("b/a.py", 0), ("b/z", 0)])
    yield Case(["dir", "--max-target-megabytes", "1", "-l", "debug"], {"big": SAMPLE + "x\n" * 700_000, "small": SAMPLE})
    mark = "b/a.py:aws-access-token:1"
    for text in (mark, "#" + mark, "  " + mark + " \n", mark + "\r\nx", "b\\a.py:aws-access-token:1", "0123456:" + mark, "a:b", "a:b:c:d:e", "", "b-c:aws-access-token:1\n" + mark):
        yield Case(["dir", "-l", "debug"], {".gitleaksignore": text, **f})
        yield Case(["dir", "b"], {".gitleaksignore": text, **f})
        yield Case(["dir", "-i", "ig"], {"ig": text, **f})
        yield Case(["dir", "-i", "ig", "-l", "debug"], {"ig/.gitleaksignore": text, "ig/x": "", **f})
    entry = {"RuleID": "aws-access-token", "Description": "Identified a pattern that may indicate AWS credentials, risking unauthorized cloud resource access and data breaches on AWS platforms.",
             "StartLine": 1, "EndLine": 1, "StartColumn": 12, "EndColumn": 31, "Match": AWS, "Secret": AWS, "File": "b/a.py", "SymlinkFile": "", "Commit": "", "Entropy": 3.6464393,
             "Author": "", "Email": "", "Date": "", "Message": "", "Tags": [], "Fingerprint": mark}
    for text in ([entry], [], None, [{**entry, "StartLine": 2}], [{**entry, "Entropy": 1}], [{**entry, "Secret": "x"}], [{**entry, "Extra": 1}], {}, [1], [None], [{"RuleID": 1}], "x"):
        yield Case(["dir", "-b", "base.json", "-l", "debug"], {"base.json": json.dumps(text), **f})
        yield Case(["dir", "-b", "base.json", "--redact"], {"base.json": json.dumps(text), **f})
    yield Case(["dir", "-b", "base.json"], {"base.json": "[", **f})
    yield Case(["dir", "../w", "-b", "base.json", "-l", "debug"], {"base.json": json.dumps([entry]), **f})
    with tempfile.TemporaryDirectory(): pass
    for name in ("a.gz", "a.tar.gz", "A.ZIP", "a.b.brx", "x.s2x", "x.lz", "x.lzz", "x.mz", "x.7zz", "x.zstd", "xzip", ".br", "a.xz/b", "q.rar"):
        yield Case(["dir", "-l", "trace"], {name: SAMPLE})
    heads = [b"\x00asm\x01\x00\x00\x00", b"dex\n" + b"\0" * 32 + b"p" + b"\0" * 9, b"\xff\xd8\xff", b"\x89PNG", b"GIF8", b"BM", b"wOFF\0\1\0\0", b"OTTO\0", b"\xd0\xcf\x11\xe0", b"PK\3\4", b"PK\3\4" + b"\0" * 26 + b"word/", b"Rar!\x1a\7\0",
             b"\x1f\x8b\x08", b"\x1f\xa0", b"BZh", b"7z\xbc\xaf'\x1c", b"\xfd7zXZ\0", b"%PDF", b"%!", b"%!PS", b"MZ", b"MSCF", b"ISc(", b"CWS", b"FWS", b"Cr24", b"{\\rtf", b"SQLi", b"NES\x1a", b"!<arch>", b"!<arch>\ndebian-binary", b"LZIP",
             b"\xed\xab\xee\xdb" + b"\0" * 96, b"\x7fELF", b"\x7fELF" + b"\0" * 60, b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"(\xb5/\xfd", b"P*M\x18\2\0\0\0ab(\xb5/\xfd", b"\0" * 257 + b"ustar", b"\0" * 128 + b"DICM",
             b"ID3", b"RIFFxxxxWAVE", b"RIFFxxxxWEBP", b"II*\0", b"MM\0*", b"8BPS", b"\0\0\1\0", b"\x1aE\xdf\xa3aaaB\x82aw", b"\x1aE\xdf\xa3B\x82\x88matroska", b"\0\0\0\x18ftypisom", b"\0\0\0\x18ftypheic" + b"\0" * 20, b"OggS", b"fLaC", b"#!AMR\n", b"FORMxxxxAIFF",
             b"\0\0\1\xba", b"\xff\xf1", b"MThd", b"#!/bin/sh", b"\0", b"M", b"P"]
    for h in heads:
        for gap in (b"", b" ", b"\n", b"\0" * 80 + b" "): yield Case(["dir", "-l", "debug"], {"a": h + gap + SAMPLE.encode()})

def stdin_cases(rng, args):
    for text in (b"", b"\n", SAMPLE.encode(), b"x" * 99_990 + SAMPLE.encode(), b"\x7fELF" + b"\0" * 60 + SAMPLE.encode(), b"\xff" + SAMPLE.encode()):
        for argv in (["stdin", "-v"], ["detect", "--pipe", "-l", "debug"], ["detect", "--pipe", "--no-git"], ["stdin", "x", "-r", "-", "-f", "json"], ["stdin", "-l", "trace"]): yield Case(argv, stdin=text)

REPO = "git init -q -b main .\ngit add -A\ngit commit -q -m 'first: add <things>' -m 'Body one\nbody two\n\n\nbody three'\n"

def git_cases(rng, args):
    f = {"a.py": SAMPLE, "dir/ż \"q\".txt": SAMPLE, "sp ace.md": "one\ntwo\n" + SAMPLE, "no-end": SAMPLE.rstrip("\n"), "x.p12": b"\0\1", "tab\tname": SAMPLE, "a.tar.gz": b"\0\1\2", "commit.bin": b"\0commit"}
    more = REPO + f"""
printf 'x\\nkey = {AWS[:-1]}B\\ny\\n' >> a.py; git commit -qam "$(printf '  odd title \\n  second line \\n\\n  indented\\n   more\\n\\ncommit abc\\ndiff --git a/x b/x\\n@@ -1 +1 @@\\n')"
git mv a.py moved.py; git commit -qm 'move it'
git rm -q 'sp ace.md'; git commit -qm 'remove'
chmod +x moved.py; git add -A; git commit -qm 'mode'
: > empty; git add -A; git commit -qm 'empty'
git checkout -q -b side HEAD~2; echo 'k = {AWS[:-1]}C' > side.txt; git add -A; git commit -q --author 'No Mail <>' -m ''  --allow-empty-message
git checkout -q main; git merge -q --no-edit side
rm no-end; ln -s moved.py no-end; git add -A; git commit -qm 'to link' --date '2001-02-03T04:05:06-1130'
"""
    dirty = more + f"echo 'k = {AWS[:-1]}D' >> moved.py; echo 'k = {AWS[:-1]}E' > new.txt; git add new.txt; echo 'k = {AWS[:-1]}F' >> new.txt\n"
    logs = ["--all", "-1", "HEAD~2..HEAD", "--nope", "'--all'", "--all --pretty=fuller", "--pretty=short", "--pretty=oneline", "--pretty=medium --date=iso", "--date=iso-strict", "--date=rfc", "--date=short", "--date=unix", "--date=raw", "--date=relative", "--decorate",
            "-U3 --all", "--all -m", "--all -c", "--binary --all", "--stat -p", "--no-renames --all", "nope", "-- moved.py", "--reverse --all", "--format=%H%n%B", "--format=commit%n%B", "--all  -p", "--word-diff", "--all --graph", "--color"]
    for setup in (REPO, more, dirty):
        for argv in (["git"], ["git", "-v", "-l", "debug"], ["git", "-l", "trace"], ["git", "."], ["detect"], ["detect", "-v", "-s", "."], ["git", "--staged", "-v"], ["git", "--pre-commit", "-v"], ["git", "--pre-commit", "--staged", "-r", "-", "-f", "json"], ["protect"],
                     ["protect", "--staged", "-v"], ["git", "../w/dir"], ["git", "--platform", "github"], ["git", "--platform", "nope"], ["git", "--platform", "none", "-v"], ["git", "nope"], ["git", "-r", "-", "-f", "json"], ["git", "-r", "-", "-f", "sarif"],
                     ["git", "-r", "-", "-f", "csv"], ["git", "-r", "-", "-f", "junit"]): yield Case(argv, f, setup=setup)
    for l in logs: yield Case(["git", "-r", "-", "-f", "json", "--log-opts", l], f, setup=more)
    urls = ["git@github.com:o/r.git", "https://github.com/o/r", "https://user:pw@gitlab.com/o/r.git", "https://dev.azure.com/o/p/_git/r", "https://codeberg.org/o/r", "git@bitbucket.org:o/r.git", "ssh://git@github.com:22/o/r.git", "https://GitHub.com:443/o/r", "/tmp/x", "../x",
            "git@example.com:22/o/r.git", "host:path", "git@ho_st:o/r", "https://github.com/a b/c", "https://github.com/%zz", "file:///x/y", "https://github.com:x/y", "https://github.com/o/r?q#f", "http://[::1]:80/x", "https://gitea.com/o/ż"]
    for u in urls:
        for p in ([], ["--platform", "gitlab"], ["--platform", "azuredevops"], ["--platform", "gitea"], ["--platform", "bitbucket"], ["--platform", "GitHub"]):
            if p and u not in urls[:2]: continue
            yield Case(["git", "-v", "-l", "debug"] + p, f, setup=more + f"git remote add origin '{u}'\n")
    for argv in (["git"], ["detect", "-l", "debug"], ["git", "--staged"], ["protect"], ["git", "a.py"]):
        yield Case(argv, f)
        yield Case(argv, f, setup="git init -q -b main .")
    yield Case(["git", "-v"], f, setup=more + "git log --format=%H | sed 's/$/:a.py:aws-access-token:1/' > .gitleaksignore")
    yield Case(["git"], f, setup=more + "printf '[extend]\\nuseDefault = true\\n[allowlist]\\ncommits = [\"%s\"]\\n' $(git rev-list HEAD | tail -1 | tr a-f A-F) > .gitleaks.toml")
    yield Case(["git"], f, {"PATH": "/nope"}, setup=more)

# Archives. Those that Python can't write need a program, and are left out when it isn't there.

def piped(*argv):
    def pack(data, rng): return subprocess.run(argv, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True).stdout
    return pack if shutil.which(argv[0]) else None

# Built from `compare/pack`.
PACK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "build", "pack")

def pack_flushed(data, rng):
    """Deflate with pauses in it, as from a server."""
    c = zlib.compressobj(rng.randint(0, 9), zlib.DEFLATED, 31)
    out = b""
    while data:
        n = rng.choice([1, 100, 40_000, 200_000])
        out += c.compress(data[:n]) + c.flush(rng.choice([zlib.Z_SYNC_FLUSH, zlib.Z_FULL_FLUSH, zlib.Z_NO_FLUSH]))
        data = data[n:]
    return out + c.flush()

def pack_members(data, rng, pack=lambda d: gzip.compress(d)):
    cut = rng.randint(0, len(data))
    return pack(data[:cut]) + pack(data[cut:])

def pack_xz(data, rng):
    """Xz with odd settings, and sometimes more than one stream."""
    out = b""
    for part in (data,) if rng.random() < .7 else (data[:len(data) // 2], data[len(data) // 2:]):
        lc = rng.randint(0, 4)
        filters = [{"id": lzma.FILTER_LZMA2, "preset": rng.randint(0, 6), "dict_size": rng.choice([4096, 1 << 16, 3 << 20, 1 << 26]), "lc": lc, "lp": rng.randint(0, 4 - lc), "pb": rng.randint(0, 4)}]
        for _ in range(rng.choice([0, 0, 1, 2])): filters.insert(0, rng.choice([{"id": lzma.FILTER_DELTA, "dist": rng.randint(1, 256)}] + [{"id": i} for i in range(lzma.FILTER_X86, lzma.FILTER_SPARC + 1)]))
        out += lzma.compress(part, check=rng.choice([lzma.CHECK_NONE, lzma.CHECK_CRC32, lzma.CHECK_CRC64, lzma.CHECK_SHA256]), filters=filters) + b"\0" * rng.choice([0, 0, 0, 4, 8, 3])
    return out

SQUEEZERS = {"gz": lambda d, rng: gzip.compress(d, rng.randint(0, 9)), "flushed.gz": pack_flushed, "members.gz": pack_members, "zz": lambda d, rng: zlib.compress(d, rng.randint(0, 9)), "xz": lambda d, rng: lzma.compress(d), "odd.xz": pack_xz,
             "bz2": lambda d, rng: bz2.compress(d, rng.randint(1, 9)), "members.bz2": functools.partial(pack_members, pack=bz2.compress), "zst": piped("zstd", "-c"), "lz4": piped("lz4", "-c"), "linked.lz4": piped("lz4", "-c", "-BD", "-B4"), } | {k: piped(PACK, k) for k in ("br", "sz", "mz", "lz")}
SQUEEZERS = {k: v for k, v in SQUEEZERS.items() if v}

def pack_tar(files, rng):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=rng.choice([tarfile.USTAR_FORMAT, tarfile.GNU_FORMAT, tarfile.PAX_FORMAT])) as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(data), 1_700_000_000
            try: t.addfile(info, io.BytesIO(data))
            except (ValueError, UnicodeEncodeError): pass
        for name, kind in (("folder", tarfile.DIRTYPE), ("link", tarfile.SYMTYPE), ("hard", tarfile.LNKTYPE)):
            info = tarfile.TarInfo(name)
            info.type, info.linkname = kind, "a.py"
            t.addfile(info)
    return out.getvalue()

def pack_zip(files, rng):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.mkdir("folder")
        for name, data in files.items():
            info = zipfile.ZipInfo(name)
            info.external_attr = 0o100644 << 16
            info.compress_type = rng.choice([zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2])
            # A stream can't go back to write the sizes.
            with z.open(info, "w", force_zip64=rng.random() < .2) as f: f.write(data)
    return out.getvalue()

def pack_7z(files, rng):
    with tempfile.TemporaryDirectory() as folder:
        for name, data in files.items():
            path = os.path.join(folder, "in", name.strip("/").replace("..", "up"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f: f.write(data)
        method = rng.choice([[], ["-mx=1"], ["-m0=LZMA"], ["-m0=BZip2"], ["-m0=Deflate"], ["-m0=Copy"], ["-ms=off"], ["-mhc=off"], ["-m0=BCJ", "-m1=LZMA2"], ["-m0=Delta:4", "-m1=LZMA2"], ["-m0=PPMd"], ["-m0=ARM64", "-m1=LZMA2"], ["-m0=BCJ2"], ["-m0=PPC", "-m1=LZMA"], ["-m0=ARM", "-m1=LZMA2"], ["-m0=SPARC", "-m1=Deflate"], ["-psecret"], ["-psecret", "-mhe=on"], ["-m0=LZMA2:d=64k"]])
        subprocess.run([shutil.which("7zz") or "7z", "a", "-mmt=1", *method, "../out.7z", "."], cwd=folder + "/in", check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        with open(folder + "/out.7z", "rb") as f: return f.read()

def pack_rar(files, rng):
    with tempfile.TemporaryDirectory() as folder:
        for name, data in files.items():
            path = os.path.join(folder, "in", name.strip("/").replace("..", "up"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f: f.write(data)
        old = rng.random() < .5
        options = ["-ma4" if old else "-ma5", f"-m{rng.choice([0, 0, 1, 3, 5])}"]
        if rng.random() < .4: options.append("-s")
        if rng.random() < .4: options.append(rng.choice(["-md128k", "-md256k"]))
        if old and rng.random() < .4: options.append("-mc16:32t+")
        options += rng.choice([[]] * 12 + [["-psecret"], ["-hpsecret"], ["-v2k"], ["-ver"], ["-htb"], ["-qo+"]])
        subprocess.run(["rar", "a", "-idq", "-r", *options, "../out.rar", "."], cwd=folder + "/in", check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        name = sorted(n for n in os.listdir(folder) if n != "in")[0]
        with open(os.path.join(folder, name), "rb") as f: return f.read()

BUNDLERS = {"tar": pack_tar, "zip": pack_zip}
if shutil.which("7zz") or shutil.which("7z"): BUNDLERS["7z"] = pack_7z

def pack_file(name, data, rng):
    kind = rng.choice(list(SQUEEZERS))
    return f"{name}.{kind}", SQUEEZERS[kind](data, rng)

def pack_folder(name, files, rng, rar=False):
    kind = "rar" if rar else rng.choice(list(BUNDLERS))
    data = pack_rar(files, rng) if rar else BUNDLERS[kind](files, rng)
    if kind != "tar" or rng.random() < .5: return f"{name}.{kind}", data
    return pack_file(f"{name}.tar", data, rng)

def damage(data, rng):
    if not data: return data
    how = rng.randrange(4)
    at = rng.randrange(len(data)) if rng.random() < .6 else max(0, len(data) - rng.randint(1, 600))
    if how < 2: return data[:at]
    if how == 2: return data[:at] + bytes([data[at] ^ 1 << rng.randrange(8)]) + data[at + 1:]
    return data[:at] + rng.randbytes(rng.randint(1, 50)) + data[at:]

def archive_cases(rng, args):
    big = b"".join(f"line {i} {SAMPLE if i % 700 == 0 else 'x' * (i * 7919 % 90)}\n".encode() for i in range(9_000))
    gaps = (SAMPLE.encode() + b"word " * 9_000 + b"\n\n") * 12
    inner = {"a.py": SAMPLE.encode(), "deep/er/b.txt": big, "./x/../c": SAMPLE.encode(), "node_modules/n.js": SAMPLE.encode(), "empty": b"", "bin": b"\x7fELF" + b"\0" * 60 + SAMPLE.encode(), "p.png": SAMPLE.encode(), "\xc5\xbc.txt": gaps, "/abs": SAMPLE.encode(),
             "../up": SAMPLE.encode(), "n" * 90 + "/" + "m" * 120: SAMPLE.encode(), "back\\slash": SAMPLE.encode()}
    folder = os.path.join(args.src, "testdata", "archives")
    for name in sorted(os.listdir(folder)):
        if os.path.isdir(os.path.join(folder, name)): continue
        with open(os.path.join(folder, name), "rb") as f: data = f.read()
        for depth in (0, 1, 2, 3, 8): yield Case(["dir", "-v", "-l", "trace", "--max-archive-depth", str(depth)], {name: data})
    packed = {f"{n}.{kind}": pack(data, rng) for n, data in (("a", SAMPLE.encode()), ("b", big), ("g", gaps), ("e", b""), ("r", rng.randbytes(300_000) + SAMPLE.encode())) for kind, pack in SQUEEZERS.items()}
    packed |= {f"t{i}.{kind}": pack(inner, rng) for i in range(6) for kind, pack in BUNDLERS.items()}
    packed |= {f"t.tar.{kind}": pack(pack_tar(inner, rng), rng) for kind, pack in SQUEEZERS.items()}
    packed["none.zip"], packed["none.tar"] = pack_zip({}, rng), pack_tar({}, rng)
    for name, data in packed.items():
        for depth in (1, 9): yield Case(["dir", "-l", "trace", "-r", "-", "-f", "json", "--max-archive-depth", str(depth)], {name: data})
        yield Case(["dir", "-l", "trace", "-r", "-", "-f", "json", "--max-archive-depth", "9"], {"o.tar": pack_tar({"first": SAMPLE.encode(), name: data, "last": SAMPLE.encode()}, rng), "o.zip": pack_zip({"first": SAMPLE.encode(), name: data, "last": SAMPLE.encode()}, rng)})
    # Names that only look like it.
    for name in ("config.browser.ts", "a.gz", "a.zip", "a.tar", "a.7z", "a.rar", "a.xz", "a.zst", "a.bz2", "a.lz4", "a.sz", "a.lz", "a.mz", "a.zz", "a.tar.gz", "a.zip.gz", "a.tar.xz", "a.br.zip"):
        for data in (SAMPLE.encode(), b"", b"\n", big, gaps): yield Case(["dir", "-l", "trace", "--max-archive-depth", "2"], {name: data, "z.txt": SAMPLE})
    setup = REPO + "git rm -q t0.zip; git commit -qm 'remove'\ncp t0.tar again.tar; printf x >> again.tar; git add -A; git commit -qm 'more'\necho >> a.gz; cp t0.tar new.tar; git add new.tar\n"
    some = {n: packed[n] for n in ("t0.zip", "t0.tar", "a.gz", "t.tar.gz", "b.bz2")} | {"x.bin": b"\0" + SAMPLE.encode(), "n.browser.js": SAMPLE.encode(), "bad.zip": b"\0" + SAMPLE.encode()}
    for depth in ("0", "1", "4"):
        for argv in (["git", "-l", "trace", "-r", "-", "-f", "json"], ["git", "-v"], ["git", "--staged", "-v", "-l", "debug"], ["git", "--pre-commit", "-v", "-l", "debug"], ["git", "--log-opts=-1", "-v"]): yield Case(argv + ["--max-archive-depth", depth], some, setup=setup)

def rar_cases(rng, args):
    """The same with RAR, which needs the `rar` program."""
    if shutil.which("rar"): yield from packed_cases(rng, args, .6)

def packed_cases(rng, args, rars=0):
    """Random archives in archives, many of them broken."""
    rules = samples(args)
    names = ["a.txt", "b/c.py", "d.tf", "e.yaml", "f.md", "node_modules/x.js", "h.json", "i.ipynb", "x.p12"]
    def text():
        out = b"".join(random_text(rng, rules) for _ in range(rng.randint(1, 5)))
        if rng.random() < .4:
            gap = rng.choice([b"\n", b"\n\n", b" \n", b"word ", b"\r\n\r\n", b"  "])
            for _ in range(rng.randint(1, 4)): out += gap * (rng.choice([rng.randint(0, 40_000), rng.randint(30_000, 33_000), rng.randint(95_000, 103_000)]) // len(gap)) + random_text(rng, rules)
        return out
    def thing(depth):
        kind = rng.random() + (.3 if rars and depth else 0)
        if depth == 0 or kind < .3:
            name, data = rng.choice(names), text()
        elif kind < .6: name, data = pack_file(rng.choice(names), text(), rng)
        else: name, data = pack_folder(f"in{depth}", dict(thing(depth - 1) for _ in range(rng.randint(1, 5))), rng, rars and rng.random() < rars)
        return name, damage(data, rng) if rng.random() < .12 else data
    for _ in range(args.count): yield Case(["dir", "-l", "debug", "-r", "-", "-f", "json", "--max-archive-depth", rng.choice("123456")], dict(thing(rng.randint(1, 3)) for _ in range(rng.randint(1, 3))), wait=8 if rars else 60)

def damaged_cases(rng, args):
    """Broken files of one kind each."""
    rules = samples(args)
    kinds = [k for k in (*SQUEEZERS, *BUNDLERS) if not args.kinds or k in args.kinds.split(",")]
    for i in range(args.count):
        text = b"".join(random_text(rng, rules) + rng.choice([b"\n", b"\n\n", b" x" * rng.randint(0, 9_000)]) for _ in range(rng.randint(1, 12)))
        kind = kinds[i % len(kinds)]
        data = SQUEEZERS[kind](text, rng) if kind in SQUEEZERS else BUNDLERS[kind]({"a.txt": text, "b/c.py": random_text(rng, rules)}, rng)
        for _ in range(rng.choice([1, 1, 1, 2, 3])): data = damage(data, rng)
        yield Case(["dir", "-l", "debug", "-r", "-", "-f", "json", "--max-archive-depth", "3"], {f"a.{kind}": data} if rng.random() < .7 else {"o.tar": pack_tar({f"a.{kind}": data, "z": SAMPLE.encode()}, rng)})

# Random text that rules are likely to match.

def load_rules(args):
    import tomllib
    with open(os.path.join(args.src, "config", "gitleaks.toml"), "rb") as f: return tomllib.load(f)["rules"]

def grow(rng, tree, wide):
    """Some text that a parsed pattern matches."""
    import re._constants as c
    out = ""
    for op, arg in tree:
        if op == c.LITERAL: out += chr(arg)
        elif op == c.NOT_LITERAL: out += rng.choice([x for x in "ab1 -" if ord(x) != arg])
        elif op == c.ANY: out += rng.choice("ab =:\"'")
        elif op == c.IN: out += pick(rng, arg)
        elif op == c.BRANCH: out += grow(rng, rng.choice(arg[1]), wide)
        elif op == c.SUBPATTERN: out += grow(rng, arg[3], wide)
        elif op in (c.MAX_REPEAT, c.MIN_REPEAT):
            lo, hi, body = arg
            hi = min(hi, lo + wide)
            for _ in range(rng.choice([lo, hi, rng.randint(lo, hi)])): out += grow(rng, body, wide)
        elif op == c.AT: pass
    return out

def pick(rng, items):
    import re._constants as c
    if items and items[0][0] == c.NEGATE:
        return rng.choice([x for x in string.ascii_letters + string.digits + " \n=\"'-_" if x not in "`\"';"] )
    op, arg = rng.choice(items)
    if op == c.LITERAL: return chr(arg)
    if op == c.RANGE: return chr(rng.randint(*arg))
    kind = str(arg)
    if "DIGIT" in kind: return rng.choice(string.digits)
    if "SPACE" in kind: return rng.choice(" \t\n\r" if "NOT" not in kind else "ax")
    return rng.choice(string.ascii_letters + string.digits + "_" if "NOT" not in kind else " -=")

def samples(args):
    import re._parser as parser
    out = []
    for r in load_rules(args):
        if "regex" not in r: continue
        text = r["regex"].replace("(?-i:", "(?:").replace("\\z", "$").replace("[[:alnum:]]", "[a-zA-Z0-9]")
        text = re.sub(r"(?<!^)\(\?i\)", "", text)
        try: out.append((r["id"], parser.parse(text)))
        except re.error: pass
    return out

def disguise(rng, text):
    """Encode some of the text."""
    how = rng.randrange(9)
    raw = text.encode()
    if how == 0: return base64.b64encode(raw).decode()
    if how == 1: return base64.urlsafe_b64encode(raw).decode().rstrip("=")
    if how == 2: return raw.hex()
    if how == 3: return urllib.parse.quote(text, safe="")
    if how == 4: return "".join(f"%{b:02x}" for b in raw)
    if how == 5: return "".join(f"\\u{ord(ch):04x}" for ch in text if ord(ch) < 65536)
    if how == 6: return " ".join(f"U+{ord(ch):04X}" for ch in text if ord(ch) < 65536)
    if how == 7: return disguise(rng, disguise(rng, text))
    return "".join(f"%{ord(ch):02X}" if rng.random() < .3 and ord(ch) < 128 else ch for ch in text)

GLUE = [" ", "\n", "\n\n", " = ", ": ", '"', "'", "\t", "\r\n", ";", ",", "\\n", "%", "=", "ſ", "K", "İ", "é", "\u2028", "x", "&", "/", "gitleaks:allow", "EXAMPLE", "password", "secret_key", "\0", "`"]

def random_text(rng, rules):
    out = b""
    for _ in range(rng.randint(1, 12)):
        text = grow(rng, rng.choice(rules)[1], rng.choice([0, 3, 40])) if rng.random() < .75 else "".join(rng.choice(string.ascii_letters + string.digits + "+/=-_") for _ in range(rng.randint(1, 60)))
        if rng.random() < .3: text = disguise(rng, text)
        if rng.random() < .15:
            at = rng.randrange(len(text) + 1)
            text = text[:at] + rng.choice(GLUE) + text[at + rng.randint(0, 2):]
        if rng.random() < .1: text = text.swapcase()
        out += text.encode("utf8", "surrogatepass")
        for _ in range(rng.randint(0, 3)): out += rng.choice(GLUE).encode()
        if rng.random() < .04: out += bytes(rng.randrange(256) for _ in range(rng.randint(1, 4)))
    return out

def random_cases(rng, args):
    rules = samples(args)
    names = ["a.txt", "b/c.py", "d.tf", "e.yaml", "f.md", "nuget.config", "g.kt", "h.json", "i.ipynb", "values.yml", "x.p12"]
    for _ in range(args.count):
        files = {}
        for name in rng.sample(names, rng.randint(1, 5)):
            text = b"".join(random_text(rng, rules) for _ in range(rng.randint(1, 8)))
            # Long enough to be read in chunks.
            if rng.random() < .1:
                gap = rng.choice([b"\n", b"\n\n", b" \n", b"word ", b"\r\n\r\n", b"  "])
                text += gap * (rng.randint(95_000, 103_000) // len(gap)) + random_text(rng, rules) + gap * rng.randint(0, 30_000) + random_text(rng, rules)
            files[name] = text
        argv = ["dir", "-r", "-", "-f", rng.choice(FORMATS), "--no-banner"]
        kind = rng.random()
        setup = ""
        if kind < .15: argv += ["--max-decode-depth", str(rng.randint(0, 3))]
        elif kind < .3: argv = ["dir", "-v", "-l", rng.choice(["debug", "trace"])]
        elif kind < .5:
            argv[0] = "git"
            setup = "git init -q -b main .\n" + "".join(f"git add '{n}'; git commit -qm 'add {n}'\n" for n in files)
        if rng.random() < .1: argv += [f"--redact={rng.randint(0, 110)}"]
        yield Case(argv, files, setup=setup)

GROUPS = {"flags": flag_cases, "complete": complete_cases, "broken": broken_cases, "template": template_cases, "certificates": certificate_cases, "text": text_cases, "config": config_cases, "toml": toml_cases, "mixed": mixed_cases, "long": long_cases, "files": file_cases, "stdin": stdin_cases, "git": git_cases, "archives": archive_cases, "packed": packed_cases, "rars": rar_cases, "damaged": damaged_cases, "random": random_cases}

def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("groups", nargs="*", metavar="GROUP")
    p.add_argument("--ref", required=True)
    p.add_argument("--new", default=os.path.join(ROOT, "build", "gitleaks"))
    p.add_argument("--src", default=os.path.join(ROOT, "upstream"))
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--count", type=int, default=2000)
    p.add_argument("--width", type=int, default=1200)
    p.add_argument("--kinds", default="", help="for `damaged`: the formats, with commas")
    p.add_argument("--show", type=int, default=10)
    args = p.parse_args()
    args.ref, args.new, args.src = map(os.path.abspath, (args.ref, args.new, args.src))
    args.work = os.path.realpath(tempfile.mkdtemp(prefix="gitleaks-compare-"))
    failed = 0
    try:
        with multiprocessing.Pool() as pool:
            for name in args.groups or GROUPS:
                jobs = ((i, c, args) for i, c in enumerate(GROUPS[name](random.Random(f"{args.seed}{name}"), args)))
                total = bad = other = gave_up = 0
                for i, problem in pool.imap(check, jobs, 4):
                    total += 1
                    if problem == OTHER_RUN: other += 1
                    elif problem == GAVE_UP: gave_up += 1
                    elif problem:
                        bad += 1
                        if bad <= args.show: print(f"#{i} {problem}")
                failed += bad
                print(f"{name}: {total - bad} of {total} the same" + (f", {other} of them only as in {OTHER_RUN[8:]}" if other else "") + (f", {gave_up} of them {GAVE_UP}" if gave_up else ""), flush=True)
    finally: shutil.rmtree(args.work, ignore_errors=True)
    sys.exit(failed > 0)

if __name__ == "__main__": main()
