#!/usr/bin/env python3
"""Runs the tests of gitleaks and writes down what they work with, for `gitleaks/tests.blood`.

dump.py GITLEAKS_SOURCE testdata"""
import codecs, json, os, re, shutil, subprocess, sys, tempfile

source, out = sys.argv[1:3]
here = os.path.dirname(os.path.abspath(__file__))
work = tempfile.mkdtemp() + "/src"
shutil.copytree(source, work, symlinks=True)
os.makedirs(work + "/internal/dump")
shutil.copy(here + "/dump.go", work + "/internal/dump/dump.go")
IMPORT = '"github.com/zricethezav/gitleaks/v8/internal/dump"'

def patch(path, *changes):
    s = open(f"{work}/{path}").read()
    for old, new in changes:
        assert s.count(old) >= 1, (path, old)
        s = s.replace(old, new)
    s = re.sub(r"import \(", "import (\n\t" + IMPORT, s, count=1)
    open(f"{work}/{path}", "w").write(s)

def in_test(path, test, old, new):
    """Put `new` after `old`, inside one test."""
    s = open(f"{work}/{path}").read()
    at = s.index(f"func {test}(")
    at = s.index(old, at) + len(old)
    open(f"{work}/{path}", "w").write(s[:at] + "\n" + new + "\n" + s[at:])

RUN = "func(t *testing.T) {"
D = "detect/detect_test.go"
in_test(D, "TestDetect", "t.Run(name, " + RUN, 'dump.Case("detect", name, "config", tt.cfgName, "baseline", tt.baselinePath, "fragment", tt.fragment, "expected", tt.expectedFindings, "required", stripANSI(tt.expectedAuxOutput))')
in_test(D, "TestFromGit", "tt.logOpts}, \"/\"), " + RUN, 'dump.Case("git", tt.source+" "+tt.logOpts, "source", tt.source, "options", tt.logOpts, "expected", tt.expectedFindings)')
in_test(D, "TestFromGitStaged", "for _, tt := range tests {", 'dump.Case("staged", tt.source, "source", tt.source, "expected", tt.expectedFindings)')
in_test(D, "TestFromFiles", "tt.source, " + RUN, 'dump.Case("files", tt.source, "config", tt.cfgName, "source", tt.source, "expected", tt.expectedFindings)')
in_test(D, "TestDetectWithArchives", "tt.source, " + RUN, 'dump.Case("archives", tt.source, "config", tt.cfgName, "source", tt.source, "late", tt.expireContext, "expected", tt.expectedFindings)')
in_test(D, "TestDetectWithSymlinks", "for _, tt := range tests {", 'dump.Case("symlinks", tt.source, "source", tt.source, "expected", tt.expectedFindings)')
in_test(D, "TestDetectRuleAllowlist", "f.Raw = raw", 'dump.Case("rule allowlist", name, "fragment", f, "rule", rule, "expected", tc.expected)')
in_test(D, "TestWindowsFileSeparator_RulePath", "t.Run(name, " + RUN, 'dump.Case("rule path", name, "fragment", test.fragment, "rule", test.rule, "expected", test.expected)')
in_test(D, "TestWindowsFileSeparator_RuleAllowlistPaths", "t.Run(name, " + RUN, 'dump.Case("rule allowlist paths", name, "fragment", test.fragment, "rule", test.rule, "expected", test.expected)')
patch(D)
C = "detect/codec/decoder_test.go"
for old in ("tt.chunk", "encodedChunk"):
    patch(C, (f"fullDecode({old}))", f"fullDecode({old}))\n\t\t\tdump.Case(\"decode\", tt.name, \"text\", {old}, \"expected\", tt.expected)"))
s = open(f"{work}/{C}").read()
open(f"{work}/{C}", "w").write(s.replace("import (\n\t" + IMPORT, "import (", 1))
patch("detect/utils_test.go", ("actual := createScmLink(", 'dump.Case("link", name, "platform", tt.remote.Platform, "url", tt.remote.Url, "finding", tt.finding, "expected", tt.want)\n\t\t\tactual := createScmLink('))
patch("detect/baseline_test.go",
    ("assert.Equal(t, test.expect, IsNew(", 'dump.Case("is new", name, "finding", test.findings, "redact", test.redact, "baseline", test.baseline, "expected", test.expect)\n\t\t\tassert.Equal(t, test.expect, IsNew('),
    ("_, err := LoadBaseline(", 'dump.Case("load baseline", test.Filename, "path", test.Filename, "expected", test.ExpectedError)\n\t\t_, err := LoadBaseline('),
    ("d.baseline = test.baseline", 'dump.Case("in baseline", "", "findings", test.findings, "baseline", test.baseline, "expected", test.expectCount)\n\t\td.baseline = test.baseline'))
patch("config/config_test.go", ("testTranslate(t, tt)\n", 'dump.Case("translate", tt.cfgName, "config", tt.cfgName, "title", tt.cfg.Title, "rules", tt.cfg.Rules, "allowlists", tt.cfg.Allowlists, "only", tt.rules, "error", tt.wantError)\n\t\t\ttestTranslate(t, tt)\n'),
    ("_, exists := cfg.Keywords", 'dump.Case("keywords", tt.name, "config", tt.cfgName, "expected", tt.expectedKeywords)\n\t\t\t_, exists := cfg.Keywords'))
for kind in ("json", "junit", "csv"):
    patch(f"report/{kind}_test.go", ("err = reporter.Write(tmpfile", f'dump.Case("report", "{kind} "+test.testReportName, "format", "{kind}", "findings", test.findings, "file", test.expected, "empty", test.wantEmpty)\n\t\t\terr = reporter.Write(tmpfile'))
patch("report/sarif_test.go", ("err = reporter.Write(", 'dump.Case("report", "sarif "+test.testReportName, "format", "sarif", "findings", test.findings, "file", test.expected, "empty", test.wantEmpty, "rules", reporter.OrderedRules)\n\t\t\terr = reporter.Write('))
patch("report/template_test.go", ("t.Run(test.testReportName, " + RUN, "t.Run(test.testReportName, " + RUN + '\n\t\t\tdump.Case("report", "template "+test.testReportName, "format", "template", "template", templatePath+test.testReportName+".tmpl", "findings", test.findings, "file", test.expected, "empty", test.wantEmpty)'),
    ("t.Run(tt.name, " + RUN, "t.Run(tt.name, " + RUN + '\n\t\t\tdump.Case("template functions", tt.name, "text", tt.template, "expected", tt.wantErr)'))
G = "cmd/generate/config/utils/generate_test.go"
patch(G, ("isCaseInsensitive)\n\t\t\t\tfor", 'isCaseInsensitive)\n\t\t\t\tdump.Case("semi-generic pattern", tt.name, "pattern", regex, "fits", tt.validStrings, "misses", tt.invalidStrings)\n\t\t\t\tfor'),
    ("tt.isCaseInsensitive)\n\t\t\tfor", 'tt.isCaseInsensitive)\n\t\t\tdump.Case("unique token pattern", tt.name, "pattern", regex, "fits", tt.validStrings, "misses", tt.invalidStrings)\n\t\t\tfor'))
patch("cmd/generate/config/base/config_test.go",
    ("func TestConfigAllowlistRegexes(t *testing.T) {", 'func TestConfigAllowlistRegexes(t *testing.T) {\n\tfor name, c := range allowlistRegexTests {\n\t\tdump.Case("allowed text", name, "allowed", c.invalid, "others", c.valid)\n\t}'),
    ("func TestConfigAllowlistPaths(t *testing.T) {", 'func TestConfigAllowlistPaths(t *testing.T) {\n\tfor name, c := range allowlistPathsTests {\n\t\tdump.Case("allowed paths", name, "allowed", c.invalid, "others", c.valid)\n\t}'))
patch("cmd/generate/config/utils/validate.go",
    ("falsePositives []string) *config.Rule {", 'falsePositives []string) *config.Rule {\n\tdump.Case("rule", rule.RuleID, "fits", truePositives, "misses", falsePositives)'),
    ("falsePositives map[string]string) *config.Rule {", 'falsePositives map[string]string) *config.Rule {\n\tdump.Case("rule paths", rule.RuleID, "fits", truePositives, "misses", falsePositives)'))

log = work + "/dump.jsonl"
env = {**os.environ, "DUMP": log, "GOTOOLCHAIN": "go1.24.11"}
subprocess.run(["go", "test", "-count=1", "./..."], cwd=work, env=env, check=True)
subprocess.run(["go", "run", ".", work + "/made.toml"], cwd=work + "/cmd/generate/config", env=env, check=True)
if open(work + "/made.toml").read() != open(work + "/config/gitleaks.toml").read(): print("the rules make another config now", file=sys.stderr)

cases = sorted(set(open(log).read().splitlines()), key=lambda l: (json.loads(l)["group"], json.loads(l)["name"], l))
groups = [json.loads(l)["group"] for l in cases]
for g in dict.fromkeys(groups): print(groups.count(g), g)
os.makedirs(out, exist_ok=True)
is_rule = lambda l: json.loads(l)["group"].startswith("rule") and "fits" in json.loads(l)
open(out + "/cases.jsonl", "w").write("".join(l + "\n" for l in cases if not is_rule(l)))
# These look so much like real secrets that no one would take them as they are.
open(out + "/rules.rot13", "w").write("".join(codecs.encode(l, "rot13") + "\n" for l in cases if is_rule(l)))
for name in os.listdir(source + "/testdata"):
    shutil.rmtree(f"{out}/{name}", ignore_errors=True)
    shutil.copytree(f"{source}/testdata/{name}", f"{out}/{name}", symlinks=True)
