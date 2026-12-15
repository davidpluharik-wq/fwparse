"""Examples, README output and packaging documentation stay in sync."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from fwparse import __version__
from fwparse.explain import explain
from fwparse.model import Flow
from fwparse.parser import ICMP_TYPES, parse_ruleset
from fwparse.shadow import analyze_ruleset
from tests.support import ROOT

EXAMPLES = ROOT / "examples"
EXPECTED_FILES = ["empty.nft", "host.nft"]
EXPECTED_UNIT_TESTS = 260

MIT_TEXT = (
    "MIT License\n"
    "\n"
    "Copyright (c) 2026 David Pluhařík\n"
    "\n"
    "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
    'of this software and associated documentation files (the "Software"), to deal\n'
    "in the Software without restriction, including without limitation the rights\n"
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n"
    "copies of the Software, and to permit persons to whom the Software is\n"
    "furnished to do so, subject to the following conditions:\n"
    "\n"
    "The above copyright notice and this permission notice shall be included in all\n"
    "copies or substantial portions of the Software.\n"
    "\n"
    'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n'
    "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n"
    "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n"
    "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n"
    "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n"
    "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\n"
    "SOFTWARE.\n"
)


class DemoFileTests(unittest.TestCase):
    def run_tool(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, *args],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )

    def test_make_demo_check_passes(self):
        proc = self.run_tool("tools/make_demo.py", "--check")
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertEqual(proc.stdout, "{} is up to date (2 files)\n".format(EXAMPLES))
        self.assertEqual(proc.stderr, "")

    def test_expected_demo_files_exist(self):
        files = sorted(path.name for path in EXAMPLES.iterdir())
        self.assertEqual(files, EXPECTED_FILES)
        for name in EXPECTED_FILES:
            self.assertTrue((EXAMPLES / name).is_file())

    def test_examples_are_small_text_files(self):
        for name in EXPECTED_FILES:
            path = EXAMPLES / name
            data = path.read_bytes()
            self.assertGreater(len(data), 0, name)
            self.assertLess(len(data), 10_000, name)
            self.assertNotIn(b"\x00", data, name)
            data.decode("utf-8")

    def test_example_host_ruleset_shape(self):
        ruleset = parse_ruleset((EXAMPLES / "host.nft").read_text(encoding="utf-8"))
        self.assertEqual([(t.family, t.name) for t in ruleset.tables], [("inet", "filter")])
        chains = {chain.name: chain for chain in ruleset.chains()}
        self.assertEqual(list(chains), ["input", "helper", "forward"])
        self.assertEqual(chains["input"].type, "filter")
        self.assertEqual(chains["input"].hook, "input")
        self.assertEqual(chains["input"].policy, "drop")
        self.assertEqual(len(chains["input"].rules), 8)
        self.assertEqual(chains["input"].rules[3].raw, chains["input"].rules[2].raw)
        self.assertIsNone(chains["helper"].type)
        self.assertEqual(len(chains["helper"].rules), 2)
        self.assertEqual(chains["forward"].hook, "forward")
        self.assertEqual(chains["forward"].policy, "accept")
        self.assertEqual([w["code"] for w in ruleset.warnings], ["unknown-statement"])
        self.assertEqual(
            ruleset.warnings[0]["message"],
            "input rule 7: unsupported statement 'limit rate 5/second accept' "
            "(rule treated as never matching)",
        )

    def test_example_empty_ruleset(self):
        ruleset = parse_ruleset((EXAMPLES / "empty.nft").read_text(encoding="utf-8"))
        self.assertEqual(ruleset.tables, [])
        self.assertEqual(ruleset.warnings, [])

    def test_example_explain_accepts_management_ssh(self):
        ruleset = parse_ruleset((EXAMPLES / "host.nft").read_text(encoding="utf-8"))
        flow = Flow(
            proto="tcp",
            src="203.0.113.10",
            dst="198.51.100.5",
            sport=41234,
            dport=22,
            iif="eth0",
        )
        report = explain(ruleset, flow, "input")
        self.assertEqual(report["verdict"], "accept")
        self.assertEqual(report["decided_by"]["kind"], "rule")
        self.assertEqual(report["decided_by"]["chain"], "input")
        self.assertEqual(report["decided_by"]["rule"], 3)
        self.assertEqual(
            [entry["result"] for entry in report["trace"]], ["no match", "no match", "match"]
        )

    def test_example_explain_drops_unmatched_port(self):
        ruleset = parse_ruleset((EXAMPLES / "host.nft").read_text(encoding="utf-8"))
        flow = Flow(
            proto="tcp",
            src="198.51.100.7",
            dst="198.51.100.5",
            sport=40000,
            dport=23,
            iif="eth0",
        )
        report = explain(ruleset, flow, "input")
        self.assertEqual(report["verdict"], "drop")
        self.assertEqual(report["decided_by"]["kind"], "rule")
        self.assertEqual(report["decided_by"]["rule"], 8)
        self.assertEqual(report["decided_by"]["text"], 'counter comment "fall through" drop')
        self.assertEqual(report["trace"][6]["result"], "unknown")
        self.assertEqual(len(report["trace"]), 8)

    def test_example_shadow_flags_duplicate_ssh_rule(self):
        ruleset = parse_ruleset((EXAMPLES / "host.nft").read_text(encoding="utf-8"))
        report = analyze_ruleset(ruleset)
        self.assertEqual(
            [(f["code"], f["chain"], f["rule"], f["shadowed_by"]) for f in report["findings"]],
            [("shadowed", "input", 4, 3)],
        )
        self.assertEqual(report["summary"], {"total": 1, "shadowed": 1, "duplicate": 0})

    def test_example_files_match_fresh_generator_run(self):
        with tempfile.TemporaryDirectory(prefix="fwparse-demo-test-") as tmp:
            proc = self.run_tool("tools/make_demo.py", "--out", tmp)
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            self.assertIn("wrote", proc.stdout)
            generated_dir = Path(tmp)
            names = sorted(path.name for path in generated_dir.iterdir())
            self.assertEqual(names, EXPECTED_FILES)
            for name in EXPECTED_FILES:
                self.assertEqual(
                    (generated_dir / name).read_bytes(), (EXAMPLES / name).read_bytes(), name
                )


class DocumentationTests(unittest.TestCase):
    def run_tool(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, *args],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )

    def test_check_readme_script_matches_current_output(self):
        proc = self.run_tool("scripts/check_readme.py")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, "4 of 4 documented command blocks match real output\n")

    def test_readme_documents_commands_sections_and_codes(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        for phrase in (
            "# fwparse",
            "## What it does",
            "## Quick start",
            "## Install",
            "## Supported nftables subset",
            "## Commands",
            "## JSON output",
            "## Exit codes and errors",
            "## Security note",
            "## Development",
            "## Limitations",
            "## License",
            "fwparse summary",
            "fwparse explain",
            "fwparse shadow",
            "--proto",
            "--src",
            "--dst",
            "--sport",
            "--dport",
            "--iif",
            "--oif",
            "--ct-state",
            "--icmp-type",
            "--hook",
            "--json",
            "0.1.0",
            "Python 3.9",
            "MIT",
        ):
            self.assertIn(phrase, text, phrase)
        self.assertNotIn("@" + "@", text)
        self.assertNotIn("TO" + "DO", text)

    def test_readme_documents_matching_semantics_and_limits(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        for phrase in (
            "unknown-statement",
            "no-filter-chain",
            "unknown-jump-target",
            "jump-loop",
            "shadowed",
            "duplicate",
            "shadowed_by",
            "duplicate_of",
            "implicit-policy",
            "policy",
            "jump",
            "goto",
            "return",
            "accept",
            "drop",
            "reject",
            "iifname",
            "oifname",
            "ct state",
            "ip saddr",
            "ip daddr",
            "tcp dport",
            "udp sport",
            "icmp type",
            "meta l4proto",
            "ip protocol",
            "@named_set",
            "IPv4",
            "subset",
            "never matched",
            "priority order",
            "Exits 0",
            "Exits 1",
            "Exit codes",
        ):
            self.assertIn(phrase, text, phrase)

    def test_readme_console_blocks_are_only_the_checked_ones(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        blocks = text.split("```console\n")[1:]
        self.assertEqual(len(blocks), 4)
        commands = [block.splitlines()[0] for block in blocks]
        self.assertEqual(
            commands,
            [
                "$ fwparse summary examples/host.nft",
                "$ fwparse explain examples/host.nft --proto tcp --src 203.0.113.10 "
                "--sport 41234 --dst 198.51.100.5 --dport 22 --iif eth0",
                "$ fwparse explain examples/host.nft --proto tcp --src 198.51.100.7 "
                "--sport 40000 --dst 198.51.100.5 --dport 23 --iif eth0",
                "$ fwparse shadow examples/host.nft",
            ],
        )

    def test_changelog_is_current(self):
        text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("# Changelog\n\n## 0.1.0\n\nFirst release.\n"))
        for phrase in (
            "summary",
            "explain",
            "shadow",
            "jump",
            "return",
            "unknown-statement",
            "Python 3.9",
            "README drift check",
            "make_demo.py --check",
        ):
            self.assertIn(phrase, text, phrase)
        self.assertEqual(
            text.rstrip("\n").splitlines()[-1],
            "- {} unit tests; MIT licensed.".format(EXPECTED_UNIT_TESTS),
        )

    def test_ci_workflow_shape(self):
        text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for phrase in (
            'python-version: ["3.9", "3.11", "3.13", "3.14"]',
            "actions/checkout@v7",
            "actions/setup-python@v7",
            "python -m pip install -e .",
            "python -m unittest discover -s tests -t . -v",
            "fwparse --version",
            "fwparse summary examples/host.nft",
            "fwparse explain examples/host.nft",
            "fwparse shadow examples/host.nft",
            "test $? -eq 1",
            "test $? -eq 2",
            'python-version: "3.12"',
            "python tools/make_demo.py --check",
            "python scripts/check_readme.py",
            "ruff==0.17.7",
            "ruff check .",
            "ruff format --check .",
        ):
            self.assertIn(phrase, text, phrase)


class PackagingTests(unittest.TestCase):
    def pyproject(self) -> str:
        return (ROOT / "pyproject.toml").read_text(encoding="utf-8")

    def test_readme_is_shipped_as_project_readme(self):
        pyproject = self.pyproject()
        self.assertIn('readme = "README.md"', pyproject)
        self.assertIn('fwparse = "fwparse.cli:main"', pyproject)
        self.assertIn('license-files = ["LICENSE"]', pyproject)
        manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        self.assertIn("recursive-include examples *", manifest)

    def test_pyproject_metadata(self):
        pyproject = self.pyproject()
        for phrase in (
            'name = "fwparse"',
            'version = "0.1.0"',
            'requires-python = ">=3.9"',
            'license = "MIT"',
            "David Pluhařík",
            "https://github.com/davidpluharik-wq/fwparse",
            "line-length = 100",
            'target-version = "py39"',
            'select = ["E", "F", "I", "B"]',
            'ignore = ["E501"]',
            'known-first-party = ["fwparse"]',
            'fwparse = ["py.typed"]',
            'packages = ["fwparse"]',
            "nftables",
            "firewall",
            "packet-filter",
        ):
            self.assertIn(phrase, pyproject, phrase)

    def test_license_text(self):
        text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertEqual(text, MIT_TEXT)

    def test_publish_script_metadata_and_executable(self):
        path = ROOT / "publish.sh"
        self.assertTrue(path.is_file())
        self.assertTrue(path.stat().st_mode & 0o111)
        text = path.read_text(encoding="utf-8")
        for phrase in (
            'REPO="davidpluharik-wq/fwparse"',
            'TAG="v0.1.0"',
            "fwparse 0.1.0",
            "Offline nftables ruleset explainer",
            '"nftables"',
            '"firewall"',
            '"networking"',
            '"security"',
            '"static-analysis"',
            '"linux"',
            '"cli"',
            '"packet-filter"',
            "{} unit tests".format(EXPECTED_UNIT_TESTS),
            "MIT licensed",
            "badge.svg?branch=main",
            "https://github.com/davidpluharik-wq/fwparse/actions/workflows/ci.yml",
        ):
            self.assertIn(phrase, text, phrase)
        proc = subprocess.run(
            ["bash", "-n", str(path)], capture_output=True, text=True, check=False
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_version_matches_everywhere(self):
        self.assertEqual(__version__, "0.1.0")
        init_text = (ROOT / "fwparse" / "__init__.py").read_text(encoding="utf-8")
        self.assertIn('__version__ = "0.1.0"', init_text)
        self.assertIn('version = "0.1.0"', self.pyproject())
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("## 0.1.0", changelog)
        publish = (ROOT / "publish.sh").read_text(encoding="utf-8")
        self.assertIn('TAG="v0.1.0"', publish)

    def test_expected_unit_tests_matches_suite(self):
        loader = unittest.TestLoader()
        suite = loader.discover(str(ROOT / "tests"), top_level_dir=str(ROOT))
        self.assertEqual(suite.countTestCases(), EXPECTED_UNIT_TESTS)
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("{} unit tests; MIT licensed.".format(EXPECTED_UNIT_TESTS), changelog)
        publish = (ROOT / "publish.sh").read_text(encoding="utf-8")
        self.assertIn("{} unit tests".format(EXPECTED_UNIT_TESTS), publish)

    def test_package_typing_marker_and_entries(self):
        self.assertTrue((ROOT / "fwparse" / "py.typed").is_file())
        for name in (
            "__init__.py",
            "__main__.py",
            "cli.py",
            "errors.py",
            "explain.py",
            "model.py",
            "parser.py",
            "render.py",
            "shadow.py",
        ):
            self.assertTrue((ROOT / "fwparse" / name).is_file(), name)

    def test_gitignore_keeps_examples_and_ignores_caches(self):
        text = (ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("__pycache__/", text)
        self.assertIn(".ruff_cache/", text)
        self.assertIn("*.egg-info/", text)
        self.assertNotIn("examples", text)
        self.assertNotIn("*.nft", text)

    def test_no_placeholder_markers_in_project_files(self):
        for path in sorted(ROOT.rglob("*")):
            if not path.is_file():
                continue
            if ".git" in path.parts or "__pycache__" in path.parts:
                continue
            if path.suffix not in (".py", ".md", ".toml", ".yml", ".sh", ".nft", ".in"):
                continue
            text = path.read_text(encoding="utf-8")
            for marker in ("TO" + "DO", "FIX" + "ME", "@" + "@"):
                self.assertNotIn(marker, text, "{}: {}".format(path, marker))

    def test_icmp_names_used_in_examples_exist(self):
        self.assertEqual(ICMP_TYPES["echo-request"], 8)
        self.assertEqual(ICMP_TYPES["echo-reply"], 0)


if __name__ == "__main__":
    unittest.main()
