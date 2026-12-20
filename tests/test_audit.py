from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "gh-secrets-audit"
loader = importlib.machinery.SourceFileLoader("gh_secrets_audit", str(SCRIPT))
spec = importlib.util.spec_from_loader("gh_secrets_audit", loader)
audit_mod = importlib.util.module_from_spec(spec)
sys.modules["gh_secrets_audit"] = audit_mod  # dataclasses look the module up while loading
loader.exec_module(audit_mod)

DEPLOY = """name: Deploy
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    environment: production
    steps:
      # - run: echo ${{ secrets.COMMENTED_OUT }}
      - run: ./deploy.sh
        env:
          TOKEN: ${{ secrets.DEPLOY_TOKEN }}
          URL: ${{ vars.SITE_URL }}
          GH: ${{ secrets.GITHUB_TOKEN }}
          KEY: ${{ secrets['signing_key'] }}
          ALSO: ${{ secrets . SPACED }}
"""

REUSABLE = """on:
  workflow_call:
    inputs:
      env:
        type: string
    secrets:
      NPM_TOKEN:
        required: true
      registry-password:
        required: false
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - run: npm publish
        env:
          NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}
          PASS: ${{ secrets.REGISTRY-PASSWORD }}
          SENTRY: ${{ secrets.SENTRY_DSN }}
"""


def test_scan_finds_references_and_skips_builtins_and_comments():
    refs = audit_mod.scan_workflow(DEPLOY, "deploy.yml")
    found = {(r.kind, r.name) for r in refs}
    assert found == {
        ("secret", "DEPLOY_TOKEN"),
        ("variable", "SITE_URL"),
        ("secret", "SIGNING_KEY"),
        ("secret", "SPACED"),
    }
    assert next(r for r in refs if r.name == "DEPLOY_TOKEN").line == 11


def test_reusable_workflow_inputs_are_not_repo_secrets():
    assert audit_mod._workflow_call_secrets(REUSABLE.splitlines()) == {"NPM_TOKEN", "REGISTRY-PASSWORD"}
    refs = audit_mod.scan_workflow(REUSABLE, "publish.yml")
    assert [r.name for r in refs] == ["SENTRY_DSN"]


def defined(**sources):
    d = audit_mod.Defined()
    for source, names in sources.items():
        for kind_name in names:
            kind, name = kind_name.split(":")
            d.add(kind, name, source.replace("_", ": ") if source.startswith("environment") else source)
    return d


def test_audit_missing_unused_and_org_rules():
    refs = audit_mod.scan_workflow(DEPLOY, "deploy.yml")
    result = audit_mod.audit(
        refs,
        defined(
            repo=["secret:deploy_token", "secret:OLD_TOKEN", "variable:SITE_URL"],
            organization=["secret:SIGNING_KEY", "secret:ORG_ONLY"],
            environment_production=["secret:SPACED", "variable:UNUSED_VAR"],
        ),
    )
    assert list(result.missing) == []
    assert set(result.unused) == {("secret", "OLD_TOKEN"), ("variable", "UNUSED_VAR")}
    assert result.unused[("variable", "UNUSED_VAR")] == {"environment: production"}
    assert result.used == 4


def test_audit_reports_missing_with_locations():
    refs = audit_mod.scan_workflow(DEPLOY, "deploy.yml") + audit_mod.scan_workflow(DEPLOY, "again.yml")
    result = audit_mod.audit(refs, defined(repo=["variable:SITE_URL"]))
    assert ("secret", "DEPLOY_TOKEN") in result.missing
    text = audit_mod.render(result, "o/r")
    assert "Missing: used in workflows but not defined" in text
    assert "deploy.yml:11" in text and "again.yml:11" in text


class FakeGitHub:
    """Stands in for the gh CLI. Paths map to names or (name, updated_at); None means HTTP 403."""

    def __init__(self, repo, data=None, workflows=None, actions=None):
        self.repo = repo
        self.data = data or {}
        self.workflows = workflows or {}
        self.actions = actions or {}

    def names(self, path, key):
        found = self.data.get(path.split(f"{self.repo}/", 1)[1], [])
        if found is None:
            return None
        return [entry if isinstance(entry, tuple) else (entry, "") for entry in found]

    def environments(self):
        return self.data.get("environments", [])

    def remote_workflows(self):
        return self.workflows

    def remote_actions(self):
        return self.actions


def run_main(capsys, data, workflows, *extra, actions=None):
    def factory(repo):
        return FakeGitHub(repo, data, workflows, actions)

    code = audit_mod.main(["-R", "o/r", *extra], api_factory=factory)
    return code, capsys.readouterr()


def test_main_exit_codes_and_json(capsys):
    workflows = {"deploy.yml": DEPLOY}
    data = {
        "actions/secrets": ["DEPLOY_TOKEN", "SIGNING_KEY", "SPACED", "STALE"],
        "actions/variables": ["SITE_URL"],
        "environments": ["production"],
        "environments/production/secrets": [],
        "environments/production/variables": [],
    }
    code, out = run_main(capsys, data, workflows)
    assert code == 0 and "STALE" in out.out
    code, out = run_main(capsys, data, workflows, "--fail-on-unused")
    assert code == 1
    data["actions/secrets"] = ["SIGNING_KEY"]
    code, out = run_main(capsys, data, workflows, "--json")
    report = json.loads(out.out)
    assert code == 1
    assert {m["name"] for m in report["missing"]} == {"DEPLOY_TOKEN", "SPACED"}


def test_unreadable_sources_are_reported(capsys):
    data = {
        "actions/secrets": ["DEPLOY_TOKEN"],
        "actions/variables": ["SITE_URL"],
        "dependabot/secrets": None,
    }
    code, out = run_main(capsys, data, {"deploy.yml": DEPLOY})
    assert "Couldn't read: dependabot secrets" in out.out


def test_no_access_is_an_error_not_all_good(capsys):
    data = {"actions/secrets": None, "actions/variables": None}
    code, out = run_main(capsys, data, {"deploy.yml": DEPLOY})
    assert code == 2 and "needs admin access" in out.err and "All good" not in out.out


def test_no_workflows(capsys):
    code, out = run_main(capsys, {}, {})
    assert code == 0 and "No workflow files found" in out.out


def test_local_workflows(tmp_path):
    folder = tmp_path / ".github" / "workflows"
    folder.mkdir(parents=True)
    (folder / "a.yml").write_text("x")
    (folder / "b.yaml").write_text("y")
    (folder / "notes.md").write_text("z")
    assert set(audit_mod.local_workflows(tmp_path)) == {"a.yml", "b.yaml"}


def test_script_runs_as_executable():
    result = subprocess.run([str(SCRIPT), "--version"], capture_output=True, text=True, check=False)
    assert result.stdout.strip() == f"gh-secrets-audit {audit_mod.__version__}"


@pytest.mark.parametrize("line", ["${{ secrets.FOO }}", "${{ secrets['FOO'] }}", '${{ secrets["foo"] }}'])
def test_reference_styles(line):
    (ref,) = audit_mod.scan_workflow(f"run: echo {line}", "w.yml")
    assert ref.name == "FOO"


def test_markdown_output(capsys):
    data = {
        "actions/secrets": ["SIGNING_KEY", "STALE"],
        "actions/variables": ["SITE_URL"],
        "environments": ["prod|eu"],
        "environments/prod|eu/secrets": ["OLD"],
        "environments/prod|eu/variables": [],
    }
    code, out = run_main(capsys, data, {"deploy.yml": DEPLOY}, "--markdown")
    assert code == 1
    lines = out.out.splitlines()
    assert lines[0] == "### Secrets audit: o/r"
    assert "| `DEPLOY_TOKEN` | secret | deploy.yml:11 |" in lines
    assert "| `STALE` | secret | - | repo |" in lines
    assert "| `OLD` | secret | - | environment: prod\\|eu |" in lines
    assert lines[-1] == "2 missing, 2 unused, 2 in use and defined."


def test_markdown_all_good(capsys):
    data = {
        "actions/secrets": ["DEPLOY_TOKEN", "SIGNING_KEY", "SPACED"],
        "actions/variables": ["SITE_URL"],
    }
    code, out = run_main(capsys, data, {"deploy.yml": DEPLOY}, "--markdown")
    assert code == 0 and "All good" in out.out and "|" not in out.out


def test_json_and_markdown_are_exclusive(capsys):
    with pytest.raises(SystemExit):
        audit_mod.main(["-R", "o/r", "--json", "--markdown"], api_factory=FakeGitHub)


def test_unused_are_oldest_first_with_dates(capsys):
    data = {
        "actions/secrets": [
            "DEPLOY_TOKEN",
            "SIGNING_KEY",
            "SPACED",
            ("RECENT", "2026-09-01T12:00:00Z"),
            "UNDATED",
            ("ANCIENT", "2021-02-03T04:05:06Z"),
        ],
        "actions/variables": ["SITE_URL", ("OLD_URL", "2023-05-06T00:00:00Z")],
        "environments": ["staging"],
        "environments/staging/secrets": [("RECENT", "2026-10-15T00:00:00Z")],
        "environments/staging/variables": [],
    }
    code, out = run_main(capsys, data, {"deploy.yml": DEPLOY})
    unused = out.out.split("Unused: defined but not referenced by any workflow\n")[1].split("\n\n")[0]
    rows = [line.split() for line in unused.splitlines()]
    assert [(r[0], r[2]) for r in rows] == [
        ("ANCIENT", "2021-02-03"),
        ("OLD_URL", "2023-05-06"),
        ("RECENT", "2026-10-15"),
        ("UNDATED", "-"),
    ]

    code, out = run_main(capsys, data, {"deploy.yml": DEPLOY}, "--json")
    report = json.loads(out.out)
    assert [(u["name"], u["updated_at"]) for u in report["unused"]] == [
        ("ANCIENT", "2021-02-03T04:05:06Z"),
        ("OLD_URL", "2023-05-06T00:00:00Z"),
        ("RECENT", "2026-10-15T00:00:00Z"),
        ("UNDATED", None),
    ]

    code, out = run_main(capsys, data, {"deploy.yml": DEPLOY}, "--markdown")
    assert "| `ANCIENT` | secret | 2021-02-03 | repo |" in out.out.splitlines()


def test_github_names_parses_name_and_date(monkeypatch):
    api = audit_mod.GitHub("o/r")
    monkeypatch.setattr(api, "_api", lambda path, jq: ["A\t2024-01-02T00:00:00Z", "B\t"])
    assert api.names("repos/o/r/actions/secrets", "secrets") == [("A", "2024-01-02T00:00:00Z"), ("B", "")]
    monkeypatch.setattr(api, "_api", lambda path, jq: None)
    assert api.names("repos/o/r/actions/secrets", "secrets") is None


ENVIRONMENTS = """on: push
env:
  TOP: ${{ secrets.PROD_KEY }}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: make
        env:
          KEY: ${{ secrets.PROD_KEY }}
  deploy:
    runs-on: ubuntu-latest
    environment: 'Production'  # case doesn't matter
    steps:
      - run: ./deploy.sh
        env:
          KEY: ${{ secrets.PROD_KEY }}
  stage:
    runs-on: ubuntu-latest
    environment:
      name: staging
      url: https://staging.example.com
    steps:
      - run: echo ${{ vars.PROD_URL }} ${{ secrets.PROD_KEY }}
  preview:
    environment: { name: preview, url: "https://example.com" }
    steps:
      - run: echo ${{ secrets.PROD_KEY }}
  matrix:
    environment: ${{ matrix.target }}
    steps:
      - run: echo ${{ secrets.PROD_KEY }}
"""


def test_job_environments():
    lines = ENVIRONMENTS.splitlines()
    envs = audit_mod._job_environments(lines)
    by_line = {line.strip(): env for line, env in zip(lines, envs)}
    assert by_line["TOP: ${{ secrets.PROD_KEY }}"] is None
    assert envs[9] == ""  # build sets no environment
    assert envs[16] == "Production"
    assert by_line["- run: echo ${{ vars.PROD_URL }} ${{ secrets.PROD_KEY }}"] == "staging"
    assert by_line['environment: { name: preview, url: "https://example.com" }'] == "preview"
    assert by_line["environment: ${{ matrix.target }}"] == "${{ matrix.target }}"


def test_job_environments_without_jobs():
    assert audit_mod._job_environments(["run: echo hi"]) == [None]


def test_wrong_environment_is_reported(capsys):
    data = {
        "actions/secrets": [],
        "actions/variables": [],
        "environments": ["production", "staging"],
        "environments/production/secrets": ["PROD_KEY"],
        "environments/production/variables": ["PROD_URL"],
        "environments/staging/secrets": [],
        "environments/staging/variables": [],
    }
    code, out = run_main(capsys, data, {"envs.yml": ENVIRONMENTS})
    assert code == 1
    assert "Wrong environment: defined only for an environment these jobs don't set" in out.out
    assert "envs.yml:10, envs.yml:24, envs.yml:28  (defined for production)" in out.out
    assert "envs.yml:24  (defined for production)" in out.out  # PROD_URL
    assert "envs.yml:3" not in out.out and "envs.yml:17" not in out.out and "envs.yml:32" not in out.out
    summary = "0 missing, 0 unused, 2 in the wrong environment, 2 in use and defined."
    assert out.out.splitlines()[-1] == summary

    code, out = run_main(capsys, data, {"envs.yml": ENVIRONMENTS}, "--json")
    report = json.loads(out.out)
    assert report["wrong_environment"][0] == {
        "kind": "secret",
        "name": "PROD_KEY",
        "references": ["envs.yml:10", "envs.yml:24", "envs.yml:28"],
        "defined_for": ["production"],
    }

    code, out = run_main(capsys, data, {"envs.yml": ENVIRONMENTS}, "--markdown")
    assert "| `PROD_URL` | variable | envs.yml:24 | production |" in out.out.splitlines()


def test_names_also_defined_for_the_repo_are_not_wrong_environment(capsys):
    data = {
        "actions/secrets": ["PROD_KEY"],
        "actions/variables": ["PROD_URL"],
        "environments": ["production"],
        "environments/production/secrets": ["PROD_KEY"],
        "environments/production/variables": [],
    }
    code, out = run_main(capsys, data, {"envs.yml": ENVIRONMENTS})
    assert code == 0 and "Wrong environment" not in out.out and "All good" in out.out


ACTION = """name: Publish
inputs:
  api-key:
    description: Registry key
    default: sk-live-1234  # left over from testing
  github-token:
    default: ${{ github.token }}
  token-type:
    default: bearer
  npm_token:
    required: true
    default: ""
runs:
  using: composite
  steps:
    # - run: echo ${{ secrets.OLD }}
    - run: ./publish.sh
      shell: bash
      env:
        KEY: ${{ secrets.REGISTRY_KEY }}
        TOKEN: ${{ inputs.npm_token }}
"""


def test_scan_action_flags_secrets_context_and_hard_coded_defaults():
    issues = audit_mod.scan_action(ACTION, "publish/action.yml")
    assert [(i.name, i.line, i.problem) for i in issues] == [
        ("api-key", 5, audit_mod.HARD_CODED),
        ("REGISTRY_KEY", 20, audit_mod.NO_SECRETS),
    ]


def test_scan_action_without_inputs():
    assert audit_mod.scan_action("runs:\n  using: node24\n  main: index.js\n", "action.yml") == []


def test_local_actions(tmp_path):
    (tmp_path / "action.yml").write_text("a")
    nested = tmp_path / ".github" / "actions" / "setup"
    nested.mkdir(parents=True)
    (nested / "action.yaml").write_text("b")
    vendored = tmp_path / "node_modules" / "dep"
    vendored.mkdir(parents=True)
    (vendored / "action.yml").write_text("c")
    assert audit_mod.local_actions(tmp_path) == {"action.yml": "a", ".github/actions/setup/action.yaml": "b"}


def test_action_problems_are_reported(capsys):
    data = {"actions/secrets": ["DEPLOY_TOKEN", "SIGNING_KEY", "SPACED"], "actions/variables": ["SITE_URL"]}
    actions = {"publish/action.yml": ACTION}
    code, out = run_main(capsys, data, {"deploy.yml": DEPLOY}, actions=actions)
    assert code == 1
    assert "Actions: problems in this repository's own action.yml files" in out.out
    assert "REGISTRY_KEY  publish/action.yml:20" in out.out
    assert "0 missing, 0 unused, 2 in actions, 4 in use and defined." in out.out
    code, out = run_main(capsys, data, {"deploy.yml": DEPLOY}, "--json", actions=actions)
    assert json.loads(out.out)["actions"][0] == {
        "name": "api-key",
        "reference": "publish/action.yml:5",
        "problem": audit_mod.HARD_CODED,
    }
    code, out = run_main(capsys, data, {"deploy.yml": DEPLOY}, "--markdown", actions=actions)
    assert "| `REGISTRY_KEY` | publish/action.yml:20 |" in out.out


def test_actions_alone_are_audited(capsys):
    code, out = run_main(
        capsys, {"actions/secrets": [], "actions/variables": []}, {}, actions={"action.yml": ACTION}
    )
    assert code == 1 and "No workflow files found" not in out.out


ORG = {
    "acme/api": (
        {"deploy.yml": DEPLOY},
        {"actions/secrets": ["SIGNING_KEY", "SPACED"], "actions/variables": ["SITE_URL", "OLD_URL"]},
    ),
    "acme/web": (
        {"deploy.yml": DEPLOY},
        {"actions/secrets": ["DEPLOY_TOKEN", "SIGNING_KEY", "SPACED"], "actions/variables": ["SITE_URL"]},
    ),
    "acme/jobs": (
        {"deploy.yml": DEPLOY},
        {
            "actions/secrets": ["DEPLOY_TOKEN", "SIGNING_KEY", "SPACED", "OLD_KEY"],
            "actions/variables": ["SITE_URL"],
            "dependabot/secrets": None,
        },
    ),
    "acme/docs": ({}, {}),
    "acme/vault": ({"deploy.yml": DEPLOY}, {"actions/secrets": None, "actions/variables": None}),
}


def run_org(capsys, repos, *extra):
    def factory(repo):
        workflows, data = (repos or {}).get(repo, ({}, {}))
        api = FakeGitHub(repo, data, workflows)
        api.org_repos = lambda org: None if repos is None else list(repos)
        return api

    code = audit_mod.main(["--org", "acme", *extra], api_factory=factory)
    return code, capsys.readouterr()


def test_org_summary_lists_the_worst_repositories_first(capsys):
    code, out = run_org(capsys, ORG)
    lines = out.out.splitlines()
    assert code == 1
    assert [line.split() for line in lines[1:3]] == [
        ["acme/api", "1", "0", "0", "1"],
        ["acme/jobs", "0", "0", "0", "1"],
    ]
    assert "3 repositories audited, 2 with something to look at. 1 without workflows." in lines
    assert "For the details of one: gh secrets-audit -R acme/api" in lines
    assert any(line.startswith("  acme/vault: can't list the secrets") for line in lines)
    assert "Some names couldn't be read, so counts may be off: acme/jobs" in lines


def test_org_json_and_markdown(capsys):
    code, out = run_org(capsys, ORG, "--json")
    report = json.loads(out.out)
    assert report["organization"] == "acme"
    assert set(report["repositories"]) == {"acme/api", "acme/jobs", "acme/web"}
    assert [m["name"] for m in report["repositories"]["acme/api"]["missing"]] == ["DEPLOY_TOKEN"]
    assert report["no_workflows"] == ["acme/docs"]
    assert list(report["skipped"]) == ["acme/vault"]

    code, out = run_org(capsys, ORG, "--markdown")
    assert "| acme/api | 1 | 0 | 0 | 1 |" in out.out.splitlines()
    assert "- acme/vault: can't list the secrets" in out.out


def test_org_exit_codes(capsys):
    assert run_org(capsys, {"acme/web": ORG["acme/web"]})[0] == 0
    unused_only = {"acme/jobs": ORG["acme/jobs"]}
    assert run_org(capsys, unused_only)[0] == 0
    assert run_org(capsys, unused_only, "--fail-on-unused")[0] == 1


def test_org_that_cannot_be_audited(capsys):
    code, out = run_org(capsys, None)
    assert code == 2 and "can't list the repositories of acme" in out.err
    code, out = run_org(capsys, {})
    assert code == 2 and "no repositories to audit" in out.err
    code, out = run_org(capsys, {"acme/vault": ORG["acme/vault"], "acme/docs": ORG["acme/docs"]})
    assert code == 2 and "couldn't audit any repository in acme" in out.err


def test_org_and_repo_are_exclusive(capsys):
    with pytest.raises(SystemExit):
        audit_mod.main(["--org", "acme", "-R", "acme/api"])


def gh_fails(monkeypatch, stderr):
    def run(args, **kwargs):
        return subprocess.CompletedProcess(args, 1, "", stderr)

    monkeypatch.setattr(audit_mod.subprocess, "run", run)


def test_rate_limit_is_not_mistaken_for_missing_access(monkeypatch, capsys):
    gh_fails(monkeypatch, "gh: API rate limit exceeded for user ID 1. (HTTP 403)")
    with pytest.raises(audit_mod.RateLimited):
        audit_mod.GitHub("o/r").environments()
    gh_fails(monkeypatch, "gh: Must have admin rights to Repository. (HTTP 403)")
    assert audit_mod.GitHub("o/r").environments() is None


def test_rate_limit_stops_an_org_audit(capsys):
    class Limited(FakeGitHub):
        def org_repos(self, org):
            return ["acme/api", "acme/web"]

        def remote_workflows(self):
            raise audit_mod.RateLimited("GitHub's API rate limit was reached. Try again later")

    code = audit_mod.main(["--org", "acme"], api_factory=Limited)
    out = capsys.readouterr()
    assert code == 2 and "rate limit" in out.err and out.out == ""


def test_empty_repository_has_no_actions(monkeypatch):
    gh_fails(monkeypatch, "gh: Git Repository is empty. (HTTP 409)")
    assert audit_mod.GitHub("o/r").remote_actions() == {}


# ---------------------------------------------------------------- the Action

ACTION_FILE = SCRIPT.parent / "action.yml"


def action_script() -> str:
    lines = ACTION_FILE.read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == "run: |") + 1
    indent = len(lines[start]) - len(lines[start].lstrip())
    body = []
    for line in lines[start:]:
        if line.strip() and len(line) - len(line.lstrip()) < indent:
            break
        body.append(line[indent:])
    return "\n".join(body) + "\n"


def test_own_action_passes_its_own_check():
    assert audit_mod.scan_action(ACTION_FILE.read_text(), "action.yml") == []


def test_action_passes_inputs_through_env_only():
    assert "${{" not in action_script()


def run_action(tmp_path, exit_code, **env):
    # Stand in for the real script: record the arguments, print a report, exit with the given status.
    fake = tmp_path / "action" / "gh-secrets-audit"
    fake.parent.mkdir()
    fake.write_text(f"import sys\nprint('**report** ' + ' '.join(sys.argv[1:]))\nsys.exit({exit_code})\n")
    shim = tmp_path / "bin" / "python3"
    shim.parent.mkdir()
    shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    shim.chmod(0o755)
    runner = tmp_path / "runner"
    runner.mkdir()
    summary = tmp_path / "summary.md"
    output = tmp_path / "output"
    full_env = {
        "PATH": f"{shim.parent}:/usr/bin:/bin",
        "GITHUB_ACTION_PATH": str(fake.parent),
        "RUNNER_TEMP": str(runner),
        "GITHUB_STEP_SUMMARY": str(summary),
        "GITHUB_OUTPUT": str(output),
        "AUDIT_REPOSITORY": "o/r",
        "AUDIT_ORG": "",
        "AUDIT_FAIL_ON_UNUSED": "false",
        **env,
    }
    result = subprocess.run(
        ["bash", "-e", "-c", action_script()], env=full_env, capture_output=True, text=True, check=False
    )
    return result, summary.read_text(), output.read_text()


@pytest.mark.skipif(sys.platform == "win32", reason="the Action runs its script with bash")
def test_action_audits_the_repository_and_writes_the_summary(tmp_path):
    result, summary, output = run_action(tmp_path, 0)
    assert result.returncode == 0
    assert summary == "**report** --markdown -R o/r\n"
    assert result.stdout == summary
    assert output == f"report={tmp_path / 'runner' / 'secrets-audit.md'}\n"


@pytest.mark.skipif(sys.platform == "win32", reason="the Action runs its script with bash")
def test_action_org_and_fail_on_unused_and_exit_status(tmp_path):
    result, summary, _ = run_action(tmp_path, 1, AUDIT_ORG="acme team", AUDIT_FAIL_ON_UNUSED="true")
    assert result.returncode == 1
    assert summary == "**report** --markdown --org acme team --fail-on-unused\n"
