# gh-secrets-audit

A GitHub CLI extension that finds GitHub Actions secrets and variables that are **missing** (your workflows use them but they aren't defined) or **unused** (defined, but nothing uses them anymore).

A missing secret quietly becomes an empty string, and a deploy fails in a confusing way. An unused secret is a credential that no longer needs to exist. One command shows both.

```
$ gh secrets-audit
Missing: used in workflows but not defined
  NPM_TOKEN      secret    release.yml:41
  SENTRY_DSN     secret    deploy.yml:23, deploy.yml:57

Unused: defined but not referenced by any workflow
  OLD_HEROKU_KEY secret    2022-04-11  repo
  STAGING_URL    variable  2025-08-30  environment: staging

2 missing, 2 unused, 7 in use and defined.
```

## Install

Requires the [GitHub CLI](https://cli.github.com) and Python 3.9 or newer.

```bash
gh extension install nicoleyangcoding/gh-secrets-audit
```

## Use

```bash
cd your-repo
gh secrets-audit                    # audit the repo you're in
gh secrets-audit -R owner/repo      # audit any repo you administer
gh secrets-audit --org acme         # audit every repo in an organization
gh secrets-audit --json             # machine-readable
gh secrets-audit --markdown         # tables to paste into an issue or PR
gh secrets-audit --fail-on-unused   # exit 1 on unused names too
```

Exit status is `1` when something is missing, in the wrong environment or wrong in an action (or unused, with `--fail-on-unused`), `0` when everything checks out, and `2` when the audit couldn't run.

### A whole organization

`--org` prints one line for each repository with something to look at, most problems first:

```
$ gh secrets-audit --org acme
Repository  Missing  Wrong environment  Actions  Unused
acme/api          2                  0        0       1
acme/web          0                  1        0       4

14 repositories audited, 2 with something to look at. 5 without workflows.
For the details of one: gh secrets-audit -R acme/api
```

Archived repositories are left out. Repositories you don't administer are listed at the end with the reason. `--json` includes the full report for every repository.

## As a GitHub Action

Run the audit on a schedule and read the report in the job summary. The job fails when something is missing, so GitHub emails you about it.

```yaml
name: Secrets audit
on:
  schedule:
    - cron: "0 9 1 * *"   # monthly
  workflow_dispatch:

permissions: {}

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: nicoleyangcoding/gh-secrets-audit@v0
        with:
          token: ${{ secrets.SECRETS_AUDIT_TOKEN }}
```

`GITHUB_TOKEN` can't list secret names, so the Action needs its own token. A [fine-grained personal access token](https://github.com/settings/personal-access-tokens/new) with read-only access to **Secrets**, **Variables**, **Environments**, **Dependabot secrets** and **Contents** on the repositories you audit is enough. Save it as a repository secret.

| Input | Default | |
| --- | --- | --- |
| `token` | required | Token that can list secrets and variables |
| `repository` | the current one | Repository to audit, as `owner/repo` |
| `org` | | Audit every repository in this organization instead |
| `fail-on-unused` | `false` | Fail on unused names too |

The `report` output is the path to the Markdown report, if you want to post it to an issue as well. The Action runs on Linux and macOS runners.

## What it checks

It reads every file in `.github/workflows/`: from your local clone when you're in one, or from GitHub with `-R` or `--remote`. It collects each `secrets.NAME`, `secrets['NAME']` and `vars.NAME`, then compares those names with what's defined:

| Defined in | Counts toward "missing" | Reported as "unused" |
| --- | --- | --- |
| Repository secrets and variables | yes | yes |
| Environment secrets and variables | yes | yes |
| Organization secrets and variables shared with the repo | yes | no (other repos may use them) |
| Dependabot secrets | yes | yes |

It also understands that:

- `secrets.GITHUB_TOKEN` is built in.
- In a reusable workflow, secrets declared under `on: workflow_call: secrets:` are passed in by the caller and aren't repository secrets.
- Names are case-insensitive, as they are on GitHub.
- Commented-out lines don't count.

It also flags names that are defined **only** as environment secrets or variables but used by a job that doesn't set that `environment:`. GitHub only gives environment values to jobs that declare the environment, so those read as empty at run time. Jobs whose environment is an expression, like `${{ matrix.target }}`, are skipped.

It checks the repository's own actions too: every `action.yml` or `action.yaml` outside `node_modules`. Actions can't read the `secrets` context, so a `secrets.NAME` there is always empty; take it as an input instead. An input whose name looks like a credential (`api-key`, `npm_token`, `password` and so on) with a hard-coded `default:` is flagged as well, since that value is committed to the repo. Defaults that are expressions, like `${{ github.token }}`, are fine.

Unused names are listed oldest first, with the date each was last updated. A secret nobody has touched in years is usually the safest one to delete.

## Privacy and permissions

- Read-only. It never creates, changes or deletes anything.
- GitHub's API only returns secret **names**. Values are never available to this tool or anyone else.
- Listing secret names requires admin access to the repository. If you don't have it, the tool says so instead of guessing.

## Limitations

A secret that is only used by something outside workflows, like Codespaces or a third-party integration, will show as unused. Check before deleting anything.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [roadmap](ROADMAP.md).

## License

[MIT](LICENSE)
