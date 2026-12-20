# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [0.7.0] - 2026-12-20

### Added
- A GitHub Action (`nicoleyangcoding/gh-secrets-audit@v0`) for running the audit on a schedule. It writes the report to the job summary and fails the job when something is missing

## [0.6.0] - 2026-12-13

### Added
- `--org ORG` audits every repository in an organization and prints one line for each repository with something to look at. Works with `--json`, `--markdown` and `--fail-on-unused`

### Fixed
- Hitting GitHub's API rate limit is now an error, instead of looking like missing access
- Auditing an empty repository no longer fails

## [0.5.0] - 2026-12-07

### Added
- Check the repository's own actions (`action.yml`): flag `secrets.NAME`, which actions can't read, and hard-coded defaults on inputs that look like credentials. These count toward exit status 1

## [0.4.0] - 2026-11-23

### Added
- Warn when a secret or variable is defined only for an environment, but a job that uses it doesn't set that environment. These count toward exit status 1, like missing names

## [0.3.0] - 2026-11-18

### Added
- Unused secrets and variables show when they were last updated, oldest first, in every output format

## [0.2.0] - 2026-11-12

### Added
- `--markdown` prints the report as Markdown tables, ready to paste into an issue or pull request

## [0.1.0] - 2026-10-29

### Added
- Find secrets and variables used in workflows but not defined, and ones defined but never used
- Repository, environment, organization and Dependabot sources
- Reusable workflow (`workflow_call`) secret inputs handled correctly
- Local or remote workflow reading, table or JSON output, CI-friendly exit codes
