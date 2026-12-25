# Releasing Hornwork

Hornwork is a monorepo of five PyPI packages that release together from one git tag:

| Order | PyPI name | Directory | Installs command |
|---|---|---|---|
| 1 | `hornwork-core` | `packages/hornwork-core` | — (shared library) |
| 2 | `bartizan` | `packages/bartizan` | `bartizan` |
| 2 | `keepward` | `packages/keepward` | `keepward` |
| 2 | `muniment` | `packages/muniment` | `muniment` |
| 2 | `hornwork` | `packages/hornwork` | `hornwork` (pulls in all of the above) |

Pushing a `vX.Y.Z` tag runs `.github/workflows/release.yml`. It checks that the tag matches
every package version, builds a wheel and sdist for each package, runs `twine check`, and
publishes `hornwork-core` **first**. The other four publish only after it succeeds. Publishing
uses **Trusted Publishing (OIDC)**, so no API token is stored anywhere. Artifacts are signed with
Sigstore after upload, and PyPI attaches its own attestations.

---

## A. One-time setup (before the first release)

### A1. PyPI account
1. Create an account at <https://pypi.org/account/register/> and verify the email.
2. Turn on **two-factor authentication** (required to publish).

### A2. Register a pending publisher for each of the 5 names
PyPI → your account → **Publishing** → *Add a new pending publisher* → **GitHub**. Repeat five
times, once per PyPI project name: `hornwork-core`, `bartizan`, `keepward`, `muniment`,
`hornwork`.

| Field | Value |
|---|---|
| PyPI Project Name | (one of the five names) |
| Owner | `mk12002` |
| Repository name | `Hornwork` |
| Workflow name | `release.yml` |
| Environment name | `pypi-` + the project name, e.g. `pypi-hornwork-core`, `pypi-bartizan` |

> Each package gets its **own** environment name. PyPI allows only one pending publisher per
> repo + workflow + environment, so reusing `pypi` for all five fails with *"A pending trusted
> publisher matching this configuration has already been registered for a different project
> name"*. `release.yml` uses `pypi-<package>` for each publish job to match.

> **PyPI allows at most 3 pending publishers per account.** For the very first release, register
> `hornwork-core`, `bartizan` and `keepward`, push the tag, and let `muniment` / `hornwork` fail
> at the publish step. Once the first three are uploaded their slots free up: register the last
> two, then click **Re-run failed jobs** on the same Release run. Later releases need none of
> this, because every project then has an active publisher.

> A pending publisher does **not** reserve the name. Someone else can still take it until the
> first successful upload, so do the first release soon after this step.

### A3. GitHub environments
Repository → **Settings → Environments → New environment**, five times: `pypi-hornwork-core`,
`pypi-bartizan`, `pypi-keepward`, `pypi-muniment`, `pypi-hornwork`. (GitHub would create them
automatically on the first run, but without protection.) For each, under **Deployment branches
and tags** allow only tags matching `v*`, and optionally add yourself under **Required
reviewers** so every release waits for your *Approve*.

### A4. (Recommended) Rehearse on TestPyPI
TestPyPI is a separate sandbox index. Rehearsing there catches rendering and metadata problems
without burning real version numbers (PyPI never lets you re-upload a version, even after
deleting it).

1. Create an account at <https://test.pypi.org> and an **API token** (Account settings → API
   tokens, scope: entire account).
2. Build and upload from your machine:
   ```bash
   python -m pip install --upgrade build "twine==7.0.0"
   rm -rf dist
   for p in hornwork-core bartizan keepward muniment hornwork; do
     python -m build packages/$p --outdir dist
   done
   twine check dist/*
   twine upload --repository testpypi dist/*      # user: __token__   password: the token
   ```
3. Install from it in a brand-new virtualenv. Dependencies like `typer` come from real PyPI:
   ```bash
   python -m venv /tmp/rehearse && . /tmp/rehearse/bin/activate   # Scripts\activate on Windows
   pip install --index-url https://test.pypi.org/simple/ \
               --extra-index-url https://pypi.org/simple/ hornwork==X.Y.Z
   hornwork version && hornwork scan
   ```
4. Open each project page on test.pypi.org and check that the README renders, with images.

---

## B. Every release

### B1. Prepare the version
Versions move in lockstep. `packages/hornwork/tests/test_versions.py` fails if any of these
disagree:

- `version = "X.Y.Z"` in all five `packages/*/pyproject.toml`
- `version` and the `hornwork==X.Y.Z` pin in the root `pyproject.toml` (pre-commit uses it)
- the `@vX.Y.Z` Action examples in the README and `docs/`
- `__version__ = "X.Y.Z"` in all five `packages/*/src/*/__init__.py`
- `version:` and `date-released:` in `CITATION.cff`
- a `## [X.Y.Z] — YYYY-MM-DD` section in `CHANGELOG.md`, with an empty `## [Unreleased]` above it

### B2. Verify
```bash
python check.py                 # ruff + mypy + pytest, all five packages — must say "all green"
python scripts/prove.py         # optional but recommended: 18 live proofs (needs network)
python scripts/prove.py --png   # refresh the PNG screenshots used by the README/blog
```

### B3. Commit, push, wait for CI
```bash
git add -A
git commit -m "Release vX.Y.Z"
git push origin main
```
Wait for the **CI** workflow on `main` to go green before tagging.

### B4. Tag; this triggers the release
```bash
git tag -a vX.Y.Z -m "Hornwork vX.Y.Z"
git push origin vX.Y.Z
```
Watch **Actions → Release**. Expected order: `core` (version check → build → publish
`hornwork-core` → sign), then the four `tools` jobs in parallel, plus `self-bom`, and last the GitHub release. If you
configured required reviewers, approve the `pypi-*` environments when prompted.

### B5. Verify the release
```bash
python -m venv /tmp/verify && . /tmp/verify/bin/activate
pip install hornwork==X.Y.Z
hornwork version        # hornwork X.Y.Z (bartizan X.Y.Z, keepward X.Y.Z, muniment X.Y.Z)
hornwork scan
```
Then check:
- <https://pypi.org/project/hornwork/> and the other four project pages render properly.
- **GitHub Release:** the workflow created it from the CHANGELOG section, with the packages, the
  Sigstore bundles and the AI-BOM attached. Zenodo archives it.
- The GitHub Action references `mk12002/Hornwork@vX.Y.Z` and
  `mk12002/Hornwork/packages/bartizan@vX.Y.Z` now resolve.
- pre-commit `rev: vX.Y.Z` now works: the repo root depends on `hornwork==X.Y.Z`.

---

## C. When something goes wrong

| Symptom | Cause / fix |
|---|---|
| `invalid-publisher` / `Trusted publishing exchange failure` | A pending-publisher field doesn't match exactly (owner, repo, `release.yml`, `pypi-<package>`). Fix it on PyPI and re-run the failed job. |
| `tag vX.Y.Z does not match: …` | A package version wasn't bumped. Fix, commit, delete and re-push the tag (`git tag -d vX.Y.Z && git push origin :refs/tags/vX.Y.Z`). Nothing was published. |
| `File already exists` | That version is already on PyPI. Versions can't be reused, even after deletion: bump to the next patch version. |
| `twine check` fails on metadata | Use the pinned `twine==7.0.0` or newer. Older twine rejects Metadata-Version 2.5, which current hatchling emits. |
| `core` published, a tool failed | Re-run only the failed job (*Re-run failed jobs*). Don't re-tag. |
| A bad release is out | **Yank** it on PyPI (project → *Manage* → *Releases* → *Yank*). Yanked versions stay installable only by exact pin. Then fix forward with a patch release. |
| Name taken before the first upload | Pick another name, update `DISTRIBUTIONS` in `packages/hornwork/tests/test_versions.py`, and update the docs. |

---

## D. Versioning

Semantic Versioning. While in 0.x, new detectors and rules are minor bumps; a breaking CLI change
or a renamed command, package, or environment variable gets a minor bump plus an **Upgrading**
note in the CHANGELOG. Patch releases are for fixes only.
