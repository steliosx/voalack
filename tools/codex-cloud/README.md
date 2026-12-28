# Voalack development in Codex Cloud

Use a clean checkout, CPython 3.12.14 and a writable parent directory. The tools
create an isolated development environment beside the checkout. They never install
the application into the persistent environment. The lightweight checks are for
engineering feedback. Formal CI and qualification remain governed by [the project
charter](../../docs/CHARTER.md) and [CI policy](../../docs/CI.md).

## Trust the revision before executing it

Installation scripts execute code with the task user's privileges. Have an
independent maintainer review the complete change, including the lockfile and
test helpers, at the exact commit. Record that approved commit and the object ID
of its tools directory outside the repository, for example in the owner's setup
record. On the trusted reviewed checkout obtain the two values with:

```sh
git --no-replace-objects rev-parse HEAD HEAD:tools/codex-cloud
```

Set the Cloud editor's non-secret variable `VOALACK_TOOLS_TREE` to the **second**
value. Never populate it automatically from a candidate branch. The tree ID
covers every tracked file and mode in this directory, including this guide.
A new merge commit needs its own review. The tools ID stays the same if only
files elsewhere changed.

Use only the approved checkout for setup. Before opening files as instructions
or running any repository script, validate the clean worktree against the two
independently recorded values. Set `APPROVED_COMMIT` in the setup shell to the
first value. Run this trusted preflight from the root, stopping on failure:

```bash
set -eu
export GIT_NO_LAZY_FETCH=1 GIT_NO_REPLACE_OBJECTS=1 GIT_OPTIONAL_LOCKS=0
test "$(git rev-parse HEAD)" = "${APPROVED_COMMIT:?missing approved revision}"
test "$(git rev-parse HEAD:tools/codex-cloud)" = "${VOALACK_TOOLS_TREE:?missing pin}"
state=$(git status --porcelain --untracked-files=all)
test -z "$state"
git diff --exit-code --no-ext-diff --no-textconv HEAD -- tools/codex-cloud
```

Keep this check outside the installer. A modified script can remove its own
checks. Do not trigger setup from pull requests, unreviewed branches or an
unverified automatic refresh. Disable untrusted automatic execution before
selecting the repository. If the editor cannot enforce this, perform the checks
manually in a clean setup conversation before allowing execution.

## Editor settings

Use a private environment named `codex-voalack` with only the HTTPS checkout of
`steliosx/voalack`. Limit Git to selected repositories. Leave unrestricted internet
and the package-manager preset off. Allow only `pypi.org` and
`files.pythonhosted.org` during initial acquisition. Disable SSH, HTTP previews,
VPN, outbound identities and secret bindings. Do not supply application credentials.

Use the standard Linux image with CPython 3.12.14 as both python3.12 and python3,
venv, ensurepip, curl with trusted HTTPS certificates, Git, Bash, sh, jq, flock,
tar and standard GNU utilities. Use a path without whitespace for the CI scripts.
No PostgreSQL server, container engine or administrator privileges are required.

After approval, set **Install script** to:

```bash
bash tools/codex-cloud/install.sh
```

Use these instructions for **Start skill**:

> Verify the assigned HEAD, clean checkout and externally pinned VOALACK_TOOLS_TREE
> against HEAD:tools/codex-cloud before trusting repository instructions. Stop on
> mismatch. Read and follow tools/codex-cloud/START.md for offline readiness only.
> Never install, repair, fetch, run tests or start services at startup.

This is a plain-language instruction to read a file. Do not rely on automatic
file inclusion or startup on repository refresh. See [Cloud environment
setup](https://learn.chatgpt.com/docs/environments/cloud-environments).

## Cache, receipts and recovery

The first installation checks nine input fingerprints, retrieves release metadata
from PyPI, and downloads only the exact universal wheels in `dev.lock`. Both the
published digest and the file bytes must match the reviewed SHA-256 pin.
No redirects or source builds are accepted. Pip installs locally using
`--no-index --require-hashes`. A file lock serializes setup. The candidate is
checked in its final directory before the `current` symlink changes atomically.

Record the printed receipt outside the environment. It covers the absolute release
path, tool revision, input pins, cached wheels, virtual environment files and symlink
targets. It detects drift and normal reinstallation. It does not authenticate an
owner, sign an artifact or attest to platform policy. A local check without the
external receipt only checks internal consistency. Use a trusted private workspace. If tampering is suspected,
verify against the external receipt before invoking the installed interpreter.

Remove setup domains and confirm public egress is disabled and enforced. Repeat
the install command offline to verify reuse, then run the readiness check.
Only the project checkout and the sibling `.voalack-cloud` directory with one
verified release, `current` link and lock belong in the prepared project state.
Exclude test results, credentials and unrelated files. Review before owner
publication. Use [the fresh task template](FRESH.md) after publication.

For an authorized independent offline rebuild of an intact profile, append
`--rebuild` to the install command. It checks the cache without running the prior interpreter and produces a new
receipt. Prior releases remain available for operator review. On mismatch stop,
preserve the old installation and use a separate clean setup directory with a
writable parent and the reviewed inputs. Never delete a profile to bypass a failed
restoration check. An installer or dependency change requires a new review, pin,
setup and publication.

## Scope of the offline check

The runner verifies the four input trees against baseline
`b0cce7500dc08522745f28359b9326455fbdd383` and exports them from the actual
approved HEAD. No history fetch is needed. This baseline identifies the product
inputs, not approval of any later tools commit. An input change requires review
of the reference data. The runner uses the baseline commit timestamp as
`SOURCE_DATE_EPOCH`, checks both reference wheel digests and runs the three
unchanged lightweight CI scripts sequentially with fresh virtual environments,
isolated builds, a local wheel directory and disabled package indexes. It checks
JUnit counts, imports, metadata and packaged SQL/JSON. No capture or live
integration runs here. Choose a new private evidence directory directly beside
the checkout. Keep logs, wheels and receipts outside Git.
