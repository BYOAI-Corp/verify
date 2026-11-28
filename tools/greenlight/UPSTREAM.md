# Upstream: PyTorch Green Light

- Source: https://github.com/pytorch/test-infra, commit `558da4ea20a6a06ec7afd985aeb748c3cad33ec0` (Nov 27 2026).
- Licence: BSD-3-Clause, copied as `LICENSE-pytorch-test-infra` beside this file.
- Taken: the review core only (the skill, adapted; the seven hooks, the verdict schema, the
  too-large verdict; the review job's steps). Left out: the scanner, Lambda, ClickHouse, S3,
  Dr. CI and merge-rule cohort, which are PyTorch infrastructure.

## Vendored files (`.claude/hooks/greenlight/`)

| File | Upstream sha256 | Kit sha256 | Changed |
|---|---|---|---|
| `assert-loaded-instructions.py` | `10fa7e7f6cbb6d315911e5572f658746cc42c070703fc2ba4f56649ee5c1047d` | `10fa7e7f6cbb6d315911e5572f658746cc42c070703fc2ba4f56649ee5c1047d` | no |
| `budget-reminder.sh` | `b928734dc4b79d061c7b7998d3832d60951523325ba4f81ca5dcd9cd35077a74` | `b928734dc4b79d061c7b7998d3832d60951523325ba4f81ca5dcd9cd35077a74` | no |
| `restrict-read.py` | `2fe60dfe8a535368fc839aede899f5ddd30c775431ee7e6de4ca58b48048fa7c` | `9a12c5d4f07c73a4ac80f8f189cc2b73f187b3b057c03c021ae219b9d16b4911` | yes, see PATCH_restrict-read_repo-dir.diff |
| `restrict-write.sh` | `462136ddee9bc1b54f33c0ac8dbf7a5f8d2bb84c3cb97adbace092df84756b52` | `462136ddee9bc1b54f33c0ac8dbf7a5f8d2bb84c3cb97adbace092df84756b52` | no |
| `sanitize-untrusted-checkout.sh` | `02bc006feb1090e0beb8956f8dc2f7108a1a2428943f36f94ed6dccc26b44807` | `02bc006feb1090e0beb8956f8dc2f7108a1a2428943f36f94ed6dccc26b44807` | no |
| `too-large-verdict.json` | `7b22bca164f589c9e1b84a0dbf24778d7056168b8524949f656ee593e6de7e5c` | `7b22bca164f589c9e1b84a0dbf24778d7056168b8524949f656ee593e6de7e5c` | no |
| `validate-on-stop.sh` | `a35418ce06b96032b4a9113a239a537f029ce3c275340c7a34a33c02dcfec22b` | `a35418ce06b96032b4a9113a239a537f029ce3c275340c7a34a33c02dcfec22b` | no |
| `verdict-schema.json` | `59b0d45669b33a6fc7b3d01eb45fd343f6e8a3134b206d57c886ca48183679cf` | `59b0d45669b33a6fc7b3d01eb45fd343f6e8a3134b206d57c886ca48183679cf` | no |

`restrict-read.py` is the one changed file: the reviewed checkout is `./repo` instead of
`./pytorch` (two lines, in the diff beside this file).

## Rewritten for BYOAI

- `.claude/skills/byoai-greenlight-review/SKILL.md`: from upstream `greenlight-review/SKILL.md`.
  Kept word for word: the seven inspection criteria, Fail safe, Ground every claim, the
  output contract, the message format, the time budget and the security rules. Rewritten:
  the inputs (`./repo`, no stack), the Never trivial list (BYOAI's gate, seals, receipt and
  chain bytes, cryptography, unsafe code, dependencies), the trivial classes (Rust; the
  Meta-internal and type-annotation classes dropped), and the decision steps (four, not five).
- `.github/workflows/byoai-greenlight.yml`: upstream's three-job split (announce, review,
  record) and its review steps unchanged in substance; triggered by `pull_request_target`
  instead of a scanner dispatch; Claude Code runs on a Claude subscription token instead of
  Bedrock; the verdict is recorded as a byoai-chain receipt instead of an S3 row; the land
  signal is a commit status from a GitHub App instead of an approval.
- `byoai-greenlight/`: Rust port of upstream's verdict checks (`validate-on-stop.sh`,
  `constants.ALLOWED_REASONS`) and message scrub (`redact.py`, plus one pattern for
  Anthropic keys and tokens), and the land guard keyed on the full head SHA.

## Changes from upstream's mechanics

- **Hooks:** claude-code-action deletes the workspace `.claude/` before the model starts,
  so the seven hooks reach Claude Code through the action's `settings` input (a file built
  in the job), not through `.claude/settings.json`. Every hook command is run as
  `bash <script>` or `python3 <script>`, so the hooks still run when a checkout loses the
  execute bits.
- **Frozen byoai-chain:** the recorder builds against a copy of byoai-chain under
  `byoai-greenlight/third_party/`, which matches the sealed BYOAI verify v0.3.0 manifest
  byte for byte. A PR that edits the live `byoai-chain/` cannot change the recorder that
  judges it.
- **STARTED receipts:** announce writes a STARTED row before the review begins. Until the
  same run writes its closing row, the gate refuses a LAND on that PR, commit or diff.
  Upstream records only at the end.
- **Verdict hand-over:** the verdict reaches the record job as a job output, not an
  artifact, so it cannot be read or deleted through the API mid-run.
- **Extra stops beyond upstream's verdict checks:**
  - A cancelled review records NO_LAND. A failed review with a verdict records NO_LAND.
    A failed review with no verdict records FAILED.
  - Hidden content overrides a LAND to NO_LAND: binary patches, lines over 1500 UTF-16
    units, U+FFFD, and line or page separators other than `\n`.
  - The status step checks that the gate is enforced before it shows green: the ruleset
    requires `greenlight` from this App with strict up-to-date, the receipts branch is
    protected, the environments are limited to the default branch, the App key sits only
    in `greenlight-record`, and the App is installed on this repository alone.
  - Before and just after posting green, it re-reads the receipts branch, checks the PR is
    still open at the reviewed commit against the default branch, and checks the diff
    against the live default branch is byte-for-byte the reviewed diff.
  - A partial re-run ("Re-run failed jobs", "Re-run this job") does not review and records
    FAILED, because it would run without this attempt's STARTED receipt.
  - While a run is open, earlier greens on the same PR or the same diff go back to
    pending. A run that does not clear turns them red.
