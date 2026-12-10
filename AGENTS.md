\# Night Watch



Read all three original files in spec/ before making spec-dependent edits.

Use the Problem Statement for HTTP and bank mechanics, Rule Language for

compilation and evaluation, and Night 0 for the official practice answers.

Cite the relevant section when reporting implementation decisions.



Implement only the milestone named in the current prompt. Inspect the

working tree and preserve existing user changes. Use Python 3.12, FastAPI,

Uvicorn, stdlib SQLite, pytest, and HTTPX. Keep dependencies minimal.



Match documented HTTP status, JSON fields, enums, ordered arrays, and

timing exactly. Preserve whole-Taka precision and strict JSON types.

The /decide deadline is 8 seconds including gap waits and compilation.

Use seq for processing order and ts for event-time rules. Never use

received\_at for ordering or rule evaluation.



Track unresolved behavior in docs/spec-assumptions.md. Conflicting

matched-rule decisions and reason aggregation, gap timer boundaries,

and any other ambiguous cases must be labeled provisional until the

organizer confirms them. Keep those policies localized and covered by

explicitly provisional tests.



Run targeted tests and then the full suite. Fix in-scope failures.

Never skip, delete, weaken, or rewrite expected answers to pass a test.

For Night 0, use the original fixture and overlap the \[4,3] wave.



Keep the GitHub repository private. Obtain explicit user approval before

creating or pushing to a remote, sharing, changing repository visibility,

deploying, or submitting. Keep secrets, local databases, and competition

files out of Git unless redistribution is explicitly authorized.



The competition freeze starts on 2026-12-10 at 22:00 Asia/Dhaka.

After that, do not edit, commit, push, redeploy, or change runtime config.

Only a separately approved organizer-required visibility change may occur.

Read-only health and log checks may continue.



Report in Bangla with technical identifiers in English. Include changed

files, source references, exact test commands and observed results, any

provisional decisions, and blockers. Stop after the current milestone.

