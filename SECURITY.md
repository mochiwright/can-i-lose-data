# Security policy

`can-i-lose-data` is a read-only analysis tool: it only lists objects and
never changes a cluster. Security issues can still matter, for example a bug
that makes the tool report SAFE for a credential that can destroy data, or a
way for crafted manifests to affect the machine running the tool.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Report it
privately through GitHub instead:
<https://github.com/mokshitha-y/can-i-lose-data/security/advisories/new>
(the **Security** tab, then **Report a vulnerability**).

Please include:

- the version (`can-i-lose-data --version`) and how you installed it;
- the input that triggers the problem (manifests or a description of the
  cluster), reduced as far as you can;
- what the tool reported and what you expected, and the impact.

## What happens next

| When | What |
|---|---|
| Within 7 days | You get a reply confirming the report and whether it is in scope. |
| Within 30 days | A fix is released, or you get a plan with a date. |
| At release | A GitHub security advisory is published with the affected and fixed versions, and you are credited unless you prefer not to be. |

Please keep the report private until the advisory is published. If a fix
takes longer than 90 days, the maintainer will agree on a disclosure date with you.

## Scope

In scope:

- a wrong verdict, especially SAFE or RECOVERABLE for a credential that can
  destroy data;
- crafted manifests or cluster objects that crash the tool, make it hang or
  use unbounded memory, or affect the machine running it;
- problems in the release artifacts, the container image or the GitHub
  Action, for example a way to run a different binary than the verified one.

Out of scope: data-loss paths the README lists under **Limits**, which are
known gaps rather than vulnerabilities (please open a normal issue for
those).

## Supported versions

Only the latest release receives fixes.

## Verifying releases

Every archive and the container image have signed build provenance made by
the release workflow in this repository. See **Verify a download** in the
[README](README.md#install).
