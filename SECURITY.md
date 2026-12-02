# Security policy

`can-i-lose-data` is a read-only analysis tool: it only lists objects and
never changes a cluster. Security issues can still matter, for example a bug
that makes the tool report SAFE for a credential that can destroy data, or a
way for crafted manifests to affect the machine running the tool.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use GitHub's
private reporting instead: on this repository, open the **Security** tab and
choose **Report a vulnerability**.

Please include the version (`can-i-lose-data --version`), the input that
triggers the problem, and the impact you expect. You will get an answer
within a week, and a fix or a plan within 30 days. Credit is given in the
release notes unless you prefer otherwise.

## Supported versions

Only the latest release receives fixes.
