"""Compares the live and the files reports of hack/real-world.sh.

For each installed chart, the accounts in its namespace are analysed twice:
against the cluster (every chart at once, with running pods) and against the
chart's own `helm template` output (that chart alone, no pods). Only the
test claims (`data` in each namespace) are compared, so claims a chart
creates itself do not count.

A difference where the cluster finds a path through another account (a pod
token read from the node, a webhook, a minted token, ...) is expected: the
chart alone has no such accounts or pods. These are listed for information.
Any other difference, "direct", means one of the two inputs was read
differently, which is what this test is for: those are warnings.

Usage: python3 hack/real-world-compare.py OUTDIR
"""
import json
import os
import re
import sys

ACCOUNT = re.compile(r"serviceaccount ([a-z0-9.-]+/[a-z0-9.-]+)")


def accounts(report, ns, claims):
    """Maps "ns/name" to {claim: (verdict, first step)} for accounts in ns."""
    out = {}
    for a in report["serviceAccounts"]:
        name = a["subject"].removeprefix("serviceaccount ")
        if name.split("/", 1)[0] != ns:
            continue
        out[name] = {
            f"{f['namespace']}/{f['name']}": (f["verdict"], f["vectors"][0]["steps"] if f["vectors"] else [])
            for f in a["findings"]
            if f["kind"] == "claim" and f"{f['namespace']}/{f['name']}" in claims
        }
    return out


def counts(findings):
    u = sum(v == "unrecoverable" for v, _ in findings.values())
    r = sum(v == "recoverable" for v, _ in findings.values())
    return (u, r)


def through_other(account, findings, other):
    """True when every claim the two sides disagree on is reached, live,
    through an account other than this one."""
    for claim, (verdict, steps) in findings.items():
        if other.get(claim, ("safe", []))[0] == verdict:
            continue
        named = set(ACCOUNT.findall(" ".join(steps))) - {account}
        if not named:
            return False
    return True


def main(outdir):
    live = json.load(open(os.path.join(outdir, "live.json")))
    installed = [line.split() for line in open(os.path.join(outdir, "installed.txt"))]
    claims = {f"{ns}/data" for _, ns, _ in installed} | {"prod/data"}
    rows, direct, indirect = [], [], []
    for release, ns, version in installed:
        files = json.load(open(os.path.join(outdir, "files", release + ".json")))
        lv, fv = accounts(live, ns, claims), accounts(files, ns, claims)
        risky = sum(1 for f in lv.values() if counts(f) != (0, 0))
        rows.append(f"| {version} | `{ns}` | {len(lv)} | {risky} |")
        for name in sorted(set(lv) | set(fv)):
            lc = counts(lv[name]) if name in lv else None
            fc = counts(fv[name]) if name in fv else None
            if lc == fc:
                continue
            if fc is None:
                # Live has a default account in every namespace.
                if lc != (0, 0):
                    direct.append(f"| {version} | `{name}` | {lc} | not in the chart |")
            elif lc is None:
                # Hook-only objects are not installed (--no-hooks).
                if fc != (0, 0):
                    direct.append(f"| {version} | `{name}` | not in the cluster | {fc} |")
            elif through_other(name, lv[name], fv[name]):
                indirect.append(f"| {version} | `{name}` | {lc} | {fc} |")
            else:
                direct.append(f"| {version} | `{name}` | {lc} | {fc} |")

    head = "| Chart | Account | Live | `helm template` |\n|---|---|---|---|"
    summary = [
        "## can-i-lose-data real-world test",
        "",
        f"Cluster: {len(live['serviceAccounts'])} ServiceAccounts, "
        f"{live['summary']['unrecoverable']} can make data unrecoverable "
        "(including Kubernetes' own controllers).",
        "",
        "| Chart | Namespace | Accounts | Can damage test claims |",
        "|---|---|---|---|",
        *rows,
        "",
        "Counts are (unrecoverable, recoverable) test claims.",
        "",
    ]
    if direct:
        summary += [f"### {len(direct)} direct difference(s): check these", "", head, *direct, ""]
    else:
        summary += ["No direct differences: the cluster and `helm template` agree for every chart account.", ""]
    if indirect:
        summary += [
            f"### {len(indirect)} difference(s) through other accounts (expected)",
            "",
            "Live, these accounts reach claims through another chart's account or a running pod.",
            "",
            head,
            *indirect,
            "",
        ]
    text = "\n".join(summary)
    open(os.path.join(outdir, "summary.md"), "w").write(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        open(os.environ["GITHUB_STEP_SUMMARY"], "a").write(text)
    print(text)
    for d in direct:
        print("::warning::real-world direct difference " + d)


if __name__ == "__main__":
    main(sys.argv[1])
