"""Compares the live and the files reports of hack/real-world.sh.

For each installed chart, the accounts in its namespace should get the same
counts whether the tool reads the cluster or the chart's `helm template`
output. A difference means a bug in the tool (one of the two inputs is read
wrongly), a chart whose rendered manifests differ from what it installs, or
a path through another chart (live sees every chart at once). Each one is
worth a look; the summary lists them.

Usage: python3 hack/real-world-compare.py OUTDIR
"""
import json
import os
import sys


def accounts(report, ns):
    """Maps "ns/name" to (unrecoverable, recoverable) for accounts in ns."""
    out = {}
    for a in report["serviceAccounts"]:
        name = a["subject"].removeprefix("serviceaccount ")
        if name.split("/", 1)[0] == ns:
            out[name] = (a["summary"]["unrecoverable"], a["summary"]["recoverable"])
    return out


def main(outdir):
    live = json.load(open(os.path.join(outdir, "live.json")))
    rows, diffs = [], []
    for line in open(os.path.join(outdir, "installed.txt")):
        release, ns, version = line.split()
        files = json.load(open(os.path.join(outdir, "files", release + ".json")))
        lv, fv = accounts(live, ns), accounts(files, ns)
        risky = sorted(n for n, (u, r) in lv.items() if u or r)
        rows.append(f"| {version} | `{ns}` | {len(lv)} | {len(risky)} |")
        for name in sorted(set(lv) | set(fv)):
            if name not in fv:
                # Live has a default account in every namespace; only
                # report missing accounts that can do something.
                if lv[name] != (0, 0):
                    diffs.append(f"| {version} | `{name}` | {lv[name]} | not in the chart |")
            elif name not in lv:
                # Hook-only objects are not installed (--no-hooks); only
                # report missing accounts that can do something.
                if fv[name] != (0, 0):
                    diffs.append(f"| {version} | `{name}` | not in the cluster | {fv[name]} |")
            elif lv[name] != fv[name]:
                diffs.append(f"| {version} | `{name}` | {lv[name]} | {fv[name]} |")

    summary = [
        "## can-i-lose-data real-world test",
        "",
        f"Cluster: {len(live['serviceAccounts'])} ServiceAccounts, "
        f"{live['summary']['unrecoverable']} can make data unrecoverable "
        f"(including Kubernetes' own controllers).",
        "",
        "| Chart | Namespace | Accounts | Can damage data |",
        "|---|---|---|---|",
        *rows,
        "",
    ]
    if diffs:
        summary += [
            f"### {len(diffs)} difference(s) between the cluster and the chart's manifests",
            "",
            "Counts are (unrecoverable, recoverable) claims.",
            "",
            "| Chart | Account | Live | `helm template` |",
            "|---|---|---|---|",
            *diffs,
        ]
    else:
        summary.append("Live and `helm template` results agree for every chart account.")
    text = "\n".join(summary) + "\n"
    open(os.path.join(outdir, "summary.md"), "w").write(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        open(os.environ["GITHUB_STEP_SUMMARY"], "a").write(text)
    print(text)
    for d in diffs:
        print("::warning::real-world difference " + d)


if __name__ == "__main__":
    main(sys.argv[1])
