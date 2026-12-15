# Writes one CSV row per release pair from npm-update-audit's JSON reports and prints totals.
# Usage: python3 summarize.py <dir of JSON reports> <output.csv>
import csv, glob, json, sys, collections
rows, levels, codes = [], collections.Counter(), collections.Counter()
for f in sorted(glob.glob(sys.argv[1] + "/*.json")):
    d = json.load(open(f))
    for r in d["results"]:
        fs = r.get("findings") or []
        levels[r["level"]] += 1
        for x in fs:
            codes[(x["level"], x["code"])] += 1
        rows.append([r["name"], r["old_version"], r["new_version"], r["level"],
                     ";".join(sorted({x["code"] for x in fs}))])
with open(sys.argv[2], "w", newline="") as out:
    w = csv.writer(out)
    w.writerow(["package", "old", "new", "level", "findings"])
    w.writerows(rows)
print(len(rows), "pairs", dict(levels))
for (lvl, code), n in sorted(codes.items()):
    print(f"{n:4d} {lvl:5s} {code}")
