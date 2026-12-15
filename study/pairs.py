# Prints "name old new" for the last 5 consecutive stable releases of each package.
import json, sys, urllib.request, urllib.parse, re
def key(v):
    return tuple(int(x) for x in v.split("."))
for name in [l.strip() for l in open(sys.argv[1]) if l.strip()]:
    url = "https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@")
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/vnd.npm.install-v1+json"})
        doc = json.load(urllib.request.urlopen(req, timeout=60))
    except Exception as e:
        print("skip", name, e, file=sys.stderr); continue
    vs = sorted([v for v in doc.get("versions", {}) if re.fullmatch(r"\d+\.\d+\.\d+", v)], key=key)[-6:]
    for a, b in zip(vs, vs[1:]):
        print(name, a, b)
