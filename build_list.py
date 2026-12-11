"""Build the stalkerware list that the RSD app downloads.

Source: https://github.com/AssoEchap/stalkerware-indicators (ioc.yaml, watchware.yaml), CC BY 4.0,
(c) Echap (Julien Voisin, Tek and contributors). The data is extracted, reformatted and masked here.

usage:
  python -I build_list.py IOC WATCHWARE --date YYYY-MM-DD --version yyyyMMddHHmm --out v1/indicators.bin
                          [--min 400] [--allow-drop]
      exit 0: written (the list changed); 3: unchanged, nothing written (the header is not compared);
      2: refused (fewer than --min packages, or more than 20 % fewer than the file at --out;
         --allow-drop lifts only the 20 % rule)
  python -I build_list.py --check FILE [--min 400]    decode FILE, print its header, exit 2 if too small
  python -I build_list.py --dump FILE                 print FILE as text

The file holds TSV lines (package, family, kind, certificate SHA-1s) after a header, gzip-compressed and then
XOR-masked with KEY. A plain list of spyware package names inside an app can make antivirus apps report the app
itself as spyware; masked, scanners cannot match it. It is not secret: the app decodes it with the same KEY.
The YAML files are read as plain text; nothing in them is executed.
"""
import argparse
import gzip
import re
import sys
from pathlib import Path

KEY = b"RSD/indicators/v1"  # must match SpyDbCodec.KEY in the app
CREDIT = ("# Stalkerware indicators © Echap, https://github.com/AssoEchap/stalkerware-indicators, CC BY 4.0 "
          "– extracted and reformatted")
COLUMNS = "# package\tfamily\tkind\tcertificate SHA-1 (comma separated)"
PKG_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$")
SHA1_RE = re.compile(r"^[0-9A-Fa-f:]{40,59}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
VERSION_RE = re.compile(r"^\d{12}$")
# Families that are often installed on purpose (anti-theft, GPS clients, parental control):
# the app shows them as "monitoring app – did you install it?" instead of stalkerware.
DUAL_USE = {"cerberus", "wheresmydroid", "androidlost", "traccar", "bark", "trackview", "lifecircle",
            "webwatcher", "findmykids"}
MAX_DROP = 0.20
WRITTEN, REFUSED, UNCHANGED = 0, 2, 3


def mask(data):
    return bytes(b ^ KEY[i % len(KEY)] for i, b in enumerate(data))


def encode(lines):
    return mask(gzip.compress(("\n".join(lines) + "\n").encode("utf-8"), mtime=0))


def decode(blob):
    return gzip.decompress(mask(blob)).decode("utf-8").splitlines()


def unquote(v):
    v = v.strip()
    return v[1:-1] if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"" else v


def parse(path):
    """Minimal YAML reader for these files: '- name: X' starts an entry, 2-space keys, '- item' lists."""
    entries, cur, key = [], None, None
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.split(" #", 1)[0].rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^- ([A-Za-z0-9_]+)\s*:\s*(.*)$", line)
        if m:
            cur = {m.group(1): unquote(m.group(2)) if m.group(2) else []}
            entries.append(cur)
            key = m.group(1)
            continue
        if cur is None:
            continue
        m = re.match(r"^  ([A-Za-z0-9_]+)\s*:\s*(.*)$", line)
        if m:
            key, v = m.group(1), m.group(2)
            cur[key] = [unquote(x) for x in v.strip("[]").split(",") if x.strip()] if v.startswith("[") else (unquote(v) if v else [])
            continue
        m = re.match(r"^\s+- (.*)$", line)
        if m and key is not None and isinstance(cur.get(key), list) and not raw.startswith("    " * 2):
            cur[key].append(unquote(m.group(1)))
    return entries


def rows(path, kind):
    out = []
    for e in parse(path):
        name = str(e.get("name", "?")).strip()
        packages = e.get("packages") or []
        certs = [c.replace(":", "").upper() for c in (e.get("certificates") or []) if SHA1_RE.match(c.strip())]
        k = "dualuse" if name.lower().replace(" ", "") in DUAL_USE and kind == "stalkerware" else kind
        for p in packages if isinstance(packages, list) else [packages]:
            p = p.strip()
            if PKG_RE.match(p):
                out.append((p, name, k, certs))
    return out


def body(ioc, watchware):
    """The list lines without the header, sorted by package."""
    data = {}
    rank = {"stalkerware": 0, "dualuse": 1, "watchware": 2}
    for p, name, kind, certs in rows(ioc, "stalkerware") + rows(watchware, "watchware"):
        old = data.get(p)
        if old is None:
            data[p] = [name, kind, set(certs)]
        else:
            if name not in old[0].split("/"):
                old[0] += "/" + name
            if rank[kind] < rank[old[1]]:  # the stronger label wins: stalkerware > dualuse > watchware
                old[1] = kind
            old[2] |= set(certs)
    return [f"{p}\t{name}\t{kind}\t{','.join(sorted(certs))}" for p, (name, kind, certs) in sorted(data.items())]


def with_header(lines, version, date):
    return [CREDIT, f"# version: {version}", f"# date: {date}", f"# count: {len(lines)}", COLUMNS] + lines


def entries(lines):
    return [line for line in lines if line.strip() and not line.startswith("#")]


def header(lines):
    return [line for line in lines if line.startswith("# version:") or line.startswith("# date:") or line.startswith("# count:")]


def build(ioc, watchware, date, version, out, min_entries=400, allow_drop=False):
    """Writes out when the list changed and passes the checks; returns WRITTEN, UNCHANGED or REFUSED."""
    if not DATE_RE.match(date) or not VERSION_RE.match(version):
        print(f"refused: bad --date {date!r} or --version {version!r}")
        return REFUSED
    new = body(ioc, watchware)
    if len(new) < min_entries:
        print(f"refused: {len(new)} packages, at least {min_entries} expected (did Echap change the format?)")
        return REFUSED
    out = Path(out)
    old = entries(decode(out.read_bytes())) if out.exists() else None
    if old is not None and old == new:
        print(f"unchanged: {len(new)} packages")
        return UNCHANGED
    if old and len(new) < len(old) * (1 - MAX_DROP) and not allow_drop:
        print(f"refused: {len(new)} packages against {len(old)} published (more than {MAX_DROP:.0%} fewer); "
              "run by hand with allow_drop if this is right")
        return REFUSED
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(encode(with_header(new, version, date)))
    print(f"written: {len(new)} packages (before: {len(old) if old is not None else 'none'}), version {version}, date {date}")
    return WRITTEN


def check(path, min_entries=400):
    lines = decode(Path(path).read_bytes())
    count = len(entries(lines))
    print("\n".join(header(lines)) + f"\nentries: {count}")
    if not lines or lines[0] != CREDIT:
        print("refused: the credit line is not first")
        return REFUSED
    return WRITTEN if count >= min_entries else REFUSED


def main(argv):
    if len(argv) == 2 and argv[0] == "--dump":
        sys.stdout.write("\n".join(decode(Path(argv[1]).read_bytes())) + "\n")
        return 0
    ap = argparse.ArgumentParser(description="Build the masked stalkerware list for RSD.")
    ap.add_argument("files", nargs="*")
    ap.add_argument("--check")
    ap.add_argument("--date")
    ap.add_argument("--version")
    ap.add_argument("--out")
    ap.add_argument("--min", type=int, default=400)
    ap.add_argument("--allow-drop", action="store_true")
    a = ap.parse_args(argv)
    if a.check:
        return check(a.check, a.min)
    if len(a.files) != 2 or not (a.date and a.version and a.out):
        ap.error("IOC WATCHWARE --date --version --out are required")
    return build(a.files[0], a.files[1], a.date, a.version, a.out, a.min, a.allow_drop)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
