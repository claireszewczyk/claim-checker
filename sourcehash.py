"""sourcehash.py (v0.6) - source-hash and stale-source checks for Claim-Checker v1.

Owner: Claude (R), Codex (A). Stdlib only, offline, read-only on inputs.

Interface for the core CLI:
    inv = inventory(source_dir)                  # hash every source file once
    for s in stated_hashes(report_text):         # hashes the report itself states
        check_source(inv, s['file'], s['sha256'])
    value_stale(inv, logical_name, claimed_value, recompute_fn, source_dir)
    snapshot(dir) / diff_snapshots(a, b)         # prove inputs were not changed
    check_bytes(data, expected=None, older=())   # hash exactly the bytes you parsed

Statuses returned by check_source:
    OK               stated hash matches the current file (full, or prefix >= 8 hex)
    STALE_SOURCE     stated hash matches an OLDER version of that file
    HASH_MISMATCH    stated hash matches no known version
    HASH_TOO_SHORT   stated prefix under 8 hex chars, not trusted
    AMBIGUOUS        two live files tie for newest version (e.g. .v2 and .v02); v0.4
    NO_STATED_HASH   file exists, report gives no hash (not an error by itself)
    UNVERIFIED       report names a file that is not in the source folder
value_stale statuses: CURRENT, STALE_SOURCE, NO_VERSION_MATCH, UNVERIFIED, AMBIGUOUS (version tie).

Older versions are found by convention (no manifest needed):
    <dir>/{_history,history,_versions,archive}/<name>[.vN].<ext>  -> history of <name>.<ext>
    <name>.vN.<ext> in the main folder -> highest N is current, lower N are history
"""
import argparse, hashlib, json, os, re, sys
from pathlib import Path

MIN_PREFIX = 8
HEX64 = re.compile(r'\b[0-9a-fA-F]{64}\b')
VER = re.compile(r'^(?P<stem>.+?)\.v(?P<n>\d+)(?P<ext>\.[^.]+)$')
HIST_DIRS = ('_history', 'history', '_versions', 'archive')  # archive/ added in v0.6 (spec v1.2 ruling A4)
FILE_RE = re.compile(r'[\w./-]+\.(?:csv|tsv|json|md|txt|xlsx)\b', re.I)
HASH_RE = re.compile(r'(?:sha-?256[^0-9a-fA-F]{0,12})?\b([0-9a-fA-F]{6,64})\b', re.I)


def sha256_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(chunk), b''):
            h.update(b)
    return h.hexdigest()


def check_bytes(data, expected=None, older=()):
    """Hash the exact bytes the parser read. expected: digest the report states
    (full or >= 8-hex prefix). older: digests of known older versions (e.g. from
    inventory()['versions'][name]); entries may be strings or dicts with 'sha256'.
    Same statuses as check_source, minus UNVERIFIED."""
    actual = hashlib.sha256(data).hexdigest()
    r = {'sha256': actual, 'stated': expected, 'short_hash': False}
    if not expected:
        r['status'] = 'NO_STATED_HASH'; return r
    s = expected.lower()
    if len(s) < MIN_PREFIX:
        r['status'] = 'HASH_TOO_SHORT'; return r
    r['short_hash'] = len(s) < 64
    if actual.startswith(s):
        r['status'] = 'OK'; return r
    for o in older:
        d = o['sha256'] if isinstance(o, dict) else o
        if d.startswith(s):
            r['status'] = 'STALE_SOURCE'
            r['matched_version'] = o.get('path', d) if isinstance(o, dict) else d
            return r
    r['status'] = 'HASH_MISMATCH'
    return r


def _files(root):
    root = Path(root)
    out = []
    for dp, dns, fns in os.walk(root):
        dns.sort()
        for fn in sorted(fns):
            if fn.startswith('.'):
                continue
            out.append(Path(dp, fn).relative_to(root).as_posix())
    return sorted(out)


def _logical(rel):
    """(logical name, version number or None, is_history_dir)."""
    parts = rel.split('/')
    in_hist = len(parts) > 1 and parts[-2] in HIST_DIRS
    name = parts[-1]
    m = VER.match(name)
    n = int(m['n']) if m else None
    base = (m['stem'] + m['ext']) if m else name
    prefix = '/'.join(parts[:-2] if in_hist else parts[:-1])
    return ((prefix + '/' if prefix else '') + base), n, in_hist


def inventory(source_dir):
    """Hash every file. Returns {'current': {logical: {path, sha256, bytes}},
    'versions': {logical: [older entries, newest first]}}. Deterministic."""
    root = Path(source_dir)
    groups = {}
    for rel in _files(root):
        logical, n, hist = _logical(rel)
        p = root / rel
        groups.setdefault(logical, []).append(
            {'path': rel, 'sha256': sha256_file(p), 'bytes': p.stat().st_size,
             '_n': n if n is not None else -1, '_hist': hist})
    cur, vers, amb = {}, {}, {}
    for logical in sorted(groups):
        es = groups[logical]
        live = [e for e in es if not e['_hist']]
        live.sort(key=lambda e: e['_n'], reverse=True)
        if live:
            top = live[0]
            older = live[1:] + [e for e in es if e['_hist']]
            tied = [e['path'] for e in live if e['_n'] == top['_n']]
            if len(tied) > 1:  # e.g. name.v2.csv and name.v02.csv: no single current file
                amb[logical] = sorted(tied)
        else:  # only history copies exist: no current file
            top, older = None, es
        older.sort(key=lambda e: (e['_n'], e['path']), reverse=True)
        clean = lambda e: {k: v for k, v in e.items() if not k.startswith('_')}
        if top:
            cur[logical] = clean(top)
        if older:
            vers[logical] = [clean(e) for e in older]
    out = {'current': cur, 'versions': vers}
    if amb:
        out['ambiguous_current'] = amb
    return out


def stated_hashes(report_text):
    """Find (file, hash) pairs the report states. A line must name a source file
    and contain a hex string of 8-64 chars (shorter ones are kept so the checker
    can flag HASH_TOO_SHORT if labelled sha256)."""
    out = []
    for i, line in enumerate(report_text.splitlines(), 1):
        files = FILE_RE.findall(line)
        if not files:
            continue
        labelled = re.search(r'sha-?256', line, re.I)
        for m in HASH_RE.finditer(line):
            hx = m.group(1)
            if not re.search(r'[a-fA-F]', hx) and not labelled:
                continue  # plain numbers are claims, not hashes
            if len(hx) < MIN_PREFIX and not labelled:
                continue
            if any(hx in f for f in files):
                continue
            out.append({'file': files[0], 'sha256': hx.lower(), 'line': i})
            break
    return out


def _resolve(inv, name):
    if name in inv['current'] or name in inv['versions']:
        return name
    logical, _, _ = _logical(name)
    if logical in inv['current'] or logical in inv['versions']:
        return logical
    base = [k for k in list(inv['current']) + list(inv['versions'])
            if k.rsplit('/', 1)[-1] == name.rsplit('/', 1)[-1]]
    return base[0] if len(set(base)) == 1 else None


def check_source(inv, name, stated):
    key = _resolve(inv, name)
    r = {'file': name, 'stated': stated, 'actual': None, 'short_hash': False}
    if key is None or key not in inv['current']:
        r['status'] = 'UNVERIFIED'
        r['reason'] = 'file not in source folder' if key is None else 'only older versions present'
        return r
    if stated and len(stated) < MIN_PREFIX:
        r['status'] = 'HASH_TOO_SHORT'; return r
    if key in inv.get('ambiguous_current', {}):
        r['status'] = 'AMBIGUOUS'
        r['candidates'] = inv['ambiguous_current'][key]
        return r
    r['actual'] = inv['current'][key]['sha256']
    r['path'] = inv['current'][key]['path']
    if not stated:
        r['status'] = 'NO_STATED_HASH'; return r
    s = stated.lower()
    if len(s) < MIN_PREFIX:
        r['status'] = 'HASH_TOO_SHORT'; return r
    r['short_hash'] = len(s) < 64
    if r['actual'].startswith(s):
        r['status'] = 'OK'; return r
    for e in inv['versions'].get(key, []):
        if e['sha256'].startswith(s):
            r['status'] = 'STALE_SOURCE'; r['matched_version'] = e['path']; return r
    r['status'] = 'HASH_MISMATCH'
    return r


def value_stale(inv, name, claimed, recompute, source_dir, tol=0.0):
    """Recompute a claim on the current file and every older version.
    recompute(path) -> value. Flags STALE_SOURCE when the claim matches an old
    version but not the current one (spec planted error g)."""
    key = _resolve(inv, name)
    if key is None or key not in inv['current']:
        return {'file': name, 'status': 'UNVERIFIED'}
    if key in inv.get('ambiguous_current', {}):
        return {'file': name, 'status': 'AMBIGUOUS', 'candidates': inv['ambiguous_current'][key]}
    root = Path(source_dir)
    eq = (lambda a, b: a == b) if not tol else (lambda a, b: abs(a - b) <= tol)
    cur_val = recompute(root / inv['current'][key]['path'])
    if eq(cur_val, claimed):
        return {'file': name, 'status': 'CURRENT', 'current_value': cur_val}
    hits = [e['path'] for e in inv['versions'].get(key, [])
            if eq(recompute(root / e['path']), claimed)]
    return {'file': name, 'current_value': cur_val, 'matched_versions': hits,
            'status': 'STALE_SOURCE' if hits else 'NO_VERSION_MATCH'}


def snapshot(d):
    d = Path(d)
    return {rel: (sha256_file(d / rel), (d / rel).stat().st_size) for rel in _files(d)}


def diff_snapshots(a, b):
    out = []
    for k in sorted(set(a) | set(b)):
        if k not in b: out.append({'path': k, 'change': 'deleted'})
        elif k not in a: out.append({'path': k, 'change': 'added'})
        elif a[k] != b[k]: out.append({'path': k, 'change': 'modified'})
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('source_dir')
    ap.add_argument('--report')
    a = ap.parse_args(argv)
    before = snapshot(a.source_dir)
    inv = inventory(a.source_dir)
    out = {'inventory': inv, 'checks': []}
    if a.report:
        txt = Path(a.report).read_text(encoding='utf-8')
        out['checks'] = [dict(check_source(inv, s['file'], s['sha256']), line=s['line'])
                         for s in stated_hashes(txt)]
    out['inputs_unchanged'] = diff_snapshots(before, snapshot(a.source_dir)) == []
    return out


if __name__ == '__main__':
    print(json.dumps(main(), indent=2, sort_keys=True))
