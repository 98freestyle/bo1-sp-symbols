#!/usr/bin/env python3
"""Stage 2: name retail SP functions by matching BlackOps.exe against the named client build.

    python tools/match_client.py analyze     Ghidra headless: import + analyse both exes once (cached in work/),
                                             then export per-function features to work/<side>.jsonl
    python tools/match_client.py evaluate    hold out the stage 1 names and score the matcher against the
                                             high-confidence ones (map/match_eval.md)
    python tools/match_client.py apply       match with the stage 1 names as seeds and merge into map/
    python tools/match_client.py all         analyze, evaluate, apply

Needs Ghidra in tools/ghidra_*_PUBLIC and a JDK it accepts (JAVA_HOME), and pefile.

Methods (source column: match:<method>(<strength>)), run in rounds until nothing new matches:
  tokens      weighted Jaccard over rare tokens both exes share: strings referenced, strings paired with the
              function in { "name", fn } tables, imports called, 4-byte read-only constants (float literals);
              mutual best with a margin
  callgraph   from a matched pair, align the callee sequences and pair the lone unmatched callee in a gap,
              or the lone unmatched callee / caller overall
  neighbours  Jaccard over already-matched callers and callees; mutual best with a margin
Seeds are the stage 1 names the client PDB also has, taken from the client's SP port (Foo_SP, CG_SP_Foo)
where it has one, else its MP version. Written names drop the port marker (CG_SP_Foo -> CG_Foo). Confidence is calibrated by `evaluate` on the held-out
stage 1 names (map/match_eval.md): tokens and callgraph medium (~80% right), neighbours low (~70%). None high.

apply never changes a stage 1 name: a different match goes to map/conflicts.md (stage 2 section). It fills
unnamed stage 1 rows (appending match:... to their source), adds rows for new addresses, and fills size from
Ghidra where empty. Rerunning apply first undoes its previous output. tools/seed_from_client.py rewrites
functions.csv and conflicts.md from scratch, so run apply again after it. Manual names (map/manual.csv,
tools/book.py) are seeds, are never replaced, and are laid over the output at the end; evaluate scores them as
their own level.
"""

import argparse
import collections
import csv
import glob
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(HERE, 'work')
MAP = os.path.join(HERE, 'map')
CLIENT_DIR = os.path.normpath(os.path.join(HERE, '..', 'bo1-zombies-baseline'))
CLIENT_EXE = os.path.join(CLIENT_DIR, 'build', 'Release', 'BO1Zombies.exe')
CLIENT_PDB = os.path.join(CLIENT_DIR, 'build', 'Release', 'BO1Zombies.pdb')
# Steam install path; set BO1_RETAIL_EXE to use another copy.
RETAIL_EXE = os.environ.get(
    'BO1_RETAIL_EXE', r'C:\Program Files (x86)\Steam\steamapps\common\Call of Duty Black Ops\BlackOps.exe')
SCRIPTS = os.path.join(HERE, 'tools', 'ghidra_scripts')


# ---------------------------------------------------------------------------------------------- Ghidra

def ghidra_headless():
    found = sorted(glob.glob(os.path.join(HERE, 'tools', 'ghidra_*_PUBLIC', 'support', 'analyzeHeadless.bat')))
    if not found:
        sys.exit('Ghidra not found in tools/ghidra_*_PUBLIC')
    return found[-1]


def known_starts(exe):
    """Function starts Ghidra's analysis can miss: the stage 1 function addresses, and rel32 call targets
    that sit after int3 / ret padding on a 16-byte boundary."""
    import pefile
    out = set()
    with open(os.path.join(MAP, 'functions.csv'), newline='', encoding='utf-8') as f:
        out |= {r['address'] for r in csv.DictReader(f)}
    pe = pefile.PE(exe, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    img = pe.get_memory_mapped_image()
    for s in pe.sections:
        if not s.Characteristics & 0x20000000:
            continue
        start, size = base + s.VirtualAddress, s.Misc_VirtualSize
        blob = img[s.VirtualAddress:s.VirtualAddress + size]
        pos = blob.find(b'\xe8')
        while pos != -1 and pos + 5 <= size:
            t = pos + 5 + int.from_bytes(blob[pos + 1:pos + 5], 'little', signed=True)
            if 0 < t < size and t % 16 == 0 and (blob[t - 1] in (0xCC, 0xC3) or blob[t - 3] == 0xC2):
                out.add(f'0x{start + t:08X}')
            pos = blob.find(b'\xe8', pos + 1)
    return sorted(out)


def analyze(args):
    if not (os.path.isfile(CLIENT_EXE) and os.path.isfile(CLIENT_PDB)):
        print('client build missing, running build.bat', flush=True)
        subprocess.run(['cmd', '/c', 'build.bat'], cwd=CLIENT_DIR, check=True)
    headless = ghidra_headless()
    env = dict(os.environ, GHIDRA_HEADLESS_MAXMEM=args.maxmem)
    # Ghidra's .bat launcher breaks on parentheses ("Program Files (x86)"), so import a copy of the retail exe.
    retail = os.path.join(WORK, 'bin', 'BlackOps.exe')
    os.makedirs(os.path.dirname(retail), exist_ok=True)
    if not os.path.isfile(retail) or os.path.getsize(retail) != os.path.getsize(args.retail):
        shutil.copy2(args.retail, retail)
    procs, stamps = [], {}
    for side, exe, pdb in (('retail', retail, None), ('client', CLIENT_EXE, CLIENT_PDB)):
        if args.side and side != args.side:
            continue
        proj = os.path.join(WORK, 'ghidra', side)
        out = os.path.join(WORK, f'{side}.jsonl')
        name = os.path.basename(exe)
        # A rebuilt exe or PDB makes the cached project stale: analyse it again.
        stamp_path = os.path.join(WORK, f'{side}.stamp')
        stamp = json.dumps({f: [os.path.getsize(f), os.path.getmtime(f)] for f in (exe, pdb) if f}, sort_keys=True)
        if os.path.isfile(stamp_path):
            stale = open(stamp_path).read() != stamp
        else:   # projects from before stamps: stale if an input is newer than the last export
            stale = os.path.isfile(out) and max(os.path.getmtime(f) for f in (exe, pdb) if f) > os.path.getmtime(out)
        if (args.reanalyze or stale) and os.path.isdir(proj):
            print(f'{side}: {"inputs changed, " if stale else ""}re-analysing', flush=True)
            shutil.rmtree(proj)
        os.makedirs(proj, exist_ok=True)
        cmd = [headless, proj, side]
        if os.path.isfile(os.path.join(proj, f'{side}.gpr')):
            cmd += ['-process', name, '-noanalysis']
        else:
            cmd += ['-import', exe]
            if pdb:
                cmd += ['-preScript', 'SetPdbFile.java', pdb]
        if side == 'retail':
            starts = os.path.join(WORK, 'retail_starts.txt')
            with open(starts, 'w') as f:
                f.write('\n'.join(known_starts(exe)) + '\n')
            cmd += ['-preScript', 'AddFunctions.java', starts]
        cmd += ['-scriptPath', SCRIPTS, '-postScript', 'ExportFeatures.java', out]
        stamps[side] = stamp
        log = open(os.path.join(WORK, f'{side}.log'), 'w', encoding='utf-8')
        print(f'{side}: {" ".join(cmd[1:])}', flush=True)
        procs.append((side, subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, env=env), log))
    failed = False
    for side, p, log in procs:
        rc = p.wait()
        log.close()
        print(f'{side}: exit {rc}, log work/{side}.log', flush=True)
        ok = rc == 0 and os.path.isfile(os.path.join(WORK, f'{side}.jsonl'))
        if ok:
            with open(os.path.join(WORK, f'{side}.stamp'), 'w') as f:
                f.write(stamps[side])
        failed |= not ok
    if failed:
        sys.exit('Ghidra failed, see the logs')



# ---------------------------------------------------------------------------------------------- features

class Program:
    """One exe's functions from work/<side>.jsonl, with thunks resolved and the call graph in both directions."""

    def __init__(self, path):
        self.f = {}
        with open(path, encoding='utf-8') as fh:
            for line in fh:
                d = json.loads(line)
                self.f[d['a']] = d
        self.thunk = {a: d['thunk'] for a, d in self.f.items() if d['thunk']}
        self.calls = {}
        self.callers = collections.defaultdict(set)
        self.tokens = {}
        for a, d in self.f.items():
            if a in self.thunk:
                continue
            seq, imps = [], list(d['imp'])
            for c in d['calls']:
                r = self.resolve(c)
                if r is None:
                    continue
                if r.startswith('ext:'):
                    imps.append(r[4:])
                else:
                    seq.append(r)
                    self.callers[r].add(a)
            self.calls[a] = seq
            toks = {('s', x) for x in d['str'] if len(x) >= 3}
            toks |= {('i', norm_import(x)) for x in imps}
            toks |= {('r', x) for x in d['ro'] if x not in ('00000000', 'ffffffff')}
            toks |= {('t', x) for x in d.get('tab', ()) if len(x) >= 3}
            self.tokens[a] = toks

    def resolve(self, a, depth=0):
        """Follow thunks: a function address, 'ext:<name>' for an import, None if unknown."""
        while a in self.thunk and depth < 8:
            t = self.thunk[a]
            if t.startswith('ext:'):
                return t
            a, depth = t, depth + 1
        return a if a in self.f else None

    def size(self, a):
        return self.f[a]['size']


def sp_base(name):
    """A name without the client's SP-port markers: Foo_SP -> Foo, CG_SP_Foo -> CG_Foo."""
    return re.sub(r'_SP$', '', re.sub(r'^([A-Za-z0-9]+)_SP_', r'\1_', name))


def is_sp_port(name):
    return sp_base(name) != name


def same_name(x, y):
    """Names equal once the client's SP-port markers are dropped."""
    return sp_base(x) == sp_base(y)


def client_lookup(names, name):
    """The client function for a name, preferring its SP port (Foo_SP, CG_SP_Foo) over the MP version."""
    base = sp_base(name)
    for cand in (base + '_SP', re.sub(r'^([A-Za-z0-9]+)_', r'\1_SP_', base, count=1), name, base):
        if cand in names:
            return names[cand]
    return None


def norm_import(name):
    name = re.sub(r'^__imp_', '', name)
    name = re.sub(r'@\d+$', '', name)
    return name.lstrip('_')


TOKEN_KIND_WEIGHT = {'s': 1.0, 't': 1.0, 'i': 0.6, 'r': 0.4}
MAX_DF = 30            # tokens in more functions than this (either exe) carry no signal


def token_matches(A, B, fixed):
    """Weighted-Jaccard similarity over shared rare tokens; keep mutual best pairs with a clear margin.
    A = client, B = retail, fixed = retail->client pairs already known (excluded from both sides)."""
    fixed_a = set(fixed.values())
    df_a, df_b = collections.Counter(), collections.Counter()
    for a, t in A.tokens.items():
        df_a.update(t)
    for b, t in B.tokens.items():
        df_b.update(t)

    def w(t):
        d = max(df_a[t], df_b[t])
        return 0.0 if d > MAX_DF or not df_a[t] or not df_b[t] else TOKEN_KIND_WEIGHT[t[0]] / d

    index = collections.defaultdict(list)
    for a, toks in A.tokens.items():
        if a in fixed_a:
            continue
        for t in toks:
            if w(t) > 0:
                index[t].append(a)

    def total(toks):
        return sum(w(t) for t in sorted(toks) if df_a[t] and df_b[t] and max(df_a[t], df_b[t]) <= MAX_DF)

    tot_a = {a: total(t) for a, t in A.tokens.items()}
    scores_b = {}
    best_a = collections.defaultdict(list)    # a -> [(score, b)]
    for b, toks in B.tokens.items():
        if b in fixed:
            continue
        shared = collections.defaultdict(float)
        for t in sorted(toks):   # sorted: float sums must not depend on set order
            wt = w(t)
            if wt > 0:
                for a in index.get(t, ()):
                    shared[a] += wt
        if not shared:
            continue
        tb = total(toks)
        cand = sorted(((sh / (tot_a[a] + tb - sh), sh, a) for a, sh in shared.items()), reverse=True)
        scores_b[b] = cand[:3]
        for sc, sh, a in cand[:3]:
            best_a[a].append((sc, b))
    out = {}
    for b, cand in scores_b.items():
        sc, sh, a = cand[0]
        second = cand[1][0] if len(cand) > 1 else 0.0
        if sh < 0.9 or sc < 0.2 or second > 0.75 * sc:
            continue
        others = sorted(best_a[a], reverse=True)
        if others[0][1] != b or (len(others) > 1 and others[1][0] > 0.75 * sc):
            continue
        n_strings = sum(1 for t in B.tokens[b] & A.tokens[a] if t[0] in 'st' and w(t) > 0)
        # Calibrated on the held-out stage 1 names (map/match_eval.md): token matches are ~80% right
        # whatever their score, so none is high.
        conf = 'medium' if sc >= 0.4 else 'low'
        out[b] = (a, conf, f'tokens(score={sc:.2f},shared={sh:.1f},strings={n_strings})')
    return out


def plausible(A, B, a, b):
    sa, sb = A.size(a), B.size(b)
    if not (0.25 <= (sa + 8) / (sb + 8) <= 4):
        return False
    sa_s = {t for t in A.tokens.get(a, ()) if t[0] == 's'}
    sb_s = {t for t in B.tokens.get(b, ()) if t[0] == 's'}
    return not (sa_s and sb_s and not sa_s & sb_s)


def propagate(A, B, matched):
    """Call-graph propagation. matched: retail->client (seeds and token matches; grows in place).
    Returns retail -> (client, conf, method) for the new pairs."""
    import difflib
    new = {}
    for rnd in range(1, 21):
        rev = {a: b for b, a in matched.items()}
        votes = collections.defaultdict(collections.Counter)     # retail -> client -> votes
        for b, a in list(matched.items()):
            if a not in A.calls or b not in B.calls:
                continue
            ma = [rev.get(x, ('A', x)) for x in A.calls[a]]
            mb = [y if y in matched else ('B', y) for y in B.calls[b]]
            for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, ma, mb, autojunk=False).get_opcodes():
                if op != 'replace':
                    continue
                xs = {x[1] for x in ma[i1:i2] if isinstance(x, tuple)}
                ys = {y[1] for y in mb[j1:j2] if isinstance(y, tuple)}
                if len(xs) == 1 and len(ys) == 1 and i2 - i1 == j2 - j1:
                    votes[ys.pop()][xs.pop()] += 1
            ux = {x for x in A.calls[a] if x not in rev}
            uy = {y for y in B.calls[b] if y not in matched}
            if len(ux) == 1 and len(uy) == 1:
                votes[uy.pop()][ux.pop()] += 1
            px = {x for x in A.callers.get(a, ()) if x not in rev}
            py = {y for y in B.callers.get(b, ()) if y not in matched}
            if len(px) == 1 and len(py) == 1:
                votes[py.pop()][px.pop()] += 1
        by_client = collections.defaultdict(set)
        for y, c in votes.items():
            for x in c:
                by_client[x].add(y)
        added = 0
        for y, c in votes.items():
            if len(c) != 1:
                continue
            (x, n), = c.items()
            if len(by_client[x]) != 1 or x in rev or y in matched or not plausible(A, B, x, y):
                continue
            matched[y] = x
            rev[x] = y
            new[y] = (x, 'medium', f'callgraph(round={rnd},votes={n})')   # ~80% on the held-out names
            added += 1
        if not added:
            break
    return new


def neighbourhood(A, B, matched, rounds=10):
    """Match unmatched functions whose already-matched callers and callees correspond: Jaccard over the
    matched neighbour sets (callees and callers kept apart), mutual best with a margin. Grows matched."""
    new = {}
    for rnd in range(1, rounds + 1):
        rev = {a: b for b, a in matched.items()}

        def known_b(b):
            return ({('c', y) for y in B.calls.get(b, ()) if y in matched} |
                    {('p', y) for y in B.callers.get(b, ()) if y in matched})

        def known_a(a):
            return ({('c', rev[x]) for x in A.calls.get(a, ()) if x in rev} |
                    {('p', rev[x]) for x in A.callers.get(a, ()) if x in rev})

        cache_a = {}
        best_b, best_a = {}, collections.defaultdict(list)
        for b in B.calls:
            if b in matched:
                continue
            kb = known_b(b)
            if len(kb) < 2:
                continue
            cands = set()
            for kind, y in kb:
                x = matched[y]
                pool = A.callers.get(x, ()) if kind == 'c' else A.calls.get(x, ())
                if len(pool) <= 300:
                    cands.update(c for c in pool if c not in rev and c in A.calls)
            scored = []
            for a in sorted(cands):
                if a not in cache_a:
                    cache_a[a] = known_a(a)
                ka = cache_a[a]
                inter = len(ka & kb)
                if inter >= 2:
                    scored.append((inter / len(ka | kb), inter, a))
            if not scored:
                continue
            scored.sort(reverse=True)
            best_b[b] = scored[:2]
            for j, inter, a in scored[:2]:
                best_a[a].append((j, b))
        added = 0
        for b, sc in best_b.items():
            j, inter, a = sc[0]
            if j < 0.4 or (len(sc) > 1 and sc[1][0] > 0.7 * j):
                continue
            others = sorted(best_a[a], reverse=True)
            if others[0][1] != b or (len(others) > 1 and others[1][0] > 0.7 * j):
                continue
            if a in rev or not plausible(A, B, a, b):
                continue
            matched[b] = a
            rev[a] = b
            # ~70% on the held-out names, and no better with more shared neighbours.
            new[b] = (a, 'low', f'neighbours(round={rnd},shared={inter},jaccard={j:.2f})')
            added += 1
        if not added:
            break
    return new


# ---------------------------------------------------------------------------------------------- matching

def load_stage1():
    rows = []
    with open(os.path.join(MAP, 'functions.csv'), newline='', encoding='utf-8') as f:
        for r in csv.DictReader(f):
            rows.append(r)
    return rows


def client_names(A):
    """Client function name -> address, for names the PDB gives exactly one function."""
    count = collections.Counter()
    where = {}
    for a, d in A.f.items():
        if d['src'] in ('IMPORTED', 'USER_DEFINED', 'ANALYSIS') and not re.match(r'^(FUN|thunk_FUN|LAB|SUB)_', d['n']):
            n = d['n']
            count[n] += 1
            where[n] = A.resolve(a) or a
    return {n: a for n, a in where.items() if count[n] == 1}


def match(A, B, seeds):
    """seeds: retail -> client. Returns retail -> (client, conf, method) for new pairs only."""
    matched = dict(seeds)
    result = {}
    for _ in range(3):  # token matching gets cleaner once propagated pairs leave the pool
        tok = token_matches(A, B, matched)
        tok = {b: v for b, v in tok.items() if b not in matched and v[0] not in set(matched.values())}
        for b, v in tok.items():
            matched[b] = v[0]
        result.update(tok)
        prop = propagate(A, B, matched)
        result.update(prop)
        nb = neighbourhood(A, B, matched)
        result.update(nb)
        if not tok and not prop and not nb:
            break
    return result


def load_programs():
    for side in ('client', 'retail'):
        if not os.path.isfile(os.path.join(WORK, f'{side}.jsonl')):
            sys.exit(f'work/{side}.jsonl missing: run the analyze step first')
    return Program(os.path.join(WORK, 'client.jsonl')), Program(os.path.join(WORK, 'retail.jsonl'))


def stage1_seeds(rows, names, B, exclude=()):
    seeds, missing = {}, []
    for r in rows:
        if not r['name'] or 'match:' in r['source'] or r['address'] in exclude:
            continue
        a = client_lookup(names, r['name'])
        if a and r['address'] in B.f:
            seeds[r['address']] = a
        else:
            missing.append(r)
    return seeds, missing


def evaluate(args):
    A, B = load_programs()
    names = client_names(A)
    name_of = {a: n for n, a in names.items()}
    rows = [r for r in load_stage1() if 'match:' not in r['source']]
    lines = ['# Stage 2 accuracy check', '',
             'Generated by `tools/match_client.py evaluate`. The stage 1 names being scored are held out of the',
             'seeds; a hit is a match that gives the same name stage 1 has.', '']
    for level in ('high', 'medium', 'manual'):
        if level == 'manual':
            test = [r for r in rows if r['source'] == 'manual' and r['name']]
        else:
            test = [r for r in rows if r['confidence'] == level and r['name'] and r['source'] != 'manual']
        if not test:
            continue
        held = {r['address'] for r in test}
        for label, seeds in (('no seeds', {}),
                             ('other stage 1 names as seeds', stage1_seeds(rows, names, B, held)[0])):
            res = match(A, B, seeds)
            stat = collections.Counter()
            by_conf = collections.defaultdict(collections.Counter)
            wrong = []
            for r in test:
                in_client = client_lookup(names, r['name']) is not None
                in_retail = r['address'] in B.f
                stat['in client PDB' if in_client else 'not in client PDB'] += 1
                if not in_retail:
                    stat['no Ghidra function at address'] += 1
                m = res.get(r['address'])
                if not m:
                    stat['unmatched'] += 1
                    continue
                got = name_of.get(m[0])
                kind = m[2].split('(')[0]
                if got is None:
                    stat['matched an unnamed client function'] += 1
                    by_conf[(kind, m[1])]['unnamed'] += 1
                    continue
                ok = same_name(got, r['name'])
                stat['hit' if ok else 'wrong'] += 1
                by_conf[(kind, m[1])]['hit' if ok else 'wrong'] += 1
                if not ok:
                    wrong.append(f'  - {r["address"]} stage 1 `{r["name"]}`, matched `{got}` ({m[1]}, {m[2]})')
            n = len(test)
            matchable = stat['in client PDB']
            lines.append(f'## {"Manual (confirmed)" if level == "manual" else "Stage 1 " + level} names ({n}), {label}')
            lines.append('')
            lines.append(f'- hit {stat["hit"]}/{n} ({100 * stat["hit"] / n:.0f}%); of the {matchable} the client '
                         f'PDB names (as is or as an _SP port): {100 * stat["hit"] / max(matchable, 1):.0f}%')
            lines.append(f'- wrong {stat["wrong"]}, unmatched {stat["unmatched"]}, matched an unnamed client '
                         f'function {stat["matched an unnamed client function"]}; precision '
                         f'{100 * stat["hit"] / max(stat["hit"] + stat["wrong"], 1):.0f}% of the named matches')
            lines.append(f'- not in the client PDB: {stat["not in client PDB"]}; no Ghidra function at the '
                         f'address: {stat["no Ghidra function at address"]}')
            for (kind, conf), c in sorted(by_conf.items()):
                lines.append(f'- {kind} {conf}: {c["hit"]} hit, {c["wrong"]} wrong, {c["unnamed"]} unnamed')
            if wrong:
                lines.append('- wrong matches:')
                lines += wrong
            lines.append('')
            print(f'{level:6} {label:30} hit {stat["hit"]}/{n}  wrong {stat["wrong"]}  unmatched {stat["unmatched"]}'
                  f'  unnamed client fn {stat["matched an unnamed client function"]}  (matchable {matchable})',
                  flush=True)
    with open(os.path.join(MAP, 'match_eval.md'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')


STAGE2_BEGIN = '<!-- stage 2: tools/match_client.py -->'
STAGE2_END = '<!-- end stage 2 -->'


def apply(args):
    A, B = load_programs()
    names = client_names(A)
    name_of = {a: n for n, a in names.items()}
    rows = load_stage1()
    # Undo a previous apply: drop rows it added, clear names it filled.
    clean = []
    for r in rows:
        if 'match:' in r['source']:
            src = '; '.join(p for p in r['source'].split('; ') if not p.startswith('match:'))
            if not src:
                continue
            r.update(source=src, name='', confidence='')
        clean.append(r)
    rows = clean
    before = sum(1 for r in rows if r['name'])
    seeds, _ = stage1_seeds(rows, names, B)
    res = match(A, B, seeds)

    by_addr = {r['address']: r for r in rows}
    stage1_name_at = {sp_base(r['name']): r['address'] for r in rows if r['name']}
    conflicted = set()
    conf_path = os.path.join(MAP, 'conflicts.md')
    text = open(conf_path, encoding='utf-8').read()
    text = re.sub(re.escape(STAGE2_BEGIN) + '.*?' + re.escape(STAGE2_END) + r'\n?', '', text, flags=re.S)
    conflicted = set(re.findall(r'^### (0x[0-9A-F]{8})', text, re.M))
    disagree, dup, on_conflict, twins = [], [], [], []
    counts = collections.Counter()
    # A client SP port and its MP version both lose their marker to the same name: when both matched,
    # the port's match keeps the name and the MP version's goes to conflicts.md.
    by_base = collections.defaultdict(list)
    for b, (a, conf, method) in res.items():
        if name_of.get(a):
            by_base[sp_base(name_of[a])].append(b)
    drop = set()
    for base, bs in by_base.items():
        if len(bs) < 2:
            continue
        ports = [b for b in bs if is_sp_port(name_of[res[b][0]])]
        keep = ports[0] if len(ports) == 1 else None
        for b in sorted(bs, key=lambda x: int(x, 16)):
            if b != keep:
                drop.add(b)
                twins.append(f'- `{base}`: client `{name_of[res[b][0]]}` matched {b} ({res[b][1]}, {res[b][2]})'
                             + (f'; the SP port\'s match at {keep} keeps the name' if keep else ''))
    for b, (a, conf, method) in sorted(res.items(), key=lambda kv: int(kv[0], 16)):
        name = name_of.get(a)
        if not name:
            counts['matched to an unnamed client function'] += 1
            continue
        if b in drop:
            continue
        name = sp_base(name)   # the client's port marker is not part of the SP name
        r = by_addr.get(b)
        if r and r['name']:
            if not same_name(r['name'], name):
                disagree.append(f'- {b}: stage 1 `{r["name"]}` ({r["confidence"]}), match `{name}` ({conf}, {method})')
            else:
                counts['agrees with stage 1'] += 1
            continue
        if b in conflicted:
            on_conflict.append(f'- {b}: match says `{name}` ({conf}, {method})')
            continue
        if name in stage1_name_at and stage1_name_at[name] != b:
            dup.append(f'- `{name}`: stage 1 at {stage1_name_at[name]}, match at {b} ({conf}, {method})')
            continue
        counts[f'named {conf}'] += 1
        tag = f'match:{method}'
        if r:
            r.update(name=name, confidence=conf, source=f'{r["source"]}; {tag}' if r['source'] else tag)
        else:
            by_addr[b] = {'address': b, 'size': '', 'name': name, 'confidence': conf, 'purpose': '',
                          'status': 'todo', 'source': tag}
    for addr, r in by_addr.items():
        if not r['size'] and addr in B.f:
            r['size'] = str(B.size(addr))
    with open(os.path.join(MAP, 'functions.csv'), 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=['address', 'size', 'name', 'confidence', 'purpose', 'status', 'source'])
        w.writeheader()
        for addr in sorted(by_addr, key=lambda x: int(x, 16)):
            w.writerow(by_addr[addr])
    sec = [STAGE2_BEGIN, '', '## Stage 2: match disagrees with a stage 1 name', '']
    sec += disagree or ['None.']
    sec += ['', '## Stage 2: matched name already given to another address by stage 1', '']
    sec += dup or ['None.']
    sec += ['', '## Stage 2: an SP port and its MP version matched different addresses', '']
    sec += twins or ['None.']
    sec += ['', '## Stage 2: match for an address stage 1 left in conflict', '']
    sec += on_conflict or ['None.']
    sec += ['', STAGE2_END]
    with open(conf_path, 'w', encoding='utf-8') as f:
        f.write(text.rstrip('\n') + '\n\n' + '\n'.join(sec) + '\n')
    import book
    book.apply_manual(quiet=True)   # confirmed names stay on top
    named = sum(1 for r in by_addr.values() if r['name'])
    print(f'seeds {len(seeds)}, matches {len(res)}')
    for k, v in sorted(counts.items()):
        print(f'  {k}: {v}')
    print(f'  disagree with stage 1: {len(disagree)}, name taken by stage 1: {len(dup)}, '
          f'on stage 1 conflicts: {len(on_conflict)}, SP port / MP twin clashes: {len(twins)}')
    print(f'named functions: {before} before, {named} after ({len(by_addr)} rows)')


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('step', choices=['analyze', 'evaluate', 'apply', 'all'])
    ap.add_argument('--retail', default=RETAIL_EXE)
    ap.add_argument('--maxmem', default='8G', help='heap for each Ghidra instance')
    ap.add_argument('--reanalyze', action='store_true', help='drop the cached Ghidra projects')
    ap.add_argument('--side', choices=['retail', 'client'], help='analyze only this exe')
    args = ap.parse_args()
    os.makedirs(WORK, exist_ok=True)
    if args.step in ('analyze', 'all'):
        analyze(args)
    if args.step in ('evaluate', 'all'):
        evaluate(args)
    if args.step in ('apply', 'all'):
        apply(args)


if __name__ == '__main__':
    main()
