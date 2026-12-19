#!/usr/bin/env python3
"""Seed map/ from the retail SP (BlackOps.exe) addresses cited in bo1-zombies-baseline's source comments.

    python tools/seed_from_client.py [--src ../bo1-zombies-baseline/src] [--exe <BlackOps.exe> | --no-exe]

Only comments are read, and only 8-digit hex values inside the image that are not flag masks. An address
counts as SP when an "SP" label comes before it in the same comment block (a run of consecutive commented
lines, or one trailing comment and the comment lines right after it) and no "MP <address>" label comes
between them. Addresses with no label at all go to map/unlabelled.csv.

With the exe (the default Steam path, needs pefile) each address is placed by section, and a code address
is a function start when some rel32 call lands on it, or it is 16-aligned and follows int3 padding or a ret.
Without it, the image's section ranges are built in and 16-aligned code addresses are taken as starts.

Outputs (all regenerated on every run, sorted by address):
  map/functions.csv   function starts: address,size,name,confidence,purpose,status,source (decompile map format)
  map/globals.csv     .rdata / .data addresses that are not dvars
  map/dvars.csv       addresses tied to a dvar: its registration or default site, or its pointer
  map/code_refs.csv   addresses inside a function (call sites, patched instructions, ranges)
  map/unlabelled.csv  addresses whose comment does not say which exe they are from
  map/conflicts.md    one address with several names, and one name at several addresses
Then the confirmed names in map/manual.csv (tools/book.py) are laid over these files.

Name confidence: high = two or more citations put the name right next to the address; medium = one such
citation; low = only looser forms (`0x... = Name`, `0x..., Name)`, or a trailing `// SP 0x...` on the
client's declaration of Name, with a client `_SP` suffix dropped). Disagreeing names leave the name empty.
"""

import argparse
import collections
import csv
import os
import re
import sys

# Steam install path; set BO1_RETAIL_EXE to use another copy.
RETAIL_EXE = os.environ.get(
    'BO1_RETAIL_EXE', r'C:\Program Files (x86)\Steam\steamapps\common\Call of Duty Black Ops\BlackOps.exe')

# Steam BlackOps.exe sections, used when the exe is not read.
BUILTIN_SECTIONS = [
    ('.text', 0x00401000, 0x009A2A10, True),
    ('.rdata', 0x009A3000, 0x00B696BA, False),
    ('.data', 0x00B6C000, 0x0465F6C4, False),
    ('.tls', 0x04660000, 0x0466006D, False),
    ('.rodata', 0x04661000, 0x04661770, False),
]

SOURCE_EXTS = ('.c', '.cpp', '.h', '.hpp', '.inl', '.cc', '.cxx')

ADDR_RE = re.compile(r'(?<![0-9A-Za-z_+])0x([0-9A-Fa-f]{8})(?![0-9A-Za-z_])')
# An SP label: any "SP" word ("SP 0x...", "SP CG_Actor 0x...", "the SP exe", "SP's").
SP_LABEL_RE = re.compile(r'\bSP\b')
# An MP label must point at an address, so prose like "MP keeps 55" does not relabel what follows.
MP_LABEL_RE = re.compile(r"\bMP(?:'s)?\s+(?:[A-Za-z_]\w*\s+)?(?=0x[0-9A-Fa-f]{8})|\bMP(?:'s)?\s+exe\b")
IDENT = r'[A-Za-z_][\w:]*'
# Function names: Prefix_Name, CamelCase. Not ALL_CAPS constants, not lowercase words or dvars.
FUNC_NAME_RE = re.compile(r'^(?:[A-Z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+|[A-Z][a-z0-9]+(?:[A-Z][A-Za-z0-9]*)+)(?:::\w+)?$')
CONST_RE = re.compile(r'^[A-Z0-9_]+$')
# Global names: anything with an underscore or inner capital that is not an ALL_CAPS constant.
GLOBAL_NAME_RE = re.compile(r'^(?:\w*_\w+|[a-z]+[A-Z]\w*|[A-Z][a-z0-9]+[A-Z]\w*)$')
NOT_NAMES = {'BO1Zombies', 'KB', 'SP', 'MP', 'BlackOps', 'BlackOpsMP'}
# A list continues across these, so "Name (SP 0xA, 0xB..0xC)" gives B and C the context "Name".
LIST_GAP_RE = re.compile(r'^(?:\s*(?:,|/|\.\.|-|to|and|or|SP|\+0x[0-9A-Fa-f]+|\+\s*0x[0-9A-Fa-f]+)\s*)+$')
DVAR_REG_RE = re.compile(r'\b(?:_?Dvar_Register\w*|BG_\w*Default|Dvar_Find\w*|Dvar_Set\w*ByName\w*)\(\s*"([A-Za-z_][A-Za-z0-9_]*)"')
DVAR_USE_RE = re.compile(r'\bDvar_\w+\(\s*"([A-Za-z_][A-Za-z0-9_]*)"')
# A global's declaration: static / extern / const ... name[...] = or ;
GLOBAL_DECL_RE = re.compile(r'^(?:static|extern|const)\b[^=;(]*?\b([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*(?:=|;)')
# A function's declaration or definition header: type [*] Name(... with no assignment.
FUNC_DECL_RE = re.compile(r'^(?:(?:static|inline|__inline|__forceinline|extern|virtual|const|unsigned|signed|struct|enum)\s+)*'
                          r'([A-Za-z_][\w:<>]*)(?:\s*[*&]+\s*|\s+)(?:(?:__cdecl|__stdcall|__fastcall)\s+)?'
                          r'([A-Za-z_][\w:]*)\s*\([^=]*$')
NOT_TYPES = {'return', 'else', 'case', 'new', 'delete', 'throw', 'goto', 'do', 'sizeof', 'if', 'while', 'for', 'switch'}
PLACEHOLDER_RE = re.compile(r'^(?:FUN|sub|LAB|DAT|PTR|thunk_FUN|j_sub|unk|off|byte|dword|word|flt|dbl)_[0-9A-Fa-f]+$')


def declared_function(code):
    m = FUNC_DECL_RE.match(code.strip())
    if m and m.group(1) not in NOT_TYPES and FUNC_NAME_RE.match(m.group(2)) and not PLACEHOLDER_RE.match(m.group(2)):
        return m.group(2)
    return None


class Sections:
    def __init__(self, exe):
        self.calls = None
        self.data = None
        self.base = 0
        self.sections = BUILTIN_SECTIONS
        if exe:
            import pefile
            pe = pefile.PE(exe, fast_load=True)
            self.base = pe.OPTIONAL_HEADER.ImageBase
            self.data = pe.get_memory_mapped_image()
            self.sections = [(s.Name.rstrip(b'\0').decode(), self.base + s.VirtualAddress,
                              self.base + s.VirtualAddress + s.Misc_VirtualSize,
                              bool(s.Characteristics & 0x20000000)) for s in pe.sections]
            self.calls = self._call_targets()

    def _call_targets(self):
        targets = set()
        for name, start, end, code in self.sections:
            if not code:
                continue
            blob = self.data[start - self.base:end - self.base]
            pos = blob.find(b'\xe8')
            while pos != -1 and pos + 5 <= len(blob):
                rel = int.from_bytes(blob[pos + 1:pos + 5], 'little', signed=True)
                target = start + pos + 5 + rel
                if start <= target < end:
                    targets.add(target)
                pos = blob.find(b'\xe8', pos + 1)
        return targets

    def section(self, va):
        for name, start, end, code in self.sections:
            if start <= va < end:
                return name, code
        return None, False

    def is_function_start(self, va):
        if self.data is None:
            return va % 16 == 0
        if va in self.calls:
            return True
        if va % 16:
            return False
        off = va - self.base
        prev = self.data[off - 1]
        return prev in (0xCC, 0xC3) or self.data[off - 3] == 0xC2


def comment_blocks(lines):
    """Yield (comment text, [(offset, line number)], code of the first line) for each comment block."""
    in_block = False
    block = None  # [parts, offsets, first code, length]
    for lineno, line in enumerate(lines, 1):
        code, comment = [], []
        i, n = 0, len(line)
        in_str = None
        while i < n:
            c = line[i]
            if in_block:
                end = line.find('*/', i)
                if end == -1:
                    comment.append(line[i:])
                    i = n
                else:
                    comment.append(line[i:end])
                    in_block = False
                    i = end + 2
                continue
            if in_str:
                code.append(c)
                if c == '\\':
                    code.append(line[i + 1:i + 2])
                    i += 2
                    continue
                if c == in_str:
                    in_str = None
                i += 1
                continue
            if c in '"\'':
                in_str = c
                code.append(c)
                i += 1
            elif line.startswith('//', i):
                comment.append(line[i + 2:])
                i = n
            elif line.startswith('/*', i):
                in_block = True
                i += 2
            else:
                code.append(c)
                i += 1
        code_text = ''.join(code).strip()
        comment_text = ' '.join(comment).rstrip('\n')
        if not comment:
            if block:
                yield block[0], block[1], block[2]
                block = None
            continue
        if block and code_text:
            yield block[0], block[1], block[2]
            block = None
        if block is None:
            block = ['', [], code_text]
        if block[0]:
            block[0] += '\n'
        block[1].append((len(block[0]), lineno))
        block[0] += comment_text
    if block:
        yield block[0], block[1], block[2]


def line_at(offsets, pos):
    lineno = offsets[0][1]
    for off, ln in offsets:
        if off > pos:
            break
        lineno = ln
    return lineno


def name_candidates(text, start, end):
    """Names put next to the address at text[start:end]: list of (name, strong)."""
    pre = text[max(0, start - 120):start]
    pre = re.sub(r'\bSP\s+$', '', pre)
    post = text[end:end + 120]
    post = re.sub(r'^\s*\+\s*0x[0-9A-Fa-f]+', '', post)
    found = []
    for pattern, strong in ((r'(' + IDENT + r')\s*\(\s*$', True),        # Name (SP 0x...
                            (r'(' + IDENT + r')\s+$', True),              # SP Name 0x...  /  -> Name 0x...
                            (r'\(\s*(' + IDENT + r')\s*,\s*$', True)):    # (Name, SP 0x...
        m = re.search(pattern, pre)
        if m and not re.search(r"\b(?:KB|MP)(?:'s)?\s+$", pre[:m.start(1)]):
            found.append((m.group(1), strong))
    for pattern in (r"^\s*=\s*(" + IDENT + r")\b(?!')",                    # 0x... = Name
                    r'^\s*,\s*(' + IDENT + r')\s*\)'):                     # (0x..., Name)
        m = re.search(pattern, post)
        if m:
            found.append((m.group(1), False))
    return [(n, s) for n, s in found if n not in NOT_NAMES and not CONST_RE.match(n) and not PLACEHOLDER_RE.match(n)]


def main():
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--src', default=os.path.join(here, '..', 'bo1-zombies-baseline', 'src'))
    ap.add_argument('--exe', default=RETAIL_EXE)
    ap.add_argument('--no-exe', action='store_true', help='use built-in sections and 16-byte alignment')
    ap.add_argument('--out', default=os.path.join(here, 'map'))
    args = ap.parse_args()

    exe = None if args.no_exe else args.exe
    if exe and not os.path.isfile(exe):
        print(f'exe not found ({exe}), using built-in sections', file=sys.stderr)
        exe = None
    secs = Sections(exe)
    src = os.path.abspath(args.src)
    root = os.path.dirname(src)

    files = []
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames.sort()
        for fn in sorted(filenames):
            if fn.lower().endswith(SOURCE_EXTS):
                files.append(os.path.join(dirpath, fn))

    # Every dvar name the client registers or defaults, to tell dvars from other lowercase names.
    texts = {}
    known_dvars = set()
    for path in files:
        with open(path, encoding='utf-8', errors='replace') as f:
            texts[path] = f.read()
        known_dvars.update(DVAR_REG_RE.findall(texts[path]))

    funcs = collections.defaultdict(lambda: {'names': collections.defaultdict(list), 'src': []})
    globs = collections.defaultdict(lambda: {'names': collections.defaultdict(list), 'src': []})
    dvars = collections.defaultdict(list)       # (name, address, ref) -> sources
    sites = collections.defaultdict(lambda: {'ctx': [], 'src': []})
    unlabelled = collections.defaultdict(lambda: {'kind': '', 'names': [], 'src': []})
    counts = collections.Counter()

    for path in files:
        rel = os.path.relpath(path, root).replace(os.sep, '/')
        for text, offsets, first_code in comment_blocks(texts[path].splitlines()):
            matches = list(ADDR_RE.finditer(text))
            if not matches:
                continue
            # A trailing comment on a function's declaration or definition line: a weak name, used only
            # when the comment cites one function start.
            decl_here = declared_function(first_code) if first_code else None
            block_starts = {int(x.group(1), 16) for x in matches
                            if secs.section(int(x.group(1), 16))[1] and secs.is_function_start(int(x.group(1), 16))}
            labels = [(m.start(), 'SP') for m in SP_LABEL_RE.finditer(text)]
            labels += [(m.start(), 'MP') for m in MP_LABEL_RE.finditer(text)]
            labels.sort()
            prev = None  # (end, context name) of the previous address, for lists
            for m in matches:
                va = int(m.group(1), 16)
                sec, is_code = secs.section(va)
                # .data runs to 0x0466xxxx, so flag masks (0x02000000, 0x0200C000) land in it: a page-aligned
                # value with at most three bits set is taken as a constant, not an address.
                if sec is not None and not is_code and va & 0xFFF == 0 and bin(va).count('1') <= 3:
                    sec = None
                if sec is None:
                    counts['not an address'] += 1
                    prev = None
                    continue
                label = None
                for pos, lab in labels:
                    if pos < m.start():
                        label = lab
                lineno = line_at(offsets, m.start())
                source = f'{rel}:{lineno}'
                cands = name_candidates(text, m.start(), m.end())
                in_list = prev is not None and LIST_GAP_RE.match(text[prev[0]:m.start()] or ' ')
                ctx = prev[1] if in_list else None
                func_names = [(n, s) for n, s in cands if FUNC_NAME_RE.match(n) and n not in known_dvars]
                own = func_names[0][0] if func_names else None
                prev = (m.end(), own or ctx)
                addr = f'0x{va:08X}'

                # The dvar this citation is about: a name next to the address, or one the line's code names.
                # A plain word ("name") next to an address is prose, not the dvar of that name.
                dvar = next((n for n, s in cands if n in known_dvars and re.search(r'[_A-Z0-9]', n)), None)
                if dvar is None and offsets[0][1] == lineno:
                    q = [n for n in DVAR_REG_RE.findall(first_code) + DVAR_USE_RE.findall(first_code)
                         if n in known_dvars]
                    dvar = q[0] if q else None
                start = is_code and secs.is_function_start(va)

                if label != 'SP':
                    counts['MP' if label == 'MP' else 'unlabelled'] += 1
                    if label is None:
                        u = unlabelled[addr]
                        u['kind'] = 'function' if start else ('code' if is_code else sec)
                        u['names'] += [n for n, s in (func_names if is_code else cands)]
                        u['src'].append(source)
                    continue
                counts['SP'] += 1
                if is_code and start:
                    f = funcs[addr]
                    f['src'].append(source)
                    names = list(func_names)
                    if not names and len(block_starts) == 1:
                        decl = decl_here if offsets[0][1] == lineno else None
                        if decl:
                            # The client marks its ports of SP functions with _SP; the SP function is the base name.
                            names = [(re.sub(r'_SP$', '', decl), False)]
                    for n, strong in names:
                        f['names'][n].append(strong)
                elif is_code and dvar:
                    dvars[(dvar, addr, 'code')].append(source)
                elif is_code:
                    s = sites[addr]
                    s['src'].append(source)
                    if own or ctx:
                        s['ctx'].append(own or ctx)
                elif dvar:
                    dvars[(dvar, addr, sec)].append(source)
                else:
                    g = globs[addr]
                    g['src'].append(source)
                    g['sec'] = sec
                    names = [(n, s) for n, s in cands if GLOBAL_NAME_RE.match(n)]
                    if not names and offsets[0][1] == lineno and first_code:
                        d = GLOBAL_DECL_RE.match(first_code)
                        if d:
                            names = [(d.group(1), False)]
                    for n, strong in names:
                        g['names'][n].append(strong)

    os.makedirs(args.out, exist_ok=True)
    conflicts = []

    def resolve(addr, entry, kind):
        names = entry['names']
        if not names:
            return '', ''
        if len(names) > 1:
            conflicts.append((kind, addr, names, entry['src']))
            return '', ''
        name, strengths = next(iter(names.items()))
        strong = sum(strengths)
        return name, 'high' if strong >= 2 else 'medium' if strong == 1 else 'low'

    def srcs(lst):
        return '; '.join(dict.fromkeys(lst))

    def key(a):
        return int(a, 16)

    by_name = collections.defaultdict(set)
    with open(os.path.join(args.out, 'functions.csv'), 'w', newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        w.writerow(['address', 'size', 'name', 'confidence', 'purpose', 'status', 'source'])
        for addr in sorted(funcs, key=key):
            name, conf = resolve(addr, funcs[addr], 'function')
            if name:
                by_name[name].add(addr)
            counts['functions named' if name else 'functions unnamed'] += 1
            w.writerow([addr, '', name, conf, '', 'todo', srcs(funcs[addr]['src'])])

    with open(os.path.join(args.out, 'globals.csv'), 'w', newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        w.writerow(['address', 'section', 'name', 'confidence', 'source'])
        for addr in sorted(globs, key=key):
            name, conf = resolve(addr, globs[addr], 'global')
            w.writerow([addr, globs[addr]['sec'], name, conf, srcs(globs[addr]['src'])])

    with open(os.path.join(args.out, 'dvars.csv'), 'w', newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        w.writerow(['address', 'name', 'ref', 'source'])
        for (name, addr, ref) in sorted(dvars, key=lambda k: (key(k[1]), k[0])):
            w.writerow([addr, name, ref, srcs(dvars[(name, addr, ref)])])

    with open(os.path.join(args.out, 'code_refs.csv'), 'w', newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        w.writerow(['address', 'in_function', 'source'])
        for addr in sorted(sites, key=key):
            ctx = ' | '.join(dict.fromkeys(sites[addr]['ctx']))
            w.writerow([addr, ctx, srcs(sites[addr]['src'])])

    with open(os.path.join(args.out, 'unlabelled.csv'), 'w', newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        w.writerow(['address', 'kind', 'names_nearby', 'source'])
        for addr in sorted(unlabelled, key=key):
            u = unlabelled[addr]
            w.writerow([addr, u['kind'], ' | '.join(dict.fromkeys(u['names'])), srcs(u['src'])])

    dup_names = {n: a for n, a in by_name.items() if len(a) > 1}
    with open(os.path.join(args.out, 'conflicts.md'), 'w', encoding='utf-8') as f:
        f.write('# Conflicts\n\nGenerated by tools/seed_from_client.py. These are left unnamed in the CSVs '
                'until checked against the exe.\n\n## One address, several names\n\n')
        if not conflicts:
            f.write('None.\n')
        for kind, addr, names, src in sorted(conflicts, key=lambda c: key(c[1])):
            f.write(f'### {addr} ({kind})\n\n')
            for n, strengths in sorted(names.items()):
                f.write(f'- `{n}`: {len(strengths)} citation(s), {sum(strengths)} adjacent\n')
            f.write(f'- cited at: {srcs(src)}\n\n')
        f.write('\n## One name, several function addresses\n\n')
        if not dup_names:
            f.write('None.\n')
        for n in sorted(dup_names):
            f.write(f'- `{n}`: {", ".join(sorted(dup_names[n], key=key))}\n')

    # Confirmed names recorded with tools/book.py win over everything generated here.
    import book
    clashes = book.apply_manual(quiet=True)
    counts['manual entries'] = len(book.load_manual())

    counts['globals'] = len(globs)
    counts['dvar refs'] = len(dvars)
    counts['dvars'] = len({k[0] for k in dvars})
    counts['code refs'] = len(sites)
    counts['unlabelled addresses'] = len(unlabelled)
    counts['address conflicts'] = len(conflicts)
    counts['name conflicts'] = len(dup_names)
    print(f'exe: {exe or "not read (built-in sections, 16-byte alignment)"}')
    for k in ('SP', 'MP', 'unlabelled', 'not an address', 'functions named', 'functions unnamed', 'globals',
              'dvars', 'dvar refs', 'code refs', 'unlabelled addresses', 'address conflicts', 'name conflicts',
              'manual entries'):
        print(f'{k:22} {counts[k]}')


if __name__ == '__main__':
    main()
