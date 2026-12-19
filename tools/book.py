#!/usr/bin/env python3
"""Manual entries in the symbol book: confirmed names that survive reruns of the seed and match scripts.

    python tools/book.py record <address> <name> [--kind function|global|dvar|code] [--note TEXT]
                                [--signature "C prototype"]
    python tools/book.py signature <address> "C prototype"   set (or, with "", clear) a function's signature
    python tools/book.py remove <address> [--kind ...]
    python tools/book.py apply                  lay map/manual.csv over the generated CSVs again
    python tools/book.py list

Entries live in map/manual.csv (address,kind,name,note,signature), which no script regenerates. Recording one writes it
there and applies it at once:
  function  map/functions.csv: name, confidence high, source manual (a row is added if there is none)
  global    map/globals.csv: the same
  dvar      map/dvars.csv: a row for the dvar at that address (registration site or dvar pointer), source manual
  code      map/code_refs.csv: an address inside a function; name is the containing function
tools/seed_from_client.py and tools/match_client.py apply this at the end of every run, and match_client.py
uses manual function names as seeds and never replaces them. A manual name that another address also carries
is listed in map/conflicts.md (manual section) for review.

A function entry can carry a C signature with the retail calling convention, so tools that read the book
(for example to label a Ghidra project) can show the real parameters. Mark parameters (or the return)
passed in registers IDA-style with @<reg>:
    unsigned short __usercall Zork_GetOperand@<ax>(int index@<eax>, const ZorkInstruction *ins@<ecx>)
"""

import argparse
import csv
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAP = os.path.join(HERE, 'map')
MANUAL = os.path.join(MAP, 'manual.csv')
MANUAL_FIELDS = ['address', 'kind', 'name', 'note', 'signature']
KINDS = ('function', 'global', 'dvar', 'code')

FILES = {
    'function': ('functions.csv', ['address', 'size', 'name', 'confidence', 'purpose', 'status', 'source']),
    'global': ('globals.csv', ['address', 'section', 'name', 'confidence', 'source']),
    'dvar': ('dvars.csv', ['address', 'name', 'ref', 'source']),
    'code': ('code_refs.csv', ['address', 'in_function', 'source']),
}

# Steam BlackOps.exe sections (as in seed_from_client.py), to place a new global or dvar address.
SECTIONS = [('.text', 0x00401000, 0x009A2A10), ('.rdata', 0x009A3000, 0x00B696BA),
            ('.data', 0x00B6C000, 0x0465F6C4), ('.tls', 0x04660000, 0x0466006D),
            ('.rodata', 0x04661000, 0x04661770)]

MANUAL_BEGIN = '<!-- manual: tools/book.py -->'
MANUAL_END = '<!-- end manual -->'


def norm_address(text):
    va = int(text, 16)
    return f'0x{va:08X}'


def section_of(address):
    va = int(address, 16)
    return next((name for name, lo, hi in SECTIONS if lo <= va < hi), '')


def read_csv(path):
    if not os.path.isfile(path):
        return []
    with open(path, newline='', encoding='utf-8') as f:
        return list(csv.DictReader(f))


def write_csv(path, fields, rows):
    with open(path, 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for r in sorted(rows, key=lambda r: (int(r['address'], 16), r.get('name', ''))):
            w.writerow(r)


def load_manual():
    rows = read_csv(MANUAL)
    for r in rows:
        r.setdefault('signature', '')
        r['signature'] = r['signature'] or ''
    return rows


SIG_NAME = re.compile(r'([A-Za-z_][\w:]*)\s*(?:@<\w+>)?\s*\(')


def signature_name(sig):
    """The function name a C signature declares, or None."""
    m = SIG_NAME.search(sig)
    return m.group(1) if m else None


def signatures():
    """address -> (name, signature) for every function entry that has a signature."""
    return {e['address']: (e['name'], e['signature']) for e in load_manual()
            if e['kind'] == 'function' and e['signature']}


def save_manual(entries):
    write_csv(MANUAL, MANUAL_FIELDS, entries)


def apply_manual(quiet=False):
    """Lay every manual entry over the generated CSVs. Returns the names another address also carries."""
    entries = load_manual()
    clashes = []
    for kind, (fname, fields) in FILES.items():
        path = os.path.join(MAP, fname)
        if not os.path.isfile(path):
            continue
        rows = read_csv(path)
        mine = [e for e in entries if e['kind'] == kind]
        if not mine:
            continue
        for e in mine:
            if kind == 'dvar':
                hit = [r for r in rows if r['address'] == e['address'] and r['name'] == e['name']]
                if hit:
                    hit[0]['source'] = 'manual'
                else:
                    ref = 'code' if section_of(e['address']) == '.text' else section_of(e['address'])
                    rows.append({'address': e['address'], 'name': e['name'], 'ref': ref, 'source': 'manual'})
                continue
            row = next((r for r in rows if r['address'] == e['address']), None)
            if row is None:
                row = {f: '' for f in fields}
                row['address'] = e['address']
                if kind == 'function':
                    row['status'] = 'todo'
                if kind == 'global':
                    row['section'] = section_of(e['address'])
                rows.append(row)
            if kind == 'code':
                row.update(in_function=e['name'], source='manual')
            else:
                row.update(name=e['name'], confidence='high', source='manual')
                for other in rows:
                    if other is not row and other.get('name') == e['name']:
                        clashes.append((kind, e['name'], e['address'], other['address'], other.get('confidence', ''),
                                        other.get('source', '')))
        write_csv(path, fields, rows)
    write_conflicts(clashes)
    if not quiet:
        print(f'applied {len(entries)} manual entries' + (f', {len(clashes)} name clash(es) in conflicts.md'
                                                          if clashes else ''))
    return clashes


def write_conflicts(clashes):
    path = os.path.join(MAP, 'conflicts.md')
    text = open(path, encoding='utf-8').read() if os.path.isfile(path) else '# Conflicts\n'
    text = re.sub(re.escape(MANUAL_BEGIN) + '.*?' + re.escape(MANUAL_END) + r'\n?', '', text, flags=re.S)
    sec = [MANUAL_BEGIN, '', '## Manual name also carried by another address', '']
    if clashes:
        for kind, name, mine, other, conf, src in sorted(clashes):
            sec.append(f'- `{name}` ({kind}): manual at {mine}, also at {other} ({conf or "no confidence"}, '
                       f'{src[:80]})')
    else:
        sec.append('None.')
    sec += ['', MANUAL_END]
    with open(path, 'w', encoding='utf-8') as f:
        f.write(text.rstrip('\n') + '\n\n' + '\n'.join(sec) + '\n')


def check_signature(sig, name):
    found = signature_name(sig)
    if found is None or '(' not in sig or not sig.rstrip().rstrip(';').endswith(')'):
        sys.exit(f'not a C prototype: {sig}')
    if found != name:
        sys.exit(f'the signature declares {found}, the entry is {name}')


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    sub = ap.add_subparsers(dest='cmd', required=True)
    r = sub.add_parser('record', help='record a confirmed name')
    r.add_argument('address')
    r.add_argument('name')
    r.add_argument('--kind', choices=KINDS, default='function')
    r.add_argument('--note', default='', help='where it was confirmed')
    r.add_argument('--signature', default=None, help='C prototype (functions only)')
    g = sub.add_parser('signature', help="set a function entry's signature (\"\" clears it)")
    g.add_argument('address')
    g.add_argument('signature')
    d = sub.add_parser('remove', help='remove a manual entry')
    d.add_argument('address')
    d.add_argument('--kind', choices=KINDS)
    sub.add_parser('apply', help='apply map/manual.csv to the generated CSVs')
    sub.add_parser('list', help='list the manual entries')
    args = ap.parse_args()

    entries = load_manual()
    if args.cmd == 'record':
        addr = norm_address(args.address)
        if not re.match(r'^[A-Za-z_][\w:.<>]*$', args.name):
            sys.exit(f'not a symbol name: {args.name}')
        old = [e for e in entries if e['address'] == addr and e['kind'] == args.kind
               and (args.kind != 'dvar' or e['name'] == args.name)]
        signature = args.signature
        if signature is not None and args.kind != 'function':
            sys.exit('only functions have signatures')
        if signature:
            check_signature(signature, args.name)
        for e in old:
            entries.remove(e)
            if e['name'] != args.name:
                print(f'replacing manual {args.kind} {addr} {e["name"]}')
            if signature is None and e['name'] == args.name:
                signature = e['signature']     # keep a signature already recorded for this name
        entries.append({'address': addr, 'kind': args.kind, 'name': args.name, 'note': args.note,
                        'signature': signature or ''})
        save_manual(entries)
        print(f'recorded {args.kind} {addr} {args.name}')
        apply_manual()
    elif args.cmd == 'signature':
        addr = norm_address(args.address)
        e = next((e for e in entries if e['address'] == addr and e['kind'] == 'function'), None)
        if e is None:
            sys.exit(f'no manual function entry at {addr}: record the name first '
                     f'(book.py record {addr} <name> --signature ...)')
        if args.signature:
            check_signature(args.signature, e['name'])
        e['signature'] = args.signature
        save_manual(entries)
        print(f'{"set" if args.signature else "cleared"} signature of {addr} {e["name"]}')
    elif args.cmd == 'remove':
        addr = norm_address(args.address)
        keep = [e for e in entries if not (e['address'] == addr and (args.kind is None or e['kind'] == args.kind))]
        if len(keep) == len(entries):
            sys.exit(f'no manual entry at {addr}')
        save_manual(keep)
        print(f'removed {len(entries) - len(keep)} entry(ies); rerun the seed and match scripts to restore '
              f'the generated values at {addr}')
    elif args.cmd == 'apply':
        apply_manual()
    else:
        for e in sorted(entries, key=lambda e: int(e['address'], 16)):
            print(f'{e["address"]}  {e["kind"]:8} {e["name"]:36} {e["note"]}')
            if e['signature']:
                print(f'{"":20}{e["signature"]}')


if __name__ == '__main__':
    main()
