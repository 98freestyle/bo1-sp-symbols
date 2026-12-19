# BO1 SP Symbols
 
Function, global and dvar names for the retail Steam `BlackOps.exe` (Call of Duty: Black Ops, 2010, singleplayer and zombies), listed by address.
 
The exe loads at 0x400000 and has no relocations, so the addresses are the same on every copy of the Steam build.
 
## Files
 
| File | Contents |
|---|---|
| `map/functions.csv` | 6,093 functions, 5,305 named |
| `map/globals.csv` | 64 named globals |
| `map/dvars.csv` | 49 dvars and where they're registered |
| `map/code_refs.csv` | Addresses inside functions |
| `map/manual.csv` | 110 names confirmed by hand |
| `map/unlabelled.csv` | Known addresses with no name yet |
| `map/conflicts.md` | Addresses with more than one possible name, left unnamed |
| `map/match_eval.md` | Accuracy test of the matcher |
 
The `source` column points into the reference source the name came from, not into this repo.
 
## Confidence
 
| Level | Where the name came from | Count |
|---|---|---|
| `high` | A retail address written in the reference source, or confirmed by hand | 165 |
| `medium` | Matched by strings or call graph | 2,607 |
| `low` | Matched by neighbouring functions only | 2,533 |
 
`high` names are reliable. `medium` and `low` are automatic matches: in testing (`map/match_eval.md`) about 75% of them were right, and many of the misses were the same function under a different name. Check them in a disassembler before relying on them.
 
## How it's built
 
The reference source is [MisaDev4](https://github.com/MisaDev4)'s decompile of the game, built locally with a PDB.
 
1. `tools/seed_from_client.py` reads the retail addresses written in the reference source's comments.
2. `tools/match_client.py` loads the retail exe and the reference build into Ghidra and matches more functions by strings, call graph and neighbours.
3. `tools/book.py` records names confirmed by hand. These override everything else and are kept when the map is rebuilt.
 
## Usage
 
Needs Python 3 (`pip install -r requirements.txt`), Ghidra 12.2 in `tools/ghidra_12.2_PUBLIC`, and a JDK Ghidra supports. The tools look for the exe in the default Steam folder; set `BO1_RETAIL_EXE` to use another path.
 
```
python tools/book.py list
python tools/book.py record <address> <name> --note "<how it was confirmed>"
python tools/book.py signature <address> "<signature>"
python tools/match_client.py all
```
 
Signatures use the retail calling convention, with register arguments written IDA style (`@<reg>`).
 
`book.py` works on its own. `match_client.py` also needs the reference source built in a folder named `bo1-zombies-baseline` next to this repo.
 
## Legal
 
Not affiliated with Activision or Treyarch. Contains no game files or game code. Call of Duty and Black Ops are trademarks of Activision Publishing, Inc.
 
Released under the [MIT License](LICENSE).
 
