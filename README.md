# BO1 SP Symbols

A symbol map for the retail Steam build of Call of Duty: Black Ops (2010) singleplayer, `BlackOps.exe`. It names functions, globals, dvars and code sites by their address in the retail exe, so you can read the game in a disassembler or hook it from a mod without starting from nothing.

The exe is 32-bit, loads at 0x400000 and has no relocations, so every address here is the same on every copy of the Steam build.

## What is in it

| File | Contents |
|---|---|
| `map/functions.csv` | 6,093 functions, 5,305 of them named, with size and confidence |
| `map/globals.csv` | Globals in the data sections (64 named) |
| `map/dvars.csv` | 49 dvars with the address of their registration or pointer |
| `map/code_refs.csv` | Addresses inside functions that source comments refer to |
| `map/manual.csv` | 110 names confirmed by hand, some with full signatures |
| `map/unlabelled.csv` | Cited addresses that have no name yet |
| `map/conflicts.md` | Addresses with more than one candidate name, left unnamed |
| `map/match_eval.md` | How accurate the matcher is on held-out names |

Paths in the `source` columns (such as `src/cgame/cg_weapons.cpp:7411`) refer to the reference source the names were taken from, not to this repo.

## Confidence

| Level | Meaning | Count |
|---|---|---|
| `high` | Cited by address in the reference source, or confirmed by hand (`source` is `manual`) | 165 |
| `medium` | Matched to the reference build by strings or call graph | 2,607 |
| `low` | Matched only by neighbouring functions | 2,533 |

Treat `high` names as reliable. Check `medium` and `low` names in the disassembly before relying on them.

## How it is built

The names come from a reconstructed source tree of the game (`bo1-zombies-baseline`, not included here) and its compiled build.

1. `tools/seed_from_client.py` collects the retail addresses cited in the source comments.
2. `tools/match_client.py` analyses the retail exe and the reference build in Ghidra and names further retail functions by matching strings, the call graph and neighbouring functions.
3. `tools/book.py` records names confirmed by hand. They override everything else and survive reruns.

## Using the tools

Requirements: Python 3 with `pip install -r requirements.txt`, Ghidra 12.2 unpacked in `tools/ghidra_12.2_PUBLIC`, and a JDK that Ghidra accepts. Rebuilding the map also needs the reference build next to this repo; recording names by hand does not.

```
python tools/book.py record 0x008B5DB0 Zork_GetOperand --note "where it was confirmed"
python tools/book.py signature 0x008B5DB0 "unsigned short __usercall Zork_GetOperand@<ax>(int index@<eax>, const ZorkInstruction *ins@<ecx>)"
python tools/book.py list
python tools/match_client.py all
```

Signatures use the retail calling convention, with register arguments written IDA style (`@<reg>`).

The tools look for the exe in the default Steam folder. Set `BO1_RETAIL_EXE` to use another path.

## Contributing

Corrections and new names are welcome. Open an issue or pull request with the address, the name and how you confirmed it.

## Legal

This project is not affiliated with or endorsed by Activision or Treyarch. It contains no game files or game code: only addresses, names and tools. You need your own copy of the game. Call of Duty and Black Ops are trademarks of Activision Publishing, Inc.

The tools and the map are released under the [MIT License](LICENSE).
