// Export per-function match features as JSON lines, for tools/match_client.py.
//
// One line per function: {"a": entry, "n": name, "src": symbol source, "thunk": target or null,
//   "size": body bytes, "ins": instruction count, "blocks": basic blocks,
//   "calls": [callee entry, in call order], "str": [strings referenced],
//   "imp": [imported functions called], "ro": [4-byte read-only constants referenced, as hex],
//   "tab": [strings paired with a pointer to this function in a data table]}
// Usage (headless post script): ExportFeatures.java <out.jsonl>
//@category Export

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlockIterator;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;

import java.io.*;
import java.util.*;

public class ExportFeatures extends GhidraScript {

    private static String esc(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20 || c > 0x7e) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        return b.append('"').toString();
    }

    private static String list(List<String> items, boolean quote) {
        StringBuilder b = new StringBuilder("[");
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) b.append(',');
            b.append(quote ? esc(items.get(i)) : items.get(i));
        }
        return b.append(']').toString();
    }

    private static String hex(Address a) {
        return "\"0x" + String.format("%08X", a.getOffset()) + "\"";
    }

    private String stringAt(Address to) {
        Data d = getDataAt(to);
        if (d == null) d = getDataContaining(to);
        if (d != null && d.hasStringValue()) {
            Object v = d.getValue();
            return v == null ? null : v.toString();
        }
        // A pointer to a string (string tables).
        if (d != null && d.isPointer() && d.getValue() instanceof Address) {
            Data s = getDataAt((Address) d.getValue());
            if (s != null && s.hasStringValue() && s.getValue() != null) return s.getValue().toString();
        }
        return null;
    }

    @Override
    public void run() throws Exception {
        String out = getScriptArgs()[0];
        Listing listing = currentProgram.getListing();
        ReferenceManager rm = currentProgram.getReferenceManager();
        BasicBlockModel bbm = new BasicBlockModel(currentProgram);
        int n = 0;
        try (PrintWriter w = new PrintWriter(new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(out), "UTF-8")))) {
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                if (monitor.isCancelled()) break;
                if (f.isExternal()) continue;
                List<String> calls = new ArrayList<>(), strs = new ArrayList<>(), imps = new ArrayList<>(),
                        ro = new ArrayList<>();
                int ins = 0;
                for (Instruction in : listing.getInstructions(f.getBody(), true)) {
                    ins++;
                    for (Reference r : rm.getReferencesFrom(in.getAddress())) {
                        Address to = r.getToAddress();
                        RefType t = r.getReferenceType();
                        if (to.isExternalAddress()) {
                            Symbol s = getSymbolAt(to);
                            if (s != null) imps.add(s.getName());
                            continue;
                        }
                        if (t.isCall()) {
                            Function callee = getFunctionAt(to);
                            if (callee != null && callee.isExternal()) imps.add(callee.getName());
                            else calls.add("0x" + String.format("%08X", to.getOffset()));
                            continue;
                        }
                        if (t.isFlow() || !to.isMemoryAddress()) continue;
                        // call [IAT entry]
                        Symbol sym = getSymbolAt(to);
                        Function ext = getFunctionAt(to);
                        if (ext != null && ext.isThunk() && ext.getThunkedFunction(true).isExternal()) {
                            imps.add(ext.getThunkedFunction(true).getName());
                            continue;
                        }
                        Data d = getDataAt(to);
                        if (d != null && d.isPointer() && d.getValue() instanceof Address) {
                            Address pv = (Address) d.getValue();
                            if (pv.isExternalAddress()) {
                                Symbol es = getSymbolAt(pv);
                                if (es != null) { imps.add(es.getName()); continue; }
                            }
                        }
                        if (sym != null && sym.isExternalEntryPoint()) continue;
                        String s = stringAt(to);
                        if (s != null) { strs.add(s); continue; }
                        MemoryBlock mb = getMemoryBlock(to);
                        if (mb != null && !mb.isWrite() && !mb.isExecute()) {
                            try {
                                ro.add(String.format("%08x", getInt(to)));
                            } catch (Exception e) { /* unreadable */ }
                        }
                    }
                }
                // Pointer tables: a data pointer to this function with a string pointer just before it
                // ({ "name", fn } entries such as script command tables).
                List<String> tab = new ArrayList<>();
                for (Reference r : rm.getReferencesTo(f.getEntryPoint())) {
                    Address from = r.getFromAddress();
                    MemoryBlock mb = getMemoryBlock(from);
                    if (mb == null || mb.isExecute() || from.getOffset() < 4) continue;
                    try {
                        Address prev = toAddr(getInt(from.subtract(4)) & 0xffffffffL);
                        Data s = getDataAt(prev);
                        if (s != null && s.hasStringValue() && s.getValue() != null) tab.add(s.getValue().toString());
                    } catch (Exception e) { /* not a pointer */ }
                }
                int blocks = 0;
                CodeBlockIterator it = bbm.getCodeBlocksContaining(f.getBody(), monitor);
                while (it.hasNext()) { it.next(); blocks++; }
                Function th = f.isThunk() ? f.getThunkedFunction(false) : null;
                w.print("{\"a\":" + hex(f.getEntryPoint()));
                w.print(",\"n\":" + esc(f.getName(true)));
                w.print(",\"src\":" + esc(f.getSymbol().getSource().toString()));
                w.print(",\"thunk\":" + (th == null ? "null" : (th.isExternal() ? esc("ext:" + th.getName())
                        : hex(th.getEntryPoint()))));
                w.print(",\"size\":" + f.getBody().getNumAddresses());
                w.print(",\"ins\":" + ins + ",\"blocks\":" + blocks);
                w.print(",\"calls\":" + list(calls, true));
                w.print(",\"str\":" + list(strs, true));
                w.print(",\"imp\":" + list(imps, true));
                w.print(",\"ro\":" + list(ro, true));
                w.print(",\"tab\":" + list(tab, true));
                w.println("}");
                n++;
            }
        }
        println("ExportFeatures: " + n + " functions -> " + out);
    }
}
