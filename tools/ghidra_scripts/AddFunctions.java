// Headless script: disassemble and create a function at each address listed in a file (one hex address
// a line), where Ghidra has none. For starts that analysis misses because only pointer tables reach them.
// Usage: AddFunctions.java <addresses.txt>
//@category Functions

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

import java.nio.file.Files;
import java.nio.file.Paths;

public class AddFunctions extends GhidraScript {
    @Override
    public void run() throws Exception {
        int made = 0, had = 0, failed = 0;
        for (String line : Files.readAllLines(Paths.get(getScriptArgs()[0]))) {
            line = line.trim();
            if (line.isEmpty()) continue;
            Address a = toAddr(Long.parseLong(line.replaceFirst("^0[xX]", ""), 16));
            if (getFunctionAt(a) != null) { had++; continue; }
            if (getInstructionAt(a) == null) {
                if (getDataAt(a) != null || getInstructionContaining(a) != null) { failed++; continue; }
                disassemble(a);
            }
            Function f = createFunction(a, null);
            if (f != null) made++; else failed++;
        }
        println("AddFunctions: " + made + " created, " + had + " existed, " + failed + " failed");
    }
}
