// Headless pre script: point the PDB analyzer at a PDB file before analysis.
// Usage: -preScript SetPdbFile.java <path to .pdb>
//@category Import

import ghidra.app.plugin.core.analysis.PdbUniversalAnalyzer;
import ghidra.app.script.GhidraScript;

import java.io.File;

public class SetPdbFile extends GhidraScript {
    @Override
    public void run() throws Exception {
        File pdb = new File(getScriptArgs()[0]);
        if (!pdb.isFile()) throw new IllegalArgumentException("no PDB at " + pdb);
        PdbUniversalAnalyzer.setPdbFileOption(currentProgram, pdb);
        println("SetPdbFile: " + pdb);
    }
}
