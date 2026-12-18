// Write the pseudocode of every non-external function of the current
// program to OUTDIR/<program name>.c, with each function's entry address.
//
// Script arguments: OUTDIR
//@category Firmware

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

public class DumpAll extends GhidraScript {
    @Override
    public void run() throws Exception {
        String outDir = getScriptArgs()[0];
        File out = new File(outDir, currentProgram.getName() + ".c");
        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        int n = 0;
        try (BufferedWriter w = new BufferedWriter(new FileWriter(out))) {
            FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
            while (it.hasNext() && !monitor.isCancelled()) {
                Function f = it.next();
                if (f.isExternal() || f.isThunk()) {
                    continue;
                }
                DecompileResults r = di.decompileFunction(f, 60, monitor);
                w.write("// ==== " + f.getName() + " @ " + f.getEntryPoint() + "\n");
                if (r != null && r.decompileCompleted()) {
                    w.write(r.getDecompiledFunction().getC());
                } else {
                    w.write("// decompile failed\n");
                }
                w.write("\n");
                n++;
            }
        }
        di.dispose();
        println("DumpAll: " + n + " functions -> " + out);
    }
}
