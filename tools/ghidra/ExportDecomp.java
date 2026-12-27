import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;

public class ExportDecomp extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outPath = args.length > 0 ? args[0] : getProgram().getExecutablePath();
        File outDir = new File(outPath);
        outDir.mkdirs();
        File cFile = new File(outDir, "decompiled.c");
        File fFile = new File(outDir, "functions.tsv");
        BufferedWriter cWriter = null;
        BufferedWriter fWriter = null;
        DecompInterface decomp = new DecompInterface();
        try {
            cWriter = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(cFile), StandardCharsets.UTF_8));
            fWriter = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(fFile), StandardCharsets.UTF_8));
            decomp.openProgram(currentProgram);
            FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
            int maxFuncs = 6000;
            int decompiled = 0;
            int total = 0;
            while (it.hasNext()) {
                if (monitor.isCancelled()) {
                    break;
                }
                Function fn = it.next();
                total += 1;
                long size = fn.getBody().getNumAddresses();
                fWriter.write(fn.getEntryPoint().toString() + "\t" + fn.getName() + "\t" + Long.toString(size) + "\n");
                if (!fn.isExternal() && decompiled < maxFuncs) {
                    DecompileResults res = decomp.decompileFunction(fn, 20, monitor);
                    if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                        cWriter.write("// ===== " + fn.getName() + " @ " + fn.getEntryPoint().toString() + " =====\n");
                        cWriter.write(res.getDecompiledFunction().getC());
                        cWriter.write("\n\n");
                        decompiled += 1;
                    }
                }
            }
            cWriter.flush();
            fWriter.flush();
            println("ExportDecomp OK: functions=" + Integer.toString(total) + " decompiled=" + Integer.toString(decompiled));
        } finally {
            if (decomp != null) {
                decomp.dispose();
            }
            if (cWriter != null) {
                cWriter.close();
            }
            if (fWriter != null) {
                fWriter.close();
            }
        }
    }
}
