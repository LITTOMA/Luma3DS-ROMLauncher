// Enumerate every high-level filesystem operation that resolves a mount path.
// @category Nintendo3DS

import java.io.File;
import java.io.PrintWriter;
import java.util.LinkedHashSet;
import java.util.Set;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

public class BoundaryFsPathOpsSurvey extends GhidraScript {
    private static final long[] TARGETS = {
        0x0011F778L, // mount-name resolver
        0x00115990L, // MountArchive
        0x001156D4L, // RegisterArchive
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("usage: BoundaryFsPathOpsSurvey.java <output-file>");
        }
        FunctionManager functions = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();
        ReferenceManager references = currentProgram.getReferenceManager();
        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        decompiler.setSimplificationStyle("decompile");
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("failed to open program in decompiler");
        }

        Set<Function> selected = new LinkedHashSet<>();
        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            out.println("Boundary mount resolver callers");
            for (long raw : TARGETS) {
                Address target = toAddr(raw);
                Function fn = functions.getFunctionAt(target);
                out.println();
                out.println("TARGET " + target + " " + format(fn));
                if (fn != null) selected.add(fn);
                ReferenceIterator refs = references.getReferencesTo(target);
                while (refs.hasNext()) {
                    Reference ref = refs.next();
                    Function owner = functions.getFunctionContaining(ref.getFromAddress());
                    out.println("  ref " + ref.getFromAddress() + " type=" + ref.getReferenceType() +
                        " owner=" + format(owner));
                    if (owner != null) selected.add(owner);
                }
            }

            for (Function function : selected) {
                out.println();
                out.println("============================================================");
                out.println("FUNCTION " + format(function));
                out.println("callers=" + function.getCallingFunctions(monitor));
                out.println("callees=" + function.getCalledFunctions(monitor));
                InstructionIterator instructions = listing.getInstructions(function.getBody(), true);
                while (instructions.hasNext()) {
                    Instruction ins = instructions.next();
                    out.println(ins.getAddress() + "  " + ins);
                }
                DecompileResults result = decompiler.decompileFunction(function, 60, monitor);
                out.println("--- decompile ---");
                if (result.decompileCompleted() && result.getDecompiledFunction() != null) {
                    out.println(result.getDecompiledFunction().getC());
                } else {
                    out.println("FAILED: " + result.getErrorMessage());
                }
            }
        } finally {
            decompiler.dispose();
        }
    }

    private String format(Function function) {
        return function == null ? "<none>" : function.getName() + "@" + function.getEntryPoint();
    }
}
