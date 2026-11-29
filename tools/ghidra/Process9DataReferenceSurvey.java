// Report references to literal/data addresses and decompile their containing functions.
// Arguments: <output> <label> <address> [address ...]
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
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

public class Process9DataReferenceSurvey extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 3) {
            throw new IllegalArgumentException(
                "usage: Process9DataReferenceSurvey.java <output> <label> <address> [address ...]");
        }

        FunctionManager functions = currentProgram.getFunctionManager();
        ReferenceManager references = currentProgram.getReferenceManager();
        Set<Function> owners = new LinkedHashSet<>();

        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            out.println("label=" + args[1]);
            for (int i = 2; i < args.length; i++) {
                Address target = toAddr(args[i]);
                out.println();
                out.println("target=" + target + " value=" + word(target));
                ReferenceIterator iterator = references.getReferencesTo(target);
                boolean found = false;
                while (iterator.hasNext()) {
                    found = true;
                    Reference reference = iterator.next();
                    Function owner = functions.getFunctionContaining(reference.getFromAddress());
                    if (owner != null) owners.add(owner);
                    out.println("ref from=" + reference.getFromAddress() +
                        " type=" + reference.getReferenceType() +
                        " owner=" + describe(owner));
                }
                if (!found) out.println("ref (none)");
            }

            DecompInterface decompiler = new DecompInterface();
            decompiler.toggleCCode(true);
            decompiler.toggleSyntaxTree(true);
            decompiler.setSimplificationStyle("decompile");
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException("failed to open decompiler");
            }
            try {
                for (Function function : owners) decompile(out, decompiler, function);
            } finally {
                decompiler.dispose();
            }
        }
        println("Process9 data-reference survey written to " + args[0]);
    }

    private String word(Address address) throws Exception {
        byte[] data = getBytes(address, 4);
        long value = (data[0] & 0xffL) | ((data[1] & 0xffL) << 8) |
            ((data[2] & 0xffL) << 16) | ((data[3] & 0xffL) << 24);
        return String.format("%08X", value);
    }

    private void decompile(PrintWriter out, DecompInterface decompiler, Function function) {
        out.println();
        out.println("--- decompile " + describe(function) + " ---");
        DecompileResults result = decompiler.decompileFunction(function, 120, monitor);
        if (!result.decompileCompleted() || result.getDecompiledFunction() == null) {
            out.println("(failed: " + result.getErrorMessage() + ")");
        } else {
            out.println(result.getDecompiledFunction().getC());
        }
    }

    private String describe(Function function) {
        if (function == null) return "(none)";
        return function.getName() + "@" + function.getEntryPoint() +
            " body=" + function.getBody();
    }
}
