// Locate and decompile every Process9 producer of FS Result 0xC92044E6.
// @category Nintendo3DS

import java.io.File;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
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

public class Process9Result44E6Survey extends GhidraScript {
    private static final String[] LITERALS = {
        "08067CA8", "0806EAD4", "0806EAFC", "0806EB14", "08079068",
        "0807BFE4", "08082678", "080826E0", "08082780", "080828F0",
        "0808295C", "080829C4", "08082A64", "08082E54", "08083188",
        "08083240", "080832BC", "08083608", "080836C0", "0808373C"
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException(
                "usage: Process9Result44E6Survey.java <output-file>");
        }

        File output = new File(args[0]);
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

        Set<Function> targets = new LinkedHashSet<>();
        try (PrintWriter out = new PrintWriter(output, "UTF-8")) {
            out.println("Process9 FS Result 0xC92044E6 survey");
            out.println("program=" + currentProgram.getName());

            for (String literalText : LITERALS) {
                Address literal = toAddr(literalText);
                out.println();
                out.println("============================================================");
                out.printf("literal=%s value=%08x%n", literal, getInt(literal));
                ReferenceIterator refs = references.getReferencesTo(literal);
                if (!refs.hasNext()) out.println("(no references)");
                while (refs.hasNext()) {
                    Reference ref = refs.next();
                    Function owner = functions.getFunctionContaining(ref.getFromAddress());
                    out.println("from=" + ref.getFromAddress() + " type=" +
                        ref.getReferenceType() + " owner=" + describe(owner));
                    if (owner != null) targets.add(owner);
                }
            }

            List<Function> ordered = new ArrayList<>(targets);
            ordered.sort(Comparator.comparing(Function::getEntryPoint));
            for (Function function : ordered) {
                printFunction(out, function, functions, listing, references, decompiler);
            }
        } finally {
            decompiler.dispose();
        }
        println("Process9 0xC92044E6 survey written to " + output.getAbsolutePath());
    }

    private void printFunction(PrintWriter out, Function function,
            FunctionManager functions, Listing listing, ReferenceManager references,
            DecompInterface decompiler) throws Exception {
        out.println();
        out.println("============================================================");
        out.println("function=" + describe(function) + " body=" + function.getBody());
        out.println("callers=" + formatFunctions(function.getCallingFunctions(monitor)));
        out.println("callees=" + formatFunctions(function.getCalledFunctions(monitor)));
        out.println("--- references to entry ---");
        ReferenceIterator refs = references.getReferencesTo(function.getEntryPoint());
        while (refs.hasNext()) {
            Reference ref = refs.next();
            Function owner = functions.getFunctionContaining(ref.getFromAddress());
            out.println("from=" + ref.getFromAddress() + " type=" +
                ref.getReferenceType() + " owner=" + describe(owner));
        }
        out.println("--- disassembly ---");
        InstructionIterator instructions = listing.getInstructions(function.getBody(), true);
        while (instructions.hasNext()) {
            Instruction instruction = instructions.next();
            out.println(instruction.getAddress() + "  " + instruction);
        }
        DecompileResults result = decompiler.decompileFunction(function, 180, monitor);
        out.println("--- decompile ---");
        if (!result.decompileCompleted() || result.getDecompiledFunction() == null) {
            out.println("decompile_error=" + result.getErrorMessage());
        } else {
            out.println(result.getDecompiledFunction().getC());
        }
    }

    private String describe(Function function) {
        return function == null ? "(none)" :
            function.getName() + "@" + function.getEntryPoint();
    }

    private String formatFunctions(Set<Function> functions) {
        List<Function> sorted = new ArrayList<>(functions);
        sorted.sort(Comparator.comparing(Function::getEntryPoint));
        StringBuilder result = new StringBuilder();
        for (Function function : sorted) {
            if (result.length() != 0) result.append(", ");
            result.append(describe(function));
        }
        return result.length() == 0 ? "(none)" : result.toString();
    }
}
