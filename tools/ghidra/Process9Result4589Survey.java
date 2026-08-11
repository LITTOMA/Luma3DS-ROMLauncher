// Locate and decompile every Process9 producer of FS Result 0xD9004589.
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

public class Process9Result4589Survey extends GhidraScript {
    private static final String[] LITERALS = {
        "08050D34", "08068384", "0806E83C"
    };

    private static final String[] NEARBY = {
        "0802EBA0", "08050C80", "08064778", "080646E6", "0806471C", "0806473A",
        "0806475C", "08064770", "08064780", "08064788", "080682C0",
        "0806E780", "0806E840", "0806E9E0", "080615AA",
        "0806C384", "0806C658", "0806CFFC", "0806DA28", "0806E444",
        "0806F840", "0806F854", "0806B7C8", "0806BA20",
        "0806BAE0",
        "08082274", "08059388",
        "08076934", "080769FC", "08076BBC", "08076BD0", "08076F86",
        "08076C1C"
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException(
                "usage: Process9Result4589Survey.java <output-file>");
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
            out.println("Process9 FS Result 0xD9004589 survey");
            out.println("program=" + currentProgram.getName());
            out.println("range=" + currentProgram.getMinAddress() + ".." +
                currentProgram.getMaxAddress());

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

            for (String addressText : NEARBY) {
                Function function = functions.getFunctionContaining(toAddr(addressText));
                if (function != null) targets.add(function);
            }

            List<Function> ordered = new ArrayList<>(targets);
            ordered.sort(Comparator.comparing(Function::getEntryPoint));
            for (Function function : ordered) {
                printFunction(out, function, functions, listing, references, decompiler);
            }

            out.println();
            out.println("============================================================");
            out.println("all instructions mentioning virtual slot 0xa0");
            InstructionIterator all = listing.getInstructions(true);
            while (all.hasNext()) {
                Instruction instruction = all.next();
                String text = instruction.toString().toLowerCase();
                if (!text.contains("#0xa0") && !text.contains("0xa0]")) continue;
                Function owner = functions.getFunctionContaining(instruction.getAddress());
                out.println(instruction.getAddress() + "  " + instruction +
                    " owner=" + describe(owner));
            }
        } finally {
            decompiler.dispose();
        }
        println("Process9 0xD9004589 survey written to " + output.getAbsolutePath());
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
            StringBuilder fromRefs = new StringBuilder();
            for (Reference reference : instruction.getReferencesFrom()) {
                if (fromRefs.length() != 0) fromRefs.append(", ");
                fromRefs.append(reference.getReferenceType()).append("->")
                    .append(reference.getToAddress());
            }
            out.printf("%s  %-34s", instruction.getAddress(), instruction.toString());
            if (fromRefs.length() != 0) out.print(" ; " + fromRefs);
            out.println();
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
