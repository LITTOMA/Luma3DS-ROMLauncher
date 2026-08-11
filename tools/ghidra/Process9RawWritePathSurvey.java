// Decompile the Process9 call chain that reaches the raw NCCH IFile +0x3c slot.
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

public class Process9RawWritePathSurvey extends GhidraScript {
    private static final String[] ADDRESSES = {
        "0804E260", "0807784C", "0805C4D8", "0805C760",
        "08053048", "0806B2B0", "0806C4B4", "08056E24",
        "0806EAD8", "080683EC", "08068426"
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException(
                "usage: Process9RawWritePathSurvey.java <output-file>");
        }

        FunctionManager functions = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();
        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        decompiler.setSimplificationStyle("decompile");
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("failed to open program in decompiler");
        }

        Set<Function> targets = new LinkedHashSet<>();
        for (String text : ADDRESSES) {
            Address address = toAddr(text);
            Function function = functions.getFunctionContaining(address);
            if (function != null) {
                targets.add(function);
                targets.addAll(function.getCallingFunctions(monitor));
                for (Function caller : function.getCallingFunctions(monitor)) {
                    targets.addAll(caller.getCallingFunctions(monitor));
                }
            }
        }

        List<Function> ordered = new ArrayList<>(targets);
        ordered.sort(Comparator.comparing(Function::getEntryPoint));
        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            out.println("Process9 raw NCCH +0x3c path survey");
            out.println("program=" + currentProgram.getName());
            for (Function function : ordered) {
                printFunction(out, function, listing, decompiler);
            }
        } finally {
            decompiler.dispose();
        }
    }

    private void printFunction(PrintWriter out, Function function, Listing listing,
            DecompInterface decompiler) throws Exception {
        out.println();
        out.println("============================================================");
        out.println("function=" + describe(function) + " body=" + function.getBody());
        out.println("callers=" + formatFunctions(function.getCallingFunctions(monitor)));
        out.println("callees=" + formatFunctions(function.getCalledFunctions(monitor)));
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
