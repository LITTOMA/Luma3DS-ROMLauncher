// Survey the Process9 svcBreak crash observed at 0x08085c50.
// @category Nintendo3DS

import java.io.File;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Comparator;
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

public class Process9Crash85C50Survey extends GhidraScript {
    private static final String[][] TARGETS = {
        {"08085C50", "svcBreak"},
        {"08028A26", "direct caller from dump LR"},
        {"0802C9BC", "dump r12 Thumb function"},
        {"08061C04", "stack return 0"},
        {"0802A026", "stack return 1"},
        {"08029122", "stack return 2"},
        {"08028734", "stack return 3"},
        {"08085520", "stack return 4"},
        {"0804CC38", "stack return 5"},
        {"0806D058", "archive backend creator"},
        {"0806E444", "archive backend initializer"},
        {"0806E5C4", "archive backend acquire parser"},
        {"0806EA74", "archive backend destructor"},
        {"0806C4FC", "state acquire parser"},
        {"0806C588", "state release parser"}
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) throw new IllegalArgumentException(
            "usage: Process9Crash85C50Survey.java <output-file>");

        File output = new File(args[0]);
        FunctionManager fm = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();
        ReferenceManager rm = currentProgram.getReferenceManager();
        DecompInterface dec = new DecompInterface();
        dec.toggleCCode(true);
        dec.toggleSyntaxTree(true);
        dec.setSimplificationStyle("decompile");
        if (!dec.openProgram(currentProgram)) throw new IllegalStateException("decompiler open failed");

        try (PrintWriter out = new PrintWriter(output, "UTF-8")) {
            out.println("Process9 crash 0x08085c50 survey");
            for (String[] target : TARGETS) {
                Address requested = toAddr(target[0]);
                Function f = fm.getFunctionContaining(requested);
                out.println();
                out.println("============================================================");
                out.println(target[1] + " requested=" + requested);
                if (f == null) {
                    out.println("function=NOT_DISCOVERED");
                    continue;
                }
                out.println("function=" + f.getName() + " entry=" + f.getEntryPoint() +
                    " body=" + f.getBody());
                out.println("callers=" + formatFunctions(f.getCallingFunctions(monitor)));
                out.println("callees=" + formatFunctions(f.getCalledFunctions(monitor)));
                out.println("--- references to entry ---");
                ReferenceIterator refs = rm.getReferencesTo(f.getEntryPoint());
                while (refs.hasNext()) {
                    Reference ref = refs.next();
                    Function owner = fm.getFunctionContaining(ref.getFromAddress());
                    out.println("from=" + ref.getFromAddress() + " type=" + ref.getReferenceType() +
                        " owner=" + (owner == null ? "(none)" : owner.getName() + "@" + owner.getEntryPoint()));
                }
                out.println("--- disassembly ---");
                InstructionIterator instructions = listing.getInstructions(f.getBody(), true);
                while (instructions.hasNext()) {
                    Instruction instruction = instructions.next();
                    out.printf("%s  %s%n", instruction.getAddress(), instruction.toString());
                }
                out.println("--- decompile ---");
                DecompileResults result = dec.decompileFunction(f, 180, monitor);
                if (!result.decompileCompleted() || result.getDecompiledFunction() == null) {
                    out.println("decompile_error=" + result.getErrorMessage());
                } else {
                    out.println(result.getDecompiledFunction().getC());
                }
            }
        } finally {
            dec.dispose();
        }
        println("Process9 crash survey written to " + output.getAbsolutePath());
    }

    private String formatFunctions(Set<Function> functions) {
        List<Function> sorted = new ArrayList<>(functions);
        sorted.sort(Comparator.comparing(Function::getEntryPoint));
        StringBuilder result = new StringBuilder();
        for (Function f : sorted) {
            if (result.length() != 0) result.append(", ");
            result.append(f.getName()).append('@').append(f.getEntryPoint());
        }
        return result.length() == 0 ? "(none)" : result.toString();
    }
}
