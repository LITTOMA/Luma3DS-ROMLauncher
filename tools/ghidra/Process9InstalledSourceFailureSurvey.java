// Trace the installed-title archive failure and the narrow source-provider boundary.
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

public class Process9InstalledSourceFailureSurvey extends GhidraScript {
    private static final String[] ERROR_LITERALS = {
        "0804EDB4", "08058884", "0805F6A4", "080795CC", "08079A48"
    };

    private static final String[] TARGETS = {
        "0802CF90", "0805EA70", "0802EBA0", "0805BD6C", "0806C4FC",
        "0806F840", "0805E1E6", "0802FC60", "0802FD26",
        "0806DAEC", "0806DADC", "0806DAD4", "0806F5E4", "0806DAA8",
        "0806D058", "0806E444", "0806EA74", "0806E044", "08057134"
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("usage: Process9InstalledSourceFailureSurvey.java <output-file>");
        }

        FunctionManager fm = currentProgram.getFunctionManager();
        ReferenceManager rm = currentProgram.getReferenceManager();
        Listing listing = currentProgram.getListing();
        Set<Function> functions = new LinkedHashSet<>();

        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            out.println("Process9 installed-source failure survey");
            for (String raw : ERROR_LITERALS) {
                Address address = toAddr(raw);
                out.println();
                out.println("error_literal=" + address + " value=" + String.format("%08x", getInt(address)));
                ReferenceIterator refs = rm.getReferencesTo(address);
                while (refs.hasNext()) {
                    Reference ref = refs.next();
                    Function owner = fm.getFunctionContaining(ref.getFromAddress());
                    out.println("  from=" + ref.getFromAddress() + " type=" + ref.getReferenceType() +
                        " owner=" + (owner == null ? "(none)" : owner.getName() + "@" + owner.getEntryPoint()));
                    if (owner != null) functions.add(owner);
                }
            }

            for (String raw : TARGETS) {
                Function function = fm.getFunctionContaining(toAddr(raw));
                if (function != null) functions.add(function);
            }

            DecompInterface dec = new DecompInterface();
            dec.toggleCCode(true);
            dec.toggleSyntaxTree(true);
            dec.setSimplificationStyle("decompile");
            if (!dec.openProgram(currentProgram)) throw new IllegalStateException("decompiler open failed");
            try {
                for (Function function : functions) {
                    out.println();
                    out.println("============================================================");
                    out.println("function=" + function.getName() + " entry=" + function.getEntryPoint() +
                        " body=" + function.getBody());
                    out.println("--- disassembly ---");
                    InstructionIterator instructions = listing.getInstructions(function.getBody(), true);
                    while (instructions.hasNext()) {
                        Instruction instruction = instructions.next();
                        out.printf("%s  %s%n", instruction.getAddress(), instruction.toString());
                    }
                    out.println("--- decompile ---");
                    DecompileResults result = dec.decompileFunction(function, 180, monitor);
                    if (!result.decompileCompleted() || result.getDecompiledFunction() == null) {
                        out.println("decompile_error=" + result.getErrorMessage());
                    } else {
                        out.println(result.getDecompiledFunction().getC());
                    }
                }
            } finally {
                dec.dispose();
            }
        }
        println("Process9 installed-source failure survey complete");
    }
}
