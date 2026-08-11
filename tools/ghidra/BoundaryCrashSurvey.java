// Decompile Boundary's ErrDisp site and the directly involved FS wrappers.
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

public class BoundaryCrashSurvey extends GhidraScript {
    private static final String[][] TARGETS = {
        {"00158FC8", "ErrDisp address inside owner"},
        {"00158F2C", "ErrDisp owner"},
        {"00160784", "first failing operation"},
        {"00115544", "recovery operation (8,8,1)"},
        {"001156D4", "archive/object initializer"},
        {"00115990", "archive/object acquire"},
        {"00161938", "fatal result recorder"},
        {"0015A450", "fatal result fallback"},
    };

    private static final String[][] RANGES = {
        {"00158F2C", "00159028", "reported error path"},
        {"00160784", "00160800", "first failing operation"},
        {"00115544", "001155BC", "recovery operation"},
        {"00161938", "00161968", "fatal result recorder"},
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException(
                "usage: BoundaryCrashSurvey.java <output-file>");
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

        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            out.println("Boundary ErrDisp 0x00158fc8 survey");
            out.println("program=" + currentProgram.getName());
            out.println("range=" + currentProgram.getMinAddress() + ".." +
                currentProgram.getMaxAddress());

            for (String[] target : TARGETS) {
                Address requested = toAddr(target[0]);
                Function function = functions.getFunctionContaining(requested);
                out.println();
                out.println("============================================================");
                out.println(target[1] + " requested=" + requested);
                if (function == null) {
                    out.println("function=NOT_DISCOVERED");
                    continue;
                }
                out.println("function=" + function.getName() + " entry=" +
                    function.getEntryPoint() + " body=" + function.getBody());
                out.println("callers=" + formatFunctions(
                    function.getCallingFunctions(monitor)));
                out.println("callees=" + formatFunctions(
                    function.getCalledFunctions(monitor)));
                out.println("--- references to entry ---");
                ReferenceIterator refs = references.getReferencesTo(
                    function.getEntryPoint());
                while (refs.hasNext()) {
                    Reference ref = refs.next();
                    Function owner = functions.getFunctionContaining(
                        ref.getFromAddress());
                    out.println("from=" + ref.getFromAddress() + " type=" +
                        ref.getReferenceType() + " owner=" +
                        (owner == null ? "(none)" : owner.getName() + "@" +
                            owner.getEntryPoint()));
                }
                out.println("--- disassembly ---");
                InstructionIterator instructions = listing.getInstructions(
                    function.getBody(), true);
                while (instructions.hasNext()) {
                    Instruction instruction = instructions.next();
                    out.printf("%s  %s%n", instruction.getAddress(),
                        instruction.toString());
                }
                DecompileResults result = decompiler.decompileFunction(
                    function, 180, monitor);
                out.println("--- decompile ---");
                if (!result.decompileCompleted() ||
                    result.getDecompiledFunction() == null) {
                    out.println("decompile_error=" + result.getErrorMessage());
                } else {
                    out.println(result.getDecompiledFunction().getC());
                }
            }

            for (String[] range : RANGES) {
                Address start = toAddr(range[0]);
                Address end = toAddr(range[1]);
                out.println();
                out.println("============================================================");
                out.println("instructions: " + range[2] + " " + start +
                    ".." + end);
                InstructionIterator instructions = listing.getInstructions(
                    start, true);
                while (instructions.hasNext()) {
                    Instruction instruction = instructions.next();
                    if (instruction.getAddress().compareTo(end) >= 0) break;
                    out.printf("%s  %s%n", instruction.getAddress(),
                        instruction.toString());
                }
            }

            Address[] globals = {
                toAddr("001C2960"), toAddr("001C3068"),
                toAddr("001F3CE8")
            };
            out.println();
            out.println("============================================================");
            out.println("selected globals");
            for (Address address : globals) {
                out.printf("%s: %08x %08x %08x %08x%n", address,
                    getInt(address), getInt(address.add(4)),
                    getInt(address.add(8)), getInt(address.add(12)));
            }
        } finally {
            decompiler.dispose();
        }
        println("Boundary crash survey written to " + args[0]);
    }

    private static String formatFunctions(Set<Function> set) {
        List<Function> list = new ArrayList<>(set);
        list.sort(Comparator.comparing(
            function -> function.getEntryPoint().getOffset()));
        StringBuilder result = new StringBuilder();
        for (Function function : list) {
            if (result.length() != 0) result.append(", ");
            result.append(function.getName()).append("@")
                .append(function.getEntryPoint());
        }
        return result.length() == 0 ? "(none)" : result.toString();
    }
}
