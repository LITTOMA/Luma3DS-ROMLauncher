// Survey Boundary's data: archive mount lifetime and the already-mounted state.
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
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

public class BoundarySaveLifecycleSurvey extends GhidraScript {
    private static final long[] TARGETS = {
        0x00107510L, // second caller of the save archive mount helper
        0x00158F2CL, // startup save initialization/recovery owner
        0x00160784L, // save archive mount/register helper
        0x001156D4L, // SDK archive-name registration helper
        0x00115830L, // adjacent SDK path helper
        0x00115990L, // FSUSER_OpenArchive wrapper
    };

    private static final long[] GLOBALS = {
        0x001C3068L,
        0x001C3070L,
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException(
                "usage: BoundarySaveLifecycleSurvey.java <output-file>");
        }

        FunctionManager functions = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();
        Memory memory = currentProgram.getMemory();
        ReferenceManager references = currentProgram.getReferenceManager();
        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        decompiler.setSimplificationStyle("decompile");
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("failed to open decompiler");
        }

        Set<Function> selected = new LinkedHashSet<>();
        for (long target : TARGETS) {
            Function function = functions.getFunctionContaining(toAddr(target));
            if (function != null) selected.add(function);
        }

        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            out.println("Boundary save archive lifecycle survey");
            out.println("program=" + currentProgram.getName());
            out.println("range=" + currentProgram.getMinAddress() + ".." +
                currentProgram.getMaxAddress());

            out.println();
            out.println("============================================================");
            out.println("global references and embedded pointers");
            for (long raw : GLOBALS) {
                Address global = toAddr(raw);
                out.println("GLOBAL " + global);
                dumpReferences(out, references, functions, global, selected);
                findEmbeddedWord(out, memory, references, functions, raw, selected);
            }

            // Include direct callers of selected functions so initialization and
            // shutdown ownership are visible in the same report.
            Set<Function> expanded = new LinkedHashSet<>(selected);
            for (Function function : selected) {
                expanded.addAll(function.getCallingFunctions(monitor));
            }

            List<Function> ordered = new ArrayList<>(expanded);
            ordered.sort(Comparator.comparingLong(
                function -> function.getEntryPoint().getOffset()));
            for (Function function : ordered) {
                dumpFunction(out, listing, references, functions, decompiler,
                    function);
            }

            out.println();
            out.println("============================================================");
            out.println("SDK mount helper neighborhood 00115400..00115b00");
            AddressSet neighborhood = new AddressSet(
                toAddr(0x00115400L), toAddr(0x00115B00L));
            for (Function function : functions.getFunctions(neighborhood, true)) {
                out.println(format(function) + " callers=" +
                    formatFunctions(function.getCallingFunctions(monitor)) +
                    " callees=" +
                    formatFunctions(function.getCalledFunctions(monitor)));
            }
        } finally {
            decompiler.dispose();
        }
        println("Boundary save lifecycle survey written to " + args[0]);
    }

    private void findEmbeddedWord(PrintWriter out, Memory memory,
            ReferenceManager references, FunctionManager functions, long value,
            Set<Function> selected) throws Exception {
        byte[] pattern = new byte[] {
            (byte)(value & 0xff),
            (byte)((value >>> 8) & 0xff),
            (byte)((value >>> 16) & 0xff),
            (byte)((value >>> 24) & 0xff),
        };
        Address cursor = currentProgram.getMinAddress();
        Address end = currentProgram.getMaxAddress();
        while (cursor != null && cursor.compareTo(end) <= 0) {
            Address hit = memory.findBytes(cursor, end, pattern, null, true,
                monitor);
            if (hit == null) break;
            out.println("  embedded pointer at " + hit);
            dumpReferences(out, references, functions, hit, selected);
            cursor = hit.add(1);
        }
    }

    private void dumpReferences(PrintWriter out, ReferenceManager references,
            FunctionManager functions, Address target, Set<Function> selected) {
        ReferenceIterator refs = references.getReferencesTo(target);
        if (!refs.hasNext()) out.println("    xref=(none)");
        while (refs.hasNext()) {
            Reference ref = refs.next();
            Function owner = functions.getFunctionContaining(ref.getFromAddress());
            out.println("    xref from=" + ref.getFromAddress() + " type=" +
                ref.getReferenceType() + " owner=" + format(owner));
            if (owner != null) selected.add(owner);
        }
    }

    private void dumpFunction(PrintWriter out, Listing listing,
            ReferenceManager references, FunctionManager functions,
            DecompInterface decompiler, Function function) {
        out.println();
        out.println("============================================================");
        out.println("FUNCTION " + format(function) + " body=" + function.getBody());
        out.println("callers=" +
            formatFunctions(function.getCallingFunctions(monitor)));
        out.println("callees=" +
            formatFunctions(function.getCalledFunctions(monitor)));
        out.println("references-to-entry:");
        ReferenceIterator refs = references.getReferencesTo(
            function.getEntryPoint());
        while (refs.hasNext()) {
            Reference ref = refs.next();
            Function owner = functions.getFunctionContaining(ref.getFromAddress());
            out.println("  from=" + ref.getFromAddress() + " type=" +
                ref.getReferenceType() + " owner=" + format(owner));
        }
        out.println("--- disassembly ---");
        InstructionIterator instructions = listing.getInstructions(
            function.getBody(), true);
        while (instructions.hasNext()) {
            Instruction instruction = instructions.next();
            out.println(instruction.getAddress() + "  " + instruction);
        }
        out.println("--- decompile ---");
        DecompileResults result = decompiler.decompileFunction(function, 120,
            monitor);
        if (result.decompileCompleted() &&
            result.getDecompiledFunction() != null) {
            out.println(result.getDecompiledFunction().getC());
        } else {
            out.println("FAILED: " + result.getErrorMessage());
        }
    }

    private String format(Function function) {
        return function == null ? "<none>" : function.getName() + "@" +
            function.getEntryPoint();
    }

    private String formatFunctions(Set<Function> functions) {
        List<Function> ordered = new ArrayList<>(functions);
        ordered.sort(Comparator.comparingLong(
            function -> function.getEntryPoint().getOffset()));
        StringBuilder out = new StringBuilder();
        for (Function function : ordered) {
            if (out.length() != 0) out.append(", ");
            out.append(format(function));
        }
        return out.length() == 0 ? "(none)" : out.toString();
    }
}
