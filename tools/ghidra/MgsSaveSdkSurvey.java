// Survey the older CTR-SDK filesystem/save helpers used by MGS3D.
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
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

public class MgsSaveSdkSurvey extends GhidraScript {
    private static final long[] TARGETS = {
        0x00110BD4L, // path-based CommitSaveData/ControlArchive(action=1)
        0x0011D734L, // FSUSER_ControlArchive IPC wrapper
        0x00834EE0L, // SaveData mount caller (mov r1,#4 -> MountArchive)
        0x008351B4L, // adjacent mount caller
        0x00151FD0L, // path OpenFile wrapper (current signature matches)
        0x00835C20L, // path OpenDirectory wrapper (older SDK register variant)
        0x008366ACL, // MountArchive wrapper
        0x00836FC0L, // SDMC mount caller
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException(
                "usage: MgsSaveSdkSurvey.java <output-file>");
        }

        FunctionManager functions = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();
        ReferenceManager references = currentProgram.getReferenceManager();
        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        decompiler.setSimplificationStyle("decompile");
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("failed to open decompiler");
        }

        Set<Function> seeds = new LinkedHashSet<>();
        for (long target : TARGETS) {
            Function function = functions.getFunctionContaining(toAddr(target));
            if (function != null) seeds.add(function);
        }

        Set<Function> selected = new LinkedHashSet<>(seeds);
        for (Function function : seeds) {
            selected.addAll(function.getCallingFunctions(monitor));
            selected.addAll(function.getCalledFunctions(monitor));
        }

        List<Function> ordered = new ArrayList<>(selected);
        ordered.sort(Comparator.comparingLong(
            function -> function.getEntryPoint().getOffset()));

        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            out.println("MGS3D older CTR-SDK save/filesystem survey");
            out.println("program=" + currentProgram.getName());
            out.println("range=" + currentProgram.getMinAddress() + ".." +
                currentProgram.getMaxAddress());

            out.println();
            out.println("============================================================");
            out.println("target resolution");
            for (long target : TARGETS) {
                Address address = toAddr(target);
                out.println(address + " -> " +
                    format(functions.getFunctionContaining(address)));
            }

            for (Function function : ordered) {
                dumpFunction(out, listing, references, decompiler, function);
            }

            out.println();
            out.println("============================================================");
            out.println("SDK save/filesystem neighborhood 00834d00..00837100");
            AddressSet neighborhood = new AddressSet(
                toAddr(0x00834D00L), toAddr(0x00837100L));
            for (Function function : functions.getFunctions(neighborhood, true)) {
                out.println(format(function) + " callers=" +
                    formatFunctions(function.getCallingFunctions(monitor)) +
                    " callees=" +
                    formatFunctions(function.getCalledFunctions(monitor)));
            }
        } finally {
            decompiler.dispose();
        }
        println("MGS save SDK survey written to " + args[0]);
    }

    private void dumpFunction(PrintWriter out, Listing listing,
            ReferenceManager references, DecompInterface decompiler,
            Function function) {
        out.println();
        out.println("============================================================");
        out.println("FUNCTION " + format(function) + " body=" +
            function.getBody());
        out.println("callers=" +
            formatFunctions(function.getCallingFunctions(monitor)));
        out.println("callees=" +
            formatFunctions(function.getCalledFunctions(monitor)));
        out.println("references-to-entry:");
        ReferenceIterator refs = references.getReferencesTo(
            function.getEntryPoint());
        while (refs.hasNext()) {
            Reference ref = refs.next();
            Function owner = currentProgram.getFunctionManager()
                .getFunctionContaining(ref.getFromAddress());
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
