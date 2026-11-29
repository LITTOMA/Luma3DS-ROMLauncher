// Survey every MGS3D FS path operation around the older CTR-SDK wrappers.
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

public class MgsSavePathOpsSurvey extends GhidraScript {
    private static final Object[][] IPC_HEADERS = {
        {"OpenFile", 0x00836CD0L, 0x080201C2L},
        {"OpenFileDirectly", 0x00132E68L, 0x08030204L},
        {"DeleteFile", 0x00836848L, 0x08040142L},
        {"CreateFile", 0x008367F8L, 0x08080202L},
        {"CreateDirectory", 0x00836A98L, 0x08090182L},
        {"DeleteDirectory", 0x00836AE8L, 0x08060142L},
        {"OpenDirectory", 0x00836934L, 0x080B0102L},
        {"OpenArchive", 0x008368A8L, 0x080C00C2L},
        {"ControlArchive", 0x0011D794L, 0x080D0144L},
        {"CloseArchive", 0x008368D4L, 0x080E0080L},
    };
    private static final long[] PATH_WRAPPERS = {
        0x00151FCCL, 0x00835B18L, 0x00835B98L,
        0x00835C20L, 0x00835D00L, 0x00835D70L,
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException(
                "usage: MgsSavePathOpsSurvey.java <output-file>");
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

        Set<Function> lowLevel = new LinkedHashSet<>();
        Set<Function> pathLevel = new LinkedHashSet<>();
        for (long address : PATH_WRAPPERS) {
            Function function = functions.getFunctionAt(toAddr(address));
            if (function != null) pathLevel.add(function);
        }
        for (Object[] item : IPC_HEADERS) {
            Function low = resolveLiteralOwner(functions, references,
                toAddr((Long)item[1]));
            if (low == null) continue;
            lowLevel.add(low);
            for (Function caller : low.getCallingFunctions(monitor)) {
                if (caller.getEntryPoint().getOffset() >= 0x00834000L &&
                    caller.getEntryPoint().getOffset() < 0x00837000L) {
                    pathLevel.add(caller);
                }
            }
        }

        List<Function> orderedLow = sorted(lowLevel);
        List<Function> orderedPath = sorted(pathLevel);
        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            out.println("MGS3D complete SDK filesystem path-operation survey");
            out.println("program=" + currentProgram.getName());
            out.println();
            out.println("IPC header resolution:");
            for (Object[] item : IPC_HEADERS) {
                Address address = toAddr((Long)item[1]);
                Function low = resolveLiteralOwner(functions, references,
                    address);
                out.printf("  %-20s header=%s expected=%08x function=%s%n",
                    item[0], address, (Long)item[2], format(low));
            }

            out.println();
            out.println("Low-level FSUSER wrappers and direct callers:");
            for (Function function : orderedLow) {
                out.println("  " + format(function) + " callers=" +
                    formatFunctions(function.getCallingFunctions(monitor)));
            }

            for (Function function : orderedPath) {
                dumpFunction(out, listing, decompiler, function);
            }
        } finally {
            decompiler.dispose();
        }
        println("MGS save path-operation survey written to " + args[0]);
    }

    private void dumpFunction(PrintWriter out, Listing listing,
            DecompInterface decompiler, Function function) {
        out.println();
        out.println("============================================================");
        out.println("FUNCTION " + format(function) + " body=" +
            function.getBody());
        out.println("callers=" +
            formatFunctions(function.getCallingFunctions(monitor)));
        out.println("callees=" +
            formatFunctions(function.getCalledFunctions(monitor)));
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

    private Function resolveLiteralOwner(FunctionManager functions,
            ReferenceManager references, Address literal) {
        ReferenceIterator iterator = references.getReferencesTo(literal);
        while (iterator.hasNext()) {
            Reference reference = iterator.next();
            Function owner = functions.getFunctionContaining(
                reference.getFromAddress());
            if (owner != null) return owner;
        }
        return null;
    }

    private List<Function> sorted(Set<Function> functions) {
        List<Function> ordered = new ArrayList<>(functions);
        ordered.sort(Comparator.comparingLong(
            function -> function.getEntryPoint().getOffset()));
        return ordered;
    }

    private String format(Function function) {
        return function == null ? "<none>" : function.getName() + "@" +
            function.getEntryPoint();
    }

    private String formatFunctions(Set<Function> functions) {
        List<Function> ordered = sorted(functions);
        StringBuilder out = new StringBuilder();
        for (Function function : ordered) {
            if (out.length() != 0) out.append(", ");
            out.append(format(function));
        }
        return out.length() == 0 ? "(none)" : out.toString();
    }
}
