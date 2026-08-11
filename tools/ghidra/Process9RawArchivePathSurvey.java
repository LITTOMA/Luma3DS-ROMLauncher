// Survey the corrected installed-title state -> NCCH archive backend path.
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

public class Process9RawArchivePathSurvey extends GhidraScript {
    private static final String[][] TARGETS = {
        {"0805EA70", "GetOrCreateInstalledTitleState"},
        {"0802EBA0", "InstalledTitleStateInitialize"},
        {"0805BD6C", "InstalledTitleStateBaseInitialize"},
        {"08054A90", "InstalledTitleStateResolveSource"},
        {"0806D058", "InstalledTitleStateCreateArchiveBackend"},
        {"0806D11E", "InstalledTitleStateReleaseArchiveBackend"},
        {"0806C4FC", "InstalledTitleStateAcquireParsedNcch"},
        {"0806C588", "InstalledTitleStateReleaseParsedNcch"},
        {"0806E388", "BuildNcchOpenDescriptor"},
        {"0806E5C4", "NcchArchiveBackendAcquireParsedNcch"},
        {"0806E6C8", "NcchArchiveBackendReleaseParsedNcch"},
        {"0806EA74", "NcchArchiveBackendDestructor"},
        {"0806E068", "NcchFactoryOpenOrGet"},
        {"0806F840", "NcchBackingFactoryOpen"},
    };

    private static final String[][] RANGES = {
        {"08091CEC", "08091D9C", "InstalledTitleState vtable"},
        {"0805EC40", "0805ECB8", "official state allocation and construction"},
        {"0806D050", "0806D140", "archive backend create/release methods"},
        {"0806C4E0", "0806C620", "parsed NCCH acquire/release methods"},
        {"08054A80", "08054B40", "source descriptor resolver"},
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException(
                "usage: Process9RawArchivePathSurvey.java <output-file>");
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

        try (PrintWriter out = new PrintWriter(output, "UTF-8")) {
            out.println("Process9 corrected raw archive path survey");
            out.println("program=" + currentProgram.getName());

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
                out.println("callers=" + formatFunctions(function.getCallingFunctions(monitor)));
                out.println("callees=" + formatFunctions(function.getCalledFunctions(monitor)));
                out.println("--- references to entry ---");
                ReferenceIterator refs = references.getReferencesTo(function.getEntryPoint());
                while (refs.hasNext()) {
                    Reference ref = refs.next();
                    Function owner = functions.getFunctionContaining(ref.getFromAddress());
                    out.println("from=" + ref.getFromAddress() + " type=" +
                        ref.getReferenceType() + " owner=" +
                        (owner == null ? "(none)" : owner.getName() + "@" +
                         owner.getEntryPoint()));
                }
                out.println("--- disassembly ---");
                InstructionIterator instructions = listing.getInstructions(function.getBody(), true);
                while (instructions.hasNext()) {
                    Instruction instruction = instructions.next();
                    out.printf("%s  %s%n", instruction.getAddress(), instruction.toString());
                }
                DecompileResults result = decompiler.decompileFunction(function, 180, monitor);
                out.println("--- decompile ---");
                if (!result.decompileCompleted() || result.getDecompiledFunction() == null) {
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
                out.println("range: " + range[2] + " " + start + ".." + end);
                for (Address cursor = start; cursor.compareTo(end) < 0;
                     cursor = cursor.add(4)) {
                    long raw = Integer.toUnsignedLong(getInt(cursor));
                    Address target = toAddr(raw & ~1L);
                    Function function = currentProgram.getMemory().contains(target)
                        ? functions.getFunctionAt(target) : null;
                    out.printf("%s  %08x  %s%n", cursor, raw,
                        function == null ? "" : function.getName() + "@" +
                        function.getEntryPoint());
                }
                out.println("--- instructions ---");
                InstructionIterator instructions = listing.getInstructions(start, true);
                while (instructions.hasNext()) {
                    Instruction instruction = instructions.next();
                    if (instruction.getAddress().compareTo(end) >= 0) break;
                    out.printf("%s  %s%n", instruction.getAddress(), instruction.toString());
                }
            }
        } finally {
            decompiler.dispose();
        }
        println("Process9 raw archive survey written to " + output.getAbsolutePath());
    }

    private String formatFunctions(Set<Function> functions) {
        List<Function> sorted = new ArrayList<>(functions);
        sorted.sort(Comparator.comparing(Function::getEntryPoint));
        StringBuilder result = new StringBuilder();
        for (Function function : sorted) {
            if (result.length() != 0) result.append(", ");
            result.append(function.getName()).append('@').append(function.getEntryPoint());
        }
        return result.length() == 0 ? "(none)" : result.toString();
    }
}
