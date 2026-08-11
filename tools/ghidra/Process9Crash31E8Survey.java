// Targeted survey for the ARM9 prefetch abort returning to 0x08031e8b.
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

public class Process9Crash31E8Survey extends GhidraScript {
    private static final String[][] TARGETS = {
        {"08031E50", "CrashOwner"},
        {"08031EF4", "CrashOwnerNeighbor"},
        {"0805C93E", "ResolveArchiveForOpenFile"},
        {"0805C95C", "ReleaseResolvedArchive"},
        {"08076C1C", "NcchArchiveOpenFile"},
        {"0807BE90", "NcchArchiveDestructor"},
        {"08059210", "NcchParserAttachBacking"},
        {"0806E068", "NcchFactoryOpenOrGet"},
        {"08070240", "NcchParseSecurityInfo"},
        {"08030B6C", "NcchLoadExtendedMetadata"},
        {"080702A8", "NcchPartitionEntryPredicate"},
        {"0805EF3C", "ArchiveRegistryResolve"},
        {"0804DFF0", "ArchiveRegistryInstallOwner"},
        {"0805EA70", "GetOrCreateInstalledTitleArchiveState"},
        {"0802FC60", "FindInstalledTitleArchiveState"},
        {"0802EBA0", "ConstructInstalledTitleArchiveState"},
        {"0806D058", "InstalledTitleOpenNcchArchive"},
        {"0806E444", "ConstructNcchArchiveBackend"},
        {"0806BAE0", "NcchArchiveBackendOpenFile"},
        {"0806B304", "NcchArchiveBackendOpenFileCore"},
        {"0806B6B2", "NcchArchiveBackendPostOpen"},
        {"0806B7C8", "NcchArchiveBackendOpenContent"},
        {"0806B6CC", "NcchArchiveBackendAcquireNcch"},
        {"0806E5C4", "NcchArchiveBackendAcquireParsedNcch"},
        {"0806E6C8", "NcchArchiveBackendReleaseParsedNcch"},
        {"0806E780", "NcchArchiveBackendGetContentIdentity"},
        {"0806C384", "InstalledTitleStateOpenContentSource"},
        {"0806C4CE", "InstalledContentIdentityGetPair"},
        {"0806E750", "InstalledContentSourceGetIdentity"},
        {"0806CFFC", "ResolveInstalledContentIdentity"},
        {"0806E9E0", "InstalledContentSourcePrepare"},
        {"0806FB38", "NcchParserDispatchIdentityPair"},
        {"0806FBE4", "NcchParserDispatchIdentityPairNeighbor"},
        {"0806E7BC", "LaunchCrashReturnSite"},
        {"0806EA74", "NcchArchiveBackendDestructor"},
        {"0806EA66", "NcchArchiveBackendDeletingDestructor"},
        {"08074CB4", "InstalledContentManagerConstructor"},
        {"08074E98", "InstalledContentManagerNeighbor"},
        {"08076D9C", "NcchArchiveOperationNeighbor"},
        {"08076F78", "ProgramContentOpenNeighbor"},
        {"08075C58", "InstalledMediaFrontendConstructor"},
        {"080777B4", "InstalledMediaOpenNcchVmethod"},
        {"080777A4", "InstalledMediaOpenNcchNeighborA"},
        {"080777AC", "InstalledMediaOpenNcchNeighborB"},
        {"080771E0", "InstalledMediaDestructor"},
        {"08077198", "InstalledMediaDeletingDestructor"},
        {"0808771C", "FspxiDispatcher"},
    };

    private static final String[][] RANGES = {
        {"08031E40", "08031F40", "crash-call neighborhood"},
        {"08091F90", "08092080", "official file vtables neighborhood"},
        {"08092C00", "08093000", "archive and content vtables neighborhood"},
        {"0806B7C8", "0806BA20", "NcchArchiveBackend OpenContent switch body"},
        {"0806E680", "0806E820", "launch crash return neighborhood"},
        {"08076C1C", "08076D80", "NcchArchive OpenFile switch body"},
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("usage: Process9Crash31E8Survey.java <output-file>");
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
            out.println("Process9 crash 0x08031e88 survey");
            out.println("program=" + currentProgram.getName());
            out.println("range=" + currentProgram.getMinAddress() + ".." + currentProgram.getMaxAddress());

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
                out.println("function=" + function.getName() + " entry=" + function.getEntryPoint() +
                    " body=" + function.getBody());
                out.println("callers=" + formatFunctions(function.getCallingFunctions(monitor)));
                out.println("callees=" + formatFunctions(function.getCalledFunctions(monitor)));
                out.println("--- references to entry ---");
                ReferenceIterator refs = references.getReferencesTo(function.getEntryPoint());
                while (refs.hasNext()) {
                    Reference ref = refs.next();
                    Function owner = functions.getFunctionContaining(ref.getFromAddress());
                    out.println("from=" + ref.getFromAddress() + " type=" + ref.getReferenceType() +
                        " owner=" + (owner == null ? "(none)" : owner.getName() + "@" + owner.getEntryPoint()));
                }
                out.println("--- disassembly ---");
                InstructionIterator instructions = listing.getInstructions(function.getBody(), true);
                while (instructions.hasNext()) {
                    Instruction instruction = instructions.next();
                    StringBuilder fromRefs = new StringBuilder();
                    for (Reference reference : instruction.getReferencesFrom()) {
                        if (fromRefs.length() != 0) fromRefs.append(", ");
                        fromRefs.append(reference.getReferenceType()).append("->").append(reference.getToAddress());
                    }
                    out.printf("%s  %-30s", instruction.getAddress(), instruction.toString());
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

            for (String[] range : RANGES) {
                Address start = toAddr(range[0]);
                Address end = toAddr(range[1]);
                out.println();
                out.println("============================================================");
                out.println("instructions: " + range[2] + " " + start + ".." + end);
                InstructionIterator instructions = listing.getInstructions(start, true);
                while (instructions.hasNext()) {
                    Instruction instruction = instructions.next();
                    if (instruction.getAddress().compareTo(end) >= 0) break;
                    out.printf("%s  %s%n", instruction.getAddress(), instruction.toString());
                }
                out.println("--- words ---");
                Address word = start;
                long alignment = word.getOffset() & 3;
                if (alignment != 0) word = word.subtract(alignment);
                for (; word.compareTo(end) < 0; word = word.add(4)) {
                    out.printf("%s  %08x%n", word, getInt(word));
                }
            }

            String[][] anchors = {
                {"08076C1C", "NcchArchiveOpenFile code"},
                {"08092ED0", "NcchArchive vtable base"},
                {"08092ED8", "NcchArchive OpenFile slot"},
                {"08091EC4", "Ncch parser owner vtable"},
            };
            for (String[] anchor : anchors) {
                Address address = toAddr(anchor[0]);
                out.println();
                out.println("============================================================");
                out.println("xrefs: " + anchor[1] + " " + address);
                ReferenceIterator refs = references.getReferencesTo(address);
                if (!refs.hasNext()) out.println("(none)");
                while (refs.hasNext()) {
                    Reference ref = refs.next();
                    Function owner = functions.getFunctionContaining(ref.getFromAddress());
                    out.println("from=" + ref.getFromAddress() + " type=" + ref.getReferenceType() +
                        " owner=" + (owner == null ? "(none)" : owner.getName() + "@" + owner.getEntryPoint()));
                }
            }
        } finally {
            decompiler.dispose();
        }
        println("Process9 crash survey written to " + output.getAbsolutePath());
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
