// Targeted Process9 archive-wrapper survey for the 11.17 retail binary.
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

public class Process9ArchiveWrapperSurvey extends GhidraScript {
    private static final String[][] TARGETS = {
        {"08060374", "OpenArchiveDispatch"},
        {"0802CF90", "OpenArchiveInstalledMedia"},
        {"0802CA30", "Media2ArchiveWrapperInit"},
        {"0802C9C4", "Media2ArchiveWrapperNeighbor"},
        {"0802B0CC", "Allocate"},
        {"0802DFEE", "OwningPtrReset"},
        {"0805FB0C", "RegisterArchiveObject"},
        {"0805F748", "RegisterArchiveObjectImpl"},
        {"0805F8A0", "ArchiveHandleLookupOrCloseA"},
        {"0805FB40", "ArchiveHandleLookupOrCloseB"},
        {"08055CCE", "ArchiveHandleSlotLookup"},
        {"08033552", "ArchiveHandleSlotReset"},
        {"08033864", "ArchiveObjectOwnerReset"},
        {"0804DC90", "SlotAuxRelease"},
        {"0804DFF0", "ArchiveHandleSlotInstall"},
        {"080324A6", "ArchiveHandleSlotIsFree"},
        {"08054B26", "SharedOwnerRelease"},
        {"08054B16", "OptionalIndexIsPresent"},
        {"080602CA", "OwnerPairBorrow"},
        {"08060364", "ArchiveRegistryGuardInit"},
        {"0808499C", "NcchOwnerCleanup"},
        {"0806E164", "NcchDeletingDestructor"},
        {"0806A816", "Media2WrapperAcquireInner"},
        {"0806A820", "Media2WrapperReleaseInner"},
        {"0806A8D4", "Media2WrapperDestructor"},
        {"0806A8E4", "Media2WrapperDeletingDestructor"},
        {"0806BC18", "Media2ConstructionDestructor"},
        {"0806BC28", "Media2ConstructionDeletingDestructor"},
        {"0806C4FC", "OpenNcchArchiveFromFactory"},
        {"0806E068", "NcchFactoryOpenOrGet"},
        {"0806E170", "NcchBackingFactoryConstructor"},
        {"08059210", "NcchObjectAttachBackingFile"},
        {"0806FDCC", "NcchParserInitialize"},
    };

    private static final String[][] RANGES = {
        {"08060490", "080604B0", "OpenArchive literal pool"},
        {"0802C9A0", "0802CB80", "Media2 wrapper neighborhood"},
        {"080915C0", "08091640", "Archive vtable neighborhood A"},
        {"08091670", "08091740", "Media2 archive wrapper final vtable"},
        {"08091910", "080919B0", "Media2 archive wrapper construction vtable"},
        {"08091E90", "08091F70", "NCCH parser and backing-factory vtables"},
        {"08092EA0", "08092F40", "NCCH archive vtable neighborhood"},
    };

    private static final String[][] XREFS = {
        {"08091EC4", "NcchOwnerVtable"},
        {"08092ED0", "NcchArchiveOperationsVtable"},
        {"08091690", "Media2ArchiveWrapperVtable"},
        {"08091930", "Media2ConstructionVtable"},
        {"08091D24", "InstalledMediaRegistryBackendVtable"},
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("usage: Process9ArchiveWrapperSurvey.java <output-file>");
        }

        File output = new File(args[0]);
        FunctionManager functions = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();
        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        decompiler.setSimplificationStyle("decompile");
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("failed to open program in decompiler");
        }

        try (PrintWriter out = new PrintWriter(output, "UTF-8")) {
            out.println("Process9 archive-wrapper survey");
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
                out.println("--- disassembly ---");
                InstructionIterator instructions = listing.getInstructions(function.getBody(), true);
                while (instructions.hasNext()) {
                    Instruction instruction = instructions.next();
                    StringBuilder refs = new StringBuilder();
                    for (Reference reference : instruction.getReferencesFrom()) {
                        if (refs.length() != 0) refs.append(", ");
                        refs.append(reference.getReferenceType()).append("->").append(reference.getToAddress());
                    }
                    out.printf("%s  %-24s", instruction.getAddress(), instruction.toString());
                    if (refs.length() != 0) out.print(" ; " + refs);
                    out.println();
                }
                DecompileResults result = decompiler.decompileFunction(function, 120, monitor);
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
                out.println("raw words: " + range[2] + " " + start + ".." + end);
                for (Address cursor = start; cursor.compareTo(end) < 0; cursor = cursor.add(4)) {
                    int value = getInt(cursor);
                    Address pointed = toAddr(Integer.toUnsignedLong(value & ~1));
                    Function pointedFunction = currentProgram.getFunctionManager().getFunctionContaining(pointed);
                    String suffix = pointedFunction == null ? "" :
                        " -> " + pointedFunction.getName() + "@" + pointedFunction.getEntryPoint();
                    out.printf("%s  %08x%s%n", cursor, value, suffix);
                }
            }

            ReferenceManager references = currentProgram.getReferenceManager();
            for (String[] anchor : XREFS) {
                Address address = toAddr(anchor[0]);
                out.println();
                out.println("============================================================");
                out.println("xrefs: " + anchor[1] + " " + address);
                ReferenceIterator refs = references.getReferencesTo(address);
                if (!refs.hasNext()) out.println("  (none)");
                while (refs.hasNext()) {
                    Reference reference = refs.next();
                    Function owner = functions.getFunctionContaining(reference.getFromAddress());
                    out.println("  from=" + reference.getFromAddress() +
                        " type=" + reference.getReferenceType() +
                        " owner=" + (owner == null ? "(none)" :
                            owner.getName() + "@" + owner.getEntryPoint()));
                }
            }
        } finally {
            decompiler.dispose();
        }
        println("Process9 archive-wrapper survey written to " + output.getAbsolutePath());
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
