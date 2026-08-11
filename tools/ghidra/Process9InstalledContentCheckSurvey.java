// Targeted survey for the installed-content selector and its owning objects.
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

public class Process9InstalledContentCheckSurvey extends GhidraScript {
    private static final String[][] TARGETS = {
        {"0806E5C4", "InstalledContentOwner"},
        {"0806E6D4", "InstalledContentSelectorCheck"},
        {"0805E1F0", "NcchReadExact"},
        {"0806475C", "SdOuterFileRead"},
        {"0806B7EC", "SelectorDatabaseLookup"},
        {"0806C4FC", "OpenNcchArchiveFromFactory"},
        {"0806DA28", "InstalledStateOpenExeFsMember"},
        {"08059388", "InstalledTitleClassPredicate"},
        {"08082274", "InstalledStateOpenExeFsMemberImpl"},
        {"08076C1C", "NcchArchiveOpenFile"},
        {"0805EC40", "InstalledStatePostInitOwner"},
        {"0805EC88", "InstalledStatePostInitSite"},
        {"0806E84C", "InstalledContentDigestRead"},
        {"0806E8F8", "InstalledContentDigestReadMode1"},
        {"0806E902", "InstalledContentDigestReadMode0"},
        {"0806E840", "InstalledContentDigestVtablePredecessor"},
        {"0806E974", "InstalledContentDigestConsumerA"},
        {"0806E9C4", "InstalledContentDigestConsumerB"},
        {"0806C4B4", "InstalledContentFileReadLikeSlot3C"},
        {"0806B2B0", "LaunchReadCallerB2B0"},
        {"0806B2C6", "LaunchReadCallerB2C6"},
        {"08056E24", "InnerFileSlot3C"},
        {"08056E3A", "InnerFileSlot3CCaller"},
        {"08053166", "LaunchReadCaller53166"},
        {"0805C530", "LaunchReadCaller5C530"},
        {"0806EAD8", "SdOuterFileSlot3C"},
    };

    private static final String[][] XREFS = {
        {"0806E6D4", "InstalledContentSelectorCheck"},
        {"0809F0A0", "CrashR0Global"},
        {"08091D24", "InstalledMediaRegistryBackendVtable"},
        {"0806E84C", "InstalledContentDigestRead"},
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("usage: Process9InstalledContentCheckSurvey.java <output-file>");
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
            out.println("Process9 installed-content selector survey");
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
                    out.printf("%s  %s%n", instruction.getAddress(), instruction.toString());
                }
                DecompileResults result = decompiler.decompileFunction(function, 120, monitor);
                out.println("--- decompile ---");
                if (!result.decompileCompleted() || result.getDecompiledFunction() == null) {
                    out.println("decompile_error=" + result.getErrorMessage());
                } else {
                    out.println(result.getDecompiledFunction().getC());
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
        println("Process9 installed-content selector survey written to " + output.getAbsolutePath());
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
