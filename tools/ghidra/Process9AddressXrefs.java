// Report all Ghidra references to selected Process9 code/data anchors.
// @category Nintendo3DS

import java.io.File;
import java.io.PrintWriter;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

public class Process9AddressXrefs extends GhidraScript {
    private static final String[][] ANCHORS = {
        {"0806A308", "CreateProgramContentRecord"},
        {"080915E4", "ProgramContentFactoryVtable"},
        {"080915EC", "ProgramContentFactoryOpenSlot"},
        {"08091ED4", "NcchFactoryVtable"},
        {"08091FE0", "SdOuterFileVtable"},
        {"08092018", "SdOuterFileReadSlot"},
        {"080936AC", "Utf16DotSav"},
        {"08095338", "PathTableDotSavSlot"},
        {"0809531C", "InstalledPathTable"},
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("usage: Process9AddressXrefs.java <output-file>");
        }

        File output = new File(args[0]);
        ReferenceManager references = currentProgram.getReferenceManager();
        FunctionManager functions = currentProgram.getFunctionManager();
        try (PrintWriter out = new PrintWriter(output, "UTF-8")) {
            for (String[] anchor : ANCHORS) {
                Address address = toAddr(anchor[0]);
                out.println(anchor[1] + " " + address);
                ReferenceIterator refs = references.getReferencesTo(address);
                if (!refs.hasNext()) {
                    out.println("  (none)");
                }
                while (refs.hasNext()) {
                    Reference ref = refs.next();
                    Function function = functions.getFunctionContaining(ref.getFromAddress());
                    out.println("  from=" + ref.getFromAddress() + " type=" + ref.getReferenceType() +
                        " function=" + (function == null ? "(none)" :
                            function.getName() + "@" + function.getEntryPoint()));
                }
            }
        }
        println("Process9 address xrefs written to " + output.getAbsolutePath());
    }
}
