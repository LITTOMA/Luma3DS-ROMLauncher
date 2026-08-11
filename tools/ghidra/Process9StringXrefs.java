// Locate storage/content strings and map their references back to Process9 functions.
// @category Nintendo3DS

import java.io.File;
import java.io.PrintWriter;
import java.util.Locale;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

public class Process9StringXrefs extends GhidraScript {
    private static final String[] NEEDLES = {
        "nand:/", "title/", "content/", ".app", ".tmd", "card:",
        "ncch", "ncsd", "romfs", "exefs", "ticket", "seed"
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("usage: Process9StringXrefs.java <output-file>");
        }

        File output = new File(args[0]);
        Listing listing = currentProgram.getListing();
        FunctionManager functions = currentProgram.getFunctionManager();
        ReferenceManager references = currentProgram.getReferenceManager();

        try (PrintWriter out = new PrintWriter(output, "UTF-8")) {
            DataIterator data = listing.getDefinedData(true);
            while (data.hasNext()) {
                Data item = data.next();
                if (!item.hasStringValue() || item.getValue() == null) {
                    continue;
                }
                String value = item.getValue().toString();
                if (!matches(value)) {
                    continue;
                }

                out.println(item.getAddress() + "  " + escape(value));
                ReferenceIterator refs = references.getReferencesTo(item.getAddress());
                if (!refs.hasNext()) {
                    out.println("  xref: (none)");
                }
                while (refs.hasNext()) {
                    Reference ref = refs.next();
                    Function function = functions.getFunctionContaining(ref.getFromAddress());
                    out.println("  xref: " + ref.getFromAddress() + "  function=" +
                        (function == null ? "(none)" :
                            function.getName() + "@" + function.getEntryPoint()));
                }
            }
        }

        println("Process9 string xrefs written to " + output.getAbsolutePath());
    }

    private boolean matches(String value) {
        String lower = value.toLowerCase(Locale.ROOT);
        for (String needle : NEEDLES) {
            if (lower.contains(needle)) {
                return true;
            }
        }
        return false;
    }

    private String escape(String value) {
        return value.replace("\\", "\\\\").replace("\r", "\\r").replace("\n", "\\n");
    }
}
