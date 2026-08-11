// Locate and decompile the Process9 pxi:am9 content-rights dispatcher path.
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
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

public class Process9ContentRightsSurvey extends GhidraScript {
    private static final String RESPONSE_HEADER = "0808C848"; // IPC_MakeHeader(0x56, 2, 0)
    private static final String[] ROOTS = {
        "08041298", // CheckContentRights handler called by dispatcher case 0x56
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException(
                "usage: Process9ContentRightsSurvey.java <output-file>");
        }

        FunctionManager functions = currentProgram.getFunctionManager();
        ReferenceManager references = currentProgram.getReferenceManager();
        Listing listing = currentProgram.getListing();
        Address header = toAddr(RESPONSE_HEADER);
        Set<Function> selected = new LinkedHashSet<>();
        List<Reference> headerRefs = new ArrayList<>();

        for (String rootText : ROOTS) {
            Function root = functions.getFunctionContaining(toAddr(rootText));
            if (root == null) {
                println("No function at " + rootText);
                continue;
            }
            selected.add(root);
            selected.addAll(root.getCalledFunctions(monitor));
            for (Function callee : root.getCalledFunctions(monitor)) {
                selected.addAll(callee.getCalledFunctions(monitor));
            }
            selected.addAll(root.getCallingFunctions(monitor));
        }

        ReferenceIterator refs = references.getReferencesTo(header);
        while (refs.hasNext()) {
            Reference ref = refs.next();
            headerRefs.add(ref);
            Function containing = functions.getFunctionContaining(ref.getFromAddress());
            if (containing != null) {
                selected.add(containing);
                selected.addAll(containing.getCalledFunctions(monitor));
                selected.addAll(containing.getCallingFunctions(monitor));
            }
        }

        List<Function> ordered = new ArrayList<>(selected);
        ordered.sort(Comparator.comparing(Function::getEntryPoint));

        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        decompiler.setSimplificationStyle("decompile");
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("failed to open program in decompiler");
        }

        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            out.println("Process9 content-rights survey");
            out.println("program=" + currentProgram.getName());
            out.println("response_header=" + header);
            out.println();
            out.println("--- references to response header ---");
            if (headerRefs.isEmpty()) {
                out.println("(none)");
            }
            for (Reference ref : headerRefs) {
                Function containing = functions.getFunctionContaining(ref.getFromAddress());
                out.println("from=" + ref.getFromAddress() + " type=" + ref.getReferenceType() +
                    " function=" + (containing == null ? "(none)" :
                        containing.getName() + "@" + containing.getEntryPoint()));
                out.println("instruction_window:");
                Instruction cursor = listing.getInstructionContaining(ref.getFromAddress());
                for (int i = 0; cursor != null && i < 24; i++) {
                    cursor = cursor.getPrevious();
                }
                for (int i = 0; cursor != null && i < 56; i++) {
                    out.println("  " + cursor.getAddress() + "  " + cursor);
                    cursor = cursor.getNext();
                }
            }

            for (Function function : ordered) {
                out.println();
                out.println("============================================================");
                out.println("function=" + function.getName() + " entry=" +
                    function.getEntryPoint() + " body=" + function.getBody());
                out.println("callers=" + formatFunctions(function.getCallingFunctions(monitor)));
                out.println("callees=" + formatFunctions(function.getCalledFunctions(monitor)));
                DecompileResults result = decompiler.decompileFunction(function, 120, monitor);
                if (!result.decompileCompleted() || result.getDecompiledFunction() == null) {
                    out.println("decompile_error=" + result.getErrorMessage());
                } else {
                    out.println("--- decompile ---");
                    out.println(result.getDecompiledFunction().getC());
                }
            }
        } finally {
            decompiler.dispose();
        }
        println("Content-rights survey written");
    }

    private String formatFunctions(Set<Function> set) {
        List<Function> ordered = new ArrayList<>(set);
        ordered.sort(Comparator.comparing(Function::getEntryPoint));
        StringBuilder text = new StringBuilder();
        for (Function function : ordered) {
            if (text.length() != 0) text.append(", ");
            text.append(function.getName()).append('@').append(function.getEntryPoint());
        }
        return text.length() == 0 ? "(none)" : text.toString();
    }
}
