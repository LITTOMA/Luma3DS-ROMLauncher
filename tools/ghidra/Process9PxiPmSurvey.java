// Export the Process9 PxiPM dispatcher and the functions it directly calls.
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

public class Process9PxiPmSurvey extends GhidraScript {
    private static final String[] ROOTS = {
        "0808A3B0", // dispatcher followed by 0x10082/0x10041/0x200c0/0x30040 constants
        "0803E548", // RegisterProgram
        "0803E704", // UnregisterProgram
        "0803E76C", // GetProgramInfo
        "0803E7D0", // lookup live record and retain content object
        "0803E8A8", // unlink lookup used by UnregisterProgram
        "0803EC74", // copy/retain program info object
        "0803ECBC", // release program info object
        "08055F04", // underlying content unregister
        "0805BA6E", // copy 0x400-byte exheader to IPC static buffer
        "080514D4", // generate a fresh 64-bit program handle
        "0805D548", // unregister underlying program mapping (phase 2)
        "0805D928", // unregister underlying program mapping (phase 1)
        "08056FE4", // wrap/open a media archive object
        "0805FB0C", // register an archive object and obtain an opaque pair
        "08060374", // open archive selected by media type
        "080769FC", // open program content and allocate a handle-table slot
        "08076B24", // register/load underlying program content
        "08076BBC", // read 0x400 bytes of exheader for a program handle
        "08076BD0", // common program-handle content operation
        "08076F86", // read access descriptor for a program handle
        "08076F68", // construct a ProgramContent object from an archive
        "08076F9C", // open title/update ProgramContent object
        "0808194A", // intrusive-list unlink
        "0808432C", // lookup an object associated with a 64-bit program handle
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("usage: Process9PxiPmSurvey.java <output-file>");
        }

        FunctionManager functions = currentProgram.getFunctionManager();
        Set<Function> selected = new LinkedHashSet<>();
        for (String rootText : ROOTS) {
            Function root = functions.getFunctionContaining(toAddr(rootText));
            if (root == null) {
                println("No function at " + rootText);
                continue;
            }
            selected.add(root);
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
            out.println("Process9 PxiPM survey");
            out.println("program=" + currentProgram.getName());
            for (Function function : ordered) {
                out.println();
                out.println("============================================================");
                out.println("function=" + function.getName() + " entry=" +
                    function.getEntryPoint() + " body=" + function.getBody());
                out.println("callers=" + formatFunctions(function.getCallingFunctions(monitor)));
                out.println("callees=" + formatFunctions(function.getCalledFunctions(monitor)));
                DecompileResults result = decompiler.decompileFunction(function, 90, monitor);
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
        println("PxiPM survey written");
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
