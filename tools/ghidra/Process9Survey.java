// Process9 survey script for Ghidra 12.x headless analysis.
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

public class Process9Survey extends GhidraScript {
    private static final String[][] ANCHORS = {
        {"0802CF90", "OpenArchiveMedia01"},
        {"0803ED1C", "BuildInstalledTmdPath"},
        {"0803EDD0", "BuildInstalledContentDirectoryPath"},
        {"0803EE88", "ResolveInstalledContentIndex"},
        {"0803EF6C", "SelectCardOrInstalledContentPath"},
        {"0805E1F0", "NcchReadExact"},
        {"08030704", "OptionalBackingRead"},
        {"0805A070", "OpenPathIntoBacking"},
        {"08059210", "NcchObjectAttachBackingFile"},
        {"0805EA70", "CreateNcchArchiveBackend"},
        {"0805FB0C", "RegisterArchiveObject"},
        {"08060374", "OpenArchiveDispatch"},
        {"08061C14", "RecursiveLockInit"},
        {"08061976", "RecursiveLockAcquire"},
        {"0806475C", "SdOuterFileRead"},
        {"080647AC", "ReadNcchHeader200"},
        {"0806A308", "CreateProgramContentRecord"},
        {"0806C4FC", "OpenNcchArchiveFromFactory"},
        {"0806E068", "NcchFactoryOpenOrGet"},
        {"0806E170", "NcchFactoryConstructor"},
        {"0806D8A0", "InstalledContentLookup"},
        {"0806EE40", "OpenCardOrInstalledNcch"},
        {"0806EFA8", "ProgramContentConstructor"},
        {"0806F064", "AllocateProgramContent"},
        {"0806F840", "NcchBackingFactoryOpen"},
        {"0806FDCC", "NcchParserInitialize"},
        {"08076C1C", "NcchArchiveOpenFile"},
        {"080769FC", "RegisterProgramContent"},
        {"08076BBC", "ReadProgramExheader"},
        {"08076F86", "ReadProgramAccessDescriptor"},
        {"08076F9C", "OpenProgramContentArchive"},
        {"08089880", "FspxiCommand45"},
        {"08089A20", "FspxiCommand46"},
        {"08089B80", "FspxiAfterCommand46"},
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("usage: Process9Survey.java <output-file>");
        }

        File output = new File(args[0]);
        FunctionManager functions = currentProgram.getFunctionManager();
        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        decompiler.setSimplificationStyle("decompile");
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("failed to open program in decompiler");
        }

        try (PrintWriter out = new PrintWriter(output, "UTF-8")) {
            out.println("Process9 Ghidra survey");
            out.println("program=" + currentProgram.getName());
            out.println("language=" + currentProgram.getLanguageID());
            out.println("compiler=" + currentProgram.getCompilerSpec().getCompilerSpecID());
            out.println("range=" + currentProgram.getMinAddress() + ".." + currentProgram.getMaxAddress());
            out.println("function_count=" + functions.getFunctionCount());

            for (String[] anchor : ANCHORS) {
                Address address = toAddr(anchor[0]);
                Function function = functions.getFunctionContaining(address);
                out.println();
                out.println("============================================================");
                out.println(anchor[1] + " requested_at=" + address);
                if (function == null) {
                    out.println("function=NOT_DISCOVERED");
                    continue;
                }

                out.println("function=" + function.getName() + " entry=" + function.getEntryPoint() +
                    " body=" + function.getBody());
                out.println("callers=" + formatFunctions(function.getCallingFunctions(monitor)));
                out.println("callees=" + formatFunctions(function.getCalledFunctions(monitor)));

                DecompileResults result = decompiler.decompileFunction(function, 60, monitor);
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

        println("Process9 survey written to " + output.getAbsolutePath());
    }

    private String formatFunctions(Set<Function> functions) {
        List<Function> sorted = new ArrayList<>(functions);
        sorted.sort(Comparator.comparing(Function::getEntryPoint));
        StringBuilder result = new StringBuilder();
        for (Function function : sorted) {
            if (result.length() != 0) {
                result.append(", ");
            }
            result.append(function.getName()).append('@').append(function.getEntryPoint());
        }
        return result.length() == 0 ? "(none)" : result.toString();
    }
}
