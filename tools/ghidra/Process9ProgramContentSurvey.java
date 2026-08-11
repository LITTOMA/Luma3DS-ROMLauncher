// Survey the installed ProgramContent path at the narrow raw-image substitution boundary.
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

public class Process9ProgramContentSurvey extends GhidraScript {
    private static final String[][] TARGETS = {
        {"0802CF90", "OpenArchiveMedia01"},
        {"0805EA70", "GetOrCreateInstalledTitleState"},
        {"0806A308", "ProgramContentFactoryOpen"},
        {"0806EE40", "OpenCardOrInstalledNcch"},
        {"0806EFA8", "ProgramContentConstructor"},
        {"0806EC0A", "ProgramContentDestroy"},
        {"0805A070", "OpenPathIntoBacking"},
        {"0805A184", "BackingObjectDestroy"},
        {"08030704", "ProgramContentReadAdapter"},
        {"08032304", "BackingObjectRead"},
        {"0802A28C", "FsPathOpenDispatcher"},
        {"0802A644", "BackingObjectIsOpen"},
        {"08059F4C", "BackingObjectClose"},
        {"0806FDCC", "NcchParserInitialize"},
        {"08057D24", "ProgramContentValidate"},
        {"0806642C", "ProgramContentFinalize"},
        {"08076F9C", "OpenProgramForRegister"},
    };

    private static final String[][] RANGES = {
        {"0806A300", "0806A3B0", "ProgramContent factory Open call site"},
        {"0806EE38", "0806EED0", "ProgramContent source open and parser continuation"},
        {"0806EF90", "0806F030", "ProgramContent construction and destruction"},
        {"080915E0", "08091630", "ProgramContent factory and object vtables"},
        {"08092060", "080920C0", "ProgramContent object vtable"},
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) throw new IllegalArgumentException(
            "usage: Process9ProgramContentSurvey.java <output-file>");

        File output = new File(args[0]);
        FunctionManager fm = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();
        ReferenceManager rm = currentProgram.getReferenceManager();
        DecompInterface dec = new DecompInterface();
        dec.toggleCCode(true);
        dec.toggleSyntaxTree(true);
        dec.setSimplificationStyle("decompile");
        if (!dec.openProgram(currentProgram)) throw new IllegalStateException("decompiler open failed");

        try (PrintWriter out = new PrintWriter(output, "UTF-8")) {
            out.println("Process9 ProgramContent raw-image boundary survey");
            out.println("program=" + currentProgram.getName());
            for (String[] target : TARGETS) {
                Address requested = toAddr(target[0]);
                Function f = fm.getFunctionContaining(requested);
                out.println();
                out.println("============================================================");
                out.println(target[1] + " requested=" + requested);
                if (f == null) {
                    out.println("function=NOT_DISCOVERED");
                    continue;
                }
                out.println("function=" + f.getName() + " entry=" + f.getEntryPoint() +
                    " body=" + f.getBody());
                out.println("callers=" + formatFunctions(f.getCallingFunctions(monitor)));
                out.println("callees=" + formatFunctions(f.getCalledFunctions(monitor)));
                out.println("--- references to entry ---");
                ReferenceIterator refs = rm.getReferencesTo(f.getEntryPoint());
                while (refs.hasNext()) {
                    Reference ref = refs.next();
                    Function owner = fm.getFunctionContaining(ref.getFromAddress());
                    out.println("from=" + ref.getFromAddress() + " type=" + ref.getReferenceType() +
                        " owner=" + (owner == null ? "(none)" : owner.getName() + "@" + owner.getEntryPoint()));
                }
                out.println("--- disassembly ---");
                InstructionIterator instructions = listing.getInstructions(f.getBody(), true);
                while (instructions.hasNext()) {
                    Instruction instruction = instructions.next();
                    out.printf("%s  %s%n", instruction.getAddress(), instruction.toString());
                }
                out.println("--- decompile ---");
                DecompileResults result = dec.decompileFunction(f, 180, monitor);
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
                out.println("range=" + range[2] + " " + start + ".." + end);
                InstructionIterator instructions = listing.getInstructions(start, true);
                while (instructions.hasNext()) {
                    Instruction instruction = instructions.next();
                    if (instruction.getAddress().compareTo(end) >= 0) break;
                    out.printf("%s  %s%n", instruction.getAddress(), instruction.toString());
                }
                out.println("--- words ---");
                for (Address cursor = start; cursor.compareTo(end) < 0; cursor = cursor.add(4)) {
                    long raw = Integer.toUnsignedLong(getInt(cursor));
                    Address target = toAddr(raw & ~1L);
                    Function function = currentProgram.getMemory().contains(target) ? fm.getFunctionAt(target) : null;
                    out.printf("%s  %08x  %s%n", cursor, raw,
                        function == null ? "" : function.getName() + "@" + function.getEntryPoint());
                }
            }
        } finally {
            dec.dispose();
        }
        println("Process9 ProgramContent survey written to " + output.getAbsolutePath());
    }

    private String formatFunctions(Set<Function> functions) {
        List<Function> sorted = new ArrayList<>(functions);
        sorted.sort(Comparator.comparing(Function::getEntryPoint));
        StringBuilder result = new StringBuilder();
        for (Function f : sorted) {
            if (result.length() != 0) result.append(", ");
            result.append(f.getName()).append('@').append(f.getEntryPoint());
        }
        return result.length() == 0 ? "(none)" : result.toString();
    }
}
