// Survey Boundary's Nintendo SDK filesystem mount/path layer.
// @category Nintendo3DS

import java.io.File;
import java.io.PrintWriter;
import java.util.LinkedHashSet;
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
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

public class BoundaryFsMountSurvey extends GhidraScript {
    private static final long[] STRING_ADDRESSES = {
        0x001A9578L, // rom:/test.txt
        0x001A959CL, // data:/test.txt
        0x001A95C0L, // extdata:/test.txt
        0x001A95E8L, // sdmcwo:/test.txt
        0x001A9610L, // rom:/ExtSaveData.icn
    };

    private static final long[][] RANGES = {
        {0x001A9300L, 0x001A9700L},
        {0x00115000L, 0x00117000L},
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("usage: BoundaryFsMountSurvey.java <output-file>");
        }

        FunctionManager functions = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();
        ReferenceManager references = currentProgram.getReferenceManager();
        Memory memory = currentProgram.getMemory();
        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        decompiler.setSimplificationStyle("decompile");
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("failed to open program in decompiler");
        }

        Set<Function> selected = new LinkedHashSet<>();
        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            out.println("Boundary filesystem mount/path survey");
            out.println("program=" + currentProgram.getName());

            for (long raw : STRING_ADDRESSES) {
                Address target = toAddr(raw);
                out.println();
                out.println("STRING " + target + " = " + readUtf16(target, memory));
                ReferenceIterator refs = references.getReferencesTo(target);
                while (refs.hasNext()) {
                    Reference ref = refs.next();
                    Function owner = functions.getFunctionContaining(ref.getFromAddress());
                    out.println("  ref " + ref.getFromAddress() + " type=" + ref.getReferenceType() +
                        " owner=" + format(owner));
                    if (owner != null) selected.add(owner);
                }
            }

            for (long[] range : RANGES) {
                InstructionIterator it = listing.getInstructions(
                    new ghidra.program.model.address.AddressSet(
                        toAddr(range[0]), toAddr(range[1])), true);
                while (it.hasNext()) {
                    Instruction ins = it.next();
                    Function owner = functions.getFunctionContaining(ins.getAddress());
                    if (owner != null && owner.getEntryPoint().compareTo(toAddr(range[0])) >= 0 &&
                        owner.getEntryPoint().compareTo(toAddr(range[1])) < 0) {
                        selected.add(owner);
                    }
                }
            }

            for (Function function : selected) {
                out.println();
                out.println("============================================================");
                out.println("FUNCTION " + format(function));
                out.println("callers=" + function.getCallingFunctions(monitor));
                out.println("callees=" + function.getCalledFunctions(monitor));
                InstructionIterator instructions = listing.getInstructions(function.getBody(), true);
                while (instructions.hasNext()) {
                    Instruction ins = instructions.next();
                    out.println(ins.getAddress() + "  " + ins);
                }
                DecompileResults result = decompiler.decompileFunction(function, 60, monitor);
                out.println("--- decompile ---");
                if (result.decompileCompleted() && result.getDecompiledFunction() != null) {
                    out.println(result.getDecompiledFunction().getC());
                } else {
                    out.println("FAILED: " + result.getErrorMessage());
                }
            }
        } finally {
            decompiler.dispose();
        }
    }

    private String readUtf16(Address start, Memory memory) throws Exception {
        StringBuilder out = new StringBuilder();
        Address cursor = start;
        for (int i = 0; i < 256; i++) {
            int value = (memory.getByte(cursor) & 0xff) |
                ((memory.getByte(cursor.add(1)) & 0xff) << 8);
            if (value == 0) break;
            out.append((char)value);
            cursor = cursor.add(2);
        }
        return out.toString();
    }

    private String format(Function function) {
        return function == null ? "<none>" : function.getName() + "@" + function.getEntryPoint();
    }
}
