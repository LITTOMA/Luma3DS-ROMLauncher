// Decompile multiple confirmed/suspected Thumb function entries and their callers.
// Arguments: <output> <label> <target> [target ...]
// @category Nintendo3DS

import java.io.File;
import java.io.PrintWriter;
import java.math.BigInteger;
import java.util.LinkedHashSet;
import java.util.Set;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

public class Process9ThumbTargetsSurvey extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 3) {
            throw new IllegalArgumentException(
                "usage: Process9ThumbTargetsSurvey.java <output> <label> <target> [target ...]");
        }

        FunctionManager functions = currentProgram.getFunctionManager();
        ReferenceManager references = currentProgram.getReferenceManager();
        Set<Function> targetFunctions = new LinkedHashSet<>();
        Set<Function> callers = new LinkedHashSet<>();

        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            out.println("label=" + args[1]);
            for (int i = 2; i < args.length; i++) {
                Address target = toAddr(args[i]);
                forceThumb(target);
                Function function = functions.getFunctionAt(target);
                if (function == null) function = functions.getFunctionContaining(target);
                if (function == null || !function.getEntryPoint().equals(target)) {
                    function = createFunction(target, null);
                }
                if (function != null) targetFunctions.add(function);

                out.println();
                out.println("target=" + target + " bytes=" + bytes(target, 48));
                out.println("function=" + describe(function));
                ReferenceIterator iterator = references.getReferencesTo(target);
                boolean found = false;
                while (iterator.hasNext()) {
                    found = true;
                    Reference reference = iterator.next();
                    Function owner = functions.getFunctionContaining(reference.getFromAddress());
                    if (owner != null) callers.add(owner);
                    out.println("ref from=" + reference.getFromAddress() +
                        " type=" + reference.getReferenceType() +
                        " owner=" + describe(owner));
                }
                if (!found) out.println("ref (none)");
            }

            DecompInterface decompiler = new DecompInterface();
            decompiler.toggleCCode(true);
            decompiler.toggleSyntaxTree(true);
            decompiler.setSimplificationStyle("decompile");
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException("failed to open decompiler");
            }
            try {
                for (Function function : targetFunctions) decompile(out, decompiler, function);
                for (Function function : callers) {
                    if (!targetFunctions.contains(function)) decompile(out, decompiler, function);
                }
            } finally {
                decompiler.dispose();
            }
        }
        println("Process9 Thumb-target survey written to " + args[0]);
    }

    private void forceThumb(Address address) throws Exception {
        clearListing(address, address.add(1));
        Register tmode = currentProgram.getProgramContext().getRegister("TMode");
        if (tmode == null) throw new IllegalStateException("missing TMode register");
        currentProgram.getProgramContext().setValue(
            tmode, address, address, BigInteger.ONE);
        DisassembleCommand command = new DisassembleCommand(
            new AddressSet(address, address.add(0x400)), null, true);
        command.setInitialContext(new RegisterValue(tmode, BigInteger.ONE));
        command.enableCodeAnalysis(true);
        if (!command.applyTo(currentProgram, monitor)) {
            throw new IllegalStateException("failed to disassemble " + address);
        }
    }

    private void decompile(PrintWriter out, DecompInterface decompiler, Function function) {
        out.println();
        out.println("--- decompile " + describe(function) + " ---");
        DecompileResults result = decompiler.decompileFunction(function, 120, monitor);
        if (!result.decompileCompleted() || result.getDecompiledFunction() == null) {
            out.println("(failed: " + result.getErrorMessage() + ")");
        } else {
            out.println(result.getDecompiledFunction().getC());
        }
    }

    private String describe(Function function) {
        if (function == null) return "(none)";
        return function.getName() + "@" + function.getEntryPoint() +
            " body=" + function.getBody();
    }

    private String bytes(Address address, int requested) throws Exception {
        byte[] data = getBytes(address, requested);
        StringBuilder result = new StringBuilder();
        for (byte item : data) result.append(String.format("%02X", item & 0xff));
        return result.toString();
    }
}
