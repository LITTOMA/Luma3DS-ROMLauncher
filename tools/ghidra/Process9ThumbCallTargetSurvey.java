// Survey callers of a suspected Thumb helper in a raw Process9 binary.
// Arguments: <output> <label> <target>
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
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

public class Process9ThumbCallTargetSurvey extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 3) {
            throw new IllegalArgumentException(
                "usage: Process9ThumbCallTargetSurvey.java <output> <label> <target>");
        }

        Address target = toAddr(args[2]);
        setThumb(target);
        if (currentProgram.getListing().getInstructionAt(target) == null) {
            AddressSet set = new AddressSet(target, target.add(0x400));
            DisassembleCommand command = new DisassembleCommand(target, set, true);
            command.enableCodeAnalysis(true);
            if (!command.applyTo(currentProgram)) {
                throw new IllegalStateException("failed to disassemble " + target);
            }
        }

        FunctionManager functions = currentProgram.getFunctionManager();
        ReferenceManager references = currentProgram.getReferenceManager();
        Function targetFunction = functions.getFunctionContaining(target);
        if (targetFunction == null) {
            targetFunction = createFunction(target, null);
        }
        Set<Function> callers = new LinkedHashSet<>();
        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            out.println("label=" + args[1]);
            out.println("target=" + target + " bytes=" + bytes(target, 32));
            out.println("target_function=" + describe(targetFunction));
            ReferenceIterator iterator = references.getReferencesTo(target);
            while (iterator.hasNext()) {
                Reference reference = iterator.next();
                Function owner = functions.getFunctionContaining(reference.getFromAddress());
                if (owner != null) callers.add(owner);
                Address context = reference.getFromAddress().subtract(8);
                out.println("ref from=" + reference.getFromAddress() +
                    " type=" + reference.getReferenceType() +
                    " owner=" + describe(owner) +
                    " context=" + bytes(context, 32));
            }

            DecompInterface decompiler = new DecompInterface();
            decompiler.toggleCCode(true);
            decompiler.toggleSyntaxTree(true);
            decompiler.setSimplificationStyle("decompile");
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException("failed to open decompiler");
            }
            try {
                if (targetFunction != null) decompile(out, decompiler, targetFunction);
                for (Function caller : callers) decompile(out, decompiler, caller);
            } finally {
                decompiler.dispose();
            }
        }
        println("Thumb call-target survey written to " + args[0]);
    }

    private void decompile(PrintWriter out, DecompInterface decompiler, Function function) {
        out.println();
        out.println("--- decompile " + describe(function) + " ---");
        DecompileResults result = decompiler.decompileFunction(function, 60, monitor);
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

    private void setThumb(Address address) throws Exception {
        if (currentProgram.getListing().getInstructionAt(address) != null) return;
        Register tmode = currentProgram.getProgramContext().getRegister("TMode");
        if (tmode != null) {
            currentProgram.getProgramContext().setValue(
                tmode, address, address, BigInteger.ONE);
        }
    }
}
