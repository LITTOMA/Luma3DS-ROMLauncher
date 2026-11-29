// Disassemble, list, and decompile selected Process9 functions.
// Arguments: <output> <label> <thumb|arm> <address> [address ...]
// @category Nintendo3DS

import java.io.File;
import java.io.PrintWriter;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.Reference;

public class Process9TargetFunctionSurvey extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 4) {
            throw new IllegalArgumentException(
                "usage: Process9TargetFunctionSurvey.java <output> <label> " +
                "<thumb|arm> <address> [address ...]");
        }

        boolean thumb = args[2].equalsIgnoreCase("thumb");
        if (!thumb && !args[2].equalsIgnoreCase("arm")) {
            throw new IllegalArgumentException("mode must be thumb or arm");
        }

        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        decompiler.setSimplificationStyle("decompile");
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("failed to open decompiler");
        }

        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            out.println("label=" + args[1]);
            out.println("mode=" + (thumb ? "thumb" : "arm"));
            for (int index = 3; index < args.length; index++) {
                Address requested = toAddr(args[index]);
                setMode(requested, thumb);
                ensureDisassembled(requested);
                Function function = currentProgram.getFunctionManager()
                    .getFunctionContaining(requested);
                if (function == null) function = createFunction(requested, null);

                out.println();
                out.println("============================================================");
                out.println("requested=" + requested);
                out.println("function=" + describe(function));
                out.println("callers=" + formatFunctions(function.getCallingFunctions(monitor)));
                out.println("callees=" + formatFunctions(function.getCalledFunctions(monitor)));
                out.println("--- disassembly ---");
                InstructionIterator instructions = currentProgram.getListing()
                    .getInstructions(function.getBody(), true);
                while (instructions.hasNext()) {
                    Instruction instruction = instructions.next();
                    StringBuilder refs = new StringBuilder();
                    for (Reference reference : instruction.getReferencesFrom()) {
                        if (refs.length() != 0) refs.append(", ");
                        refs.append(reference.getReferenceType())
                            .append("->").append(reference.getToAddress());
                    }
                    out.printf("%s  %-12s  %-28s", instruction.getAddress(),
                        bytes(instruction), instruction.toString());
                    if (refs.length() != 0) out.print(" ; " + refs);
                    out.println();
                }

                out.println("--- decompile ---");
                DecompileResults result = decompiler.decompileFunction(function, 120, monitor);
                if (!result.decompileCompleted() || result.getDecompiledFunction() == null) {
                    out.println("(failed: " + result.getErrorMessage() + ")");
                } else {
                    out.println(result.getDecompiledFunction().getC());
                }
            }
        } finally {
            decompiler.dispose();
        }
        println("Process9 target-function survey written");
    }

    private void setMode(Address address, boolean thumb) throws Exception {
        if (currentProgram.getListing().getInstructionAt(address) != null) return;
        Register tmode = currentProgram.getProgramContext().getRegister("TMode");
        if (tmode != null) {
            currentProgram.getProgramContext().setValue(
                tmode, address, address, thumb ? BigInteger.ONE : BigInteger.ZERO);
        }
    }

    private void ensureDisassembled(Address address) throws Exception {
        if (currentProgram.getListing().getInstructionAt(address) != null) return;
        AddressSet set = new AddressSet(address, address.add(0x1000));
        DisassembleCommand command = new DisassembleCommand(address, set, true);
        command.enableCodeAnalysis(true);
        if (!command.applyTo(currentProgram)) {
            throw new IllegalStateException("failed to disassemble " + address);
        }
    }

    private String bytes(Instruction instruction) throws Exception {
        StringBuilder result = new StringBuilder();
        for (byte item : instruction.getBytes()) {
            result.append(String.format("%02X", item & 0xff));
        }
        return result.toString();
    }

    private String describe(Function function) {
        return function.getName() + "@" + function.getEntryPoint() +
            " body=" + function.getBody();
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
