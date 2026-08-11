// Recover the SD outer-file write gates and their direct callers.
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
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

public class Process9FileWriteSurvey extends GhidraScript {
    private static final String[] TARGETS = {
        "0802EBA0", "0802EB70", "0802EF24", "0802F054",
        "08056E24", "0806469C", "0806475C", "08064780",
        "080683EC", "08068426", "0806EAB8", "0806EAD8", "0806EB00",
        "0806B2A0", "0806C384", "0806C490", "0806C4CE",
        "0806E780", "0806E84C", "0806E9E0", "0808771C"
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) throw new IllegalArgumentException(
            "usage: Process9FileWriteSurvey.java <output-file>");

        FunctionManager functions = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();
        ReferenceManager references = currentProgram.getReferenceManager();
        Register tMode = currentProgram.getLanguage().getRegister("TMode");

        for (String text : TARGETS) {
            Address address = toAddr(text);
            if (functions.getFunctionContaining(address) != null) continue;
            currentProgram.getProgramContext().setValue(tMode, address, address,
                BigInteger.ONE);
            DisassembleCommand command = new DisassembleCommand(
                new AddressSet(address, address), null, true);
            command.setInitialContext(new RegisterValue(tMode, BigInteger.ONE));
            command.applyTo(currentProgram, monitor);
            if (listing.getInstructionAt(address) != null &&
                functions.getFunctionAt(address) == null) createFunction(address, null);
        }

        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        decompiler.setSimplificationStyle("decompile");
        decompiler.openProgram(currentProgram);

        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            for (String text : TARGETS) {
                Address requested = toAddr(text);
                Function function = functions.getFunctionContaining(requested);
                out.println();
                out.println("============================================================");
                out.println("requested=" + requested + " function=" + describe(function));
                if (function == null) continue;
                out.println("body=" + function.getBody());
                out.println("callers=" + format(function.getCallingFunctions(monitor)));
                out.println("callees=" + format(function.getCalledFunctions(monitor)));
                out.println("references-to-entry:");
                ReferenceIterator refs = references.getReferencesTo(function.getEntryPoint());
                while (refs.hasNext()) {
                    Reference ref = refs.next();
                    out.println("  " + ref.getFromAddress() + " " + ref.getReferenceType() +
                        " owner=" + describe(functions.getFunctionContaining(ref.getFromAddress())));
                }
                out.println("disassembly:");
                InstructionIterator it = listing.getInstructions(function.getBody(), true);
                while (it.hasNext()) {
                    Instruction ins = it.next();
                    out.println(ins.getAddress() + "  " + ins);
                }
                DecompileResults result = decompiler.decompileFunction(function, 180, monitor);
                out.println("decompile:");
                out.println(result.decompileCompleted() && result.getDecompiledFunction() != null ?
                    result.getDecompiledFunction().getC() : result.getErrorMessage());
            }
        } finally {
            decompiler.dispose();
        }
    }

    private String describe(Function function) {
        return function == null ? "(none)" : function.getName() + "@" + function.getEntryPoint();
    }

    private String format(Set<Function> functions) {
        List<Function> list = new ArrayList<>(functions);
        list.sort(Comparator.comparing(Function::getEntryPoint));
        StringBuilder text = new StringBuilder();
        for (Function function : list) {
            if (text.length() != 0) text.append(", ");
            text.append(describe(function));
        }
        return text.length() == 0 ? "(none)" : text.toString();
    }
}
