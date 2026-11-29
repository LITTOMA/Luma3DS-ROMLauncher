// Export relocation-insensitive instruction fingerprints for every Process9
// function.  Intended for cross-version triage only; semantic candidates must
// still be confirmed by decompilation and reference/range audits.
// Arguments: <output.tsv> <label>
// @category Nintendo3DS

import java.io.File;
import java.io.PrintWriter;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.scalar.Scalar;

public class Process9FunctionFingerprintExport extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2) {
            throw new IllegalArgumentException(
                "usage: Process9FunctionFingerprintExport.java <output.tsv> <label>");
        }

        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            out.println("# label=" + args[1]);
            out.println("entry\tbodyBytes\tinstructions\ttokens");
            FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
            while (functions.hasNext() && !monitor.isCancelled()) {
                Function function = functions.next();
                InstructionIterator instructions = currentProgram.getListing()
                    .getInstructions(function.getBody(), true);
                StringBuilder tokens = new StringBuilder();
                int instructionCount = 0;
                while (instructions.hasNext()) {
                    Instruction instruction = instructions.next();
                    if (instructionCount != 0) tokens.append(',');
                    appendInstruction(tokens, instruction);
                    instructionCount++;
                }
                if (instructionCount == 0) continue;
                out.print(function.getEntryPoint());
                out.print('\t');
                out.print(function.getBody().getNumAddresses());
                out.print('\t');
                out.print(instructionCount);
                out.print('\t');
                out.println(tokens);
            }
        }
        println("Process9 function fingerprints written to " + args[0]);
    }

    private void appendInstruction(StringBuilder out, Instruction instruction) {
        out.append(instruction.getMnemonicString().toLowerCase());
        for (int operand = 0; operand < instruction.getNumOperands(); operand++) {
            out.append(':');
            Object[] objects = instruction.getOpObjects(operand);
            if (objects.length == 0) {
                out.append('?');
                continue;
            }
            for (int index = 0; index < objects.length; index++) {
                if (index != 0) out.append('+');
                appendObject(out, objects[index]);
            }
        }
    }

    private void appendObject(StringBuilder out, Object object) {
        if (object instanceof Register) {
            out.append(((Register)object).getName().toLowerCase());
        } else if (object instanceof Address) {
            out.append('@');
        } else if (object instanceof Scalar) {
            Scalar scalar = (Scalar)object;
            long value = scalar.getSignedValue();
            // Keep small ABI/layout constants, but normalize absolute addresses,
            // Result codes, and relocated literal values.
            if (value >= -0x400 && value <= 0x400) {
                out.append('#').append(value);
            } else {
                out.append("#*");
            }
        } else {
            out.append(object.getClass().getSimpleName());
        }
    }
}
