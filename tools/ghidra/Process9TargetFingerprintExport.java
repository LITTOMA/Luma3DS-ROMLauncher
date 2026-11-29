// Export relocation-insensitive fingerprints for explicitly supplied Thumb
// function entries. This is a triage aid only: candidates still require ABI,
// caller/vtable, and range validation before becoming runtime profiles.
// Arguments: <output.tsv> <label> <target> [target ...]
// @category Nintendo3DS

import java.io.File;
import java.io.PrintWriter;
import java.math.BigInteger;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.scalar.Scalar;

public class Process9TargetFingerprintExport extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 3) {
            throw new IllegalArgumentException(
                "usage: Process9TargetFingerprintExport.java <output.tsv> <label> <target> [target ...]");
        }

        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            out.println("# label=" + args[1]);
            out.println("entry\tbodyBytes\tinstructions\ttokens");
            for (int i = 2; i < args.length && !monitor.isCancelled(); i++) {
                Address target = toAddr(args[i]);
                forceThumb(target);
                Function function = currentProgram.getFunctionManager().getFunctionAt(target);
                if (function == null) function = createFunction(target, null);
                if (function == null) {
                    out.println(target + "\t0\t0\t(function-create-failed)");
                    continue;
                }

                StringBuilder tokens = new StringBuilder();
                int count = 0;
                InstructionIterator instructions = currentProgram.getListing()
                    .getInstructions(function.getBody(), true);
                while (instructions.hasNext()) {
                    if (count != 0) tokens.append(',');
                    appendInstruction(tokens, instructions.next());
                    count++;
                }
                out.print(target);
                out.print('\t');
                out.print(function.getBody().getNumAddresses());
                out.print('\t');
                out.print(count);
                out.print('\t');
                out.println(tokens);
            }
        }
        println("Process9 target fingerprints written to " + args[0]);
    }

    private void forceThumb(Address address) throws Exception {
        if (currentProgram.getListing().getInstructionAt(address) != null &&
            currentProgram.getFunctionManager().getFunctionAt(address) != null) return;
        clearListing(address, address.add(1));
        Register tmode = currentProgram.getProgramContext().getRegister("TMode");
        if (tmode == null) throw new IllegalStateException("missing TMode register");
        currentProgram.getProgramContext().setValue(tmode, address, address, BigInteger.ONE);
        DisassembleCommand command = new DisassembleCommand(
            new AddressSet(address, address.add(0x400)), null, true);
        command.setInitialContext(new RegisterValue(tmode, BigInteger.ONE));
        command.enableCodeAnalysis(true);
        if (!command.applyTo(currentProgram, monitor)) {
            throw new IllegalStateException("failed to disassemble " + address);
        }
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
            long value = ((Scalar)object).getSignedValue();
            if (value >= -0x400 && value <= 0x400) out.append('#').append(value);
            else out.append("#*");
        } else {
            out.append(object.getClass().getSimpleName());
        }
    }
}
