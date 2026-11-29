// Emit exact instruction listings for one or more ARM/Thumb function entries.
// Arguments: <output> <label> <thumb|arm> <address> [<address> ...]
// @category Nintendo3DS

import java.io.File;
import java.io.PrintWriter;
import java.math.BigInteger;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;

public class Process9InstructionListing extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 4) {
            throw new IllegalArgumentException(
                "usage: Process9InstructionListing.java <output> <label> " +
                "<thumb|arm> <address> [<address> ...]");
        }

        boolean thumb = args[2].equalsIgnoreCase("thumb");
        if (!thumb && !args[2].equalsIgnoreCase("arm")) {
            throw new IllegalArgumentException("mode must be thumb or arm");
        }

        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            out.println("label=" + args[1]);
            out.println("mode=" + (thumb ? "thumb" : "arm"));
            for (int index = 3; index < args.length; index++) {
                Address entry = toAddr(args[index]);
                setMode(entry, thumb);
                ensureDisassembled(entry);
                Function function = currentProgram.getFunctionManager()
                    .getFunctionContaining(entry);
                if (function == null) function = createFunction(entry, null);

                out.println();
                out.println("function=" + function.getName() + "@" +
                    function.getEntryPoint() + " body=" + function.getBody());
                InstructionIterator instructions = currentProgram.getListing()
                    .getInstructions(function.getBody(), true);
                while (instructions.hasNext()) {
                    Instruction instruction = instructions.next();
                    out.printf("%s  %-12s  %s%n", instruction.getAddress(),
                        bytes(instruction), instruction.toString());
                }
            }
        }
        println("Instruction listing written to " + args[0]);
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
        AddressSet set = new AddressSet(address, address.add(0x800));
        DisassembleCommand command = new DisassembleCommand(address, set, true);
        command.enableCodeAnalysis(true);
        if (!command.applyTo(currentProgram)) {
            throw new IllegalStateException("failed to disassemble " + address);
        }
    }

    private String bytes(Instruction instruction) throws Exception {
        byte[] data = instruction.getBytes();
        StringBuilder result = new StringBuilder();
        for (byte item : data) result.append(String.format("%02X", item & 0xff));
        return result.toString();
    }
}
