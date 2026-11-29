// Survey pre-11.8 Process9 candidates for the raw-image patch profile.
// Arguments: <output> <label> <allocator> <noop> <open> <state-hook>
//            <state-cont> <size> <content> <digest-helper> <digest-mode1>
//            <digest-mode0> <command45> <backend>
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
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

public class Process9Pre118RawImgSurvey extends GhidraScript {
    private static final String[] NAMES = {
        "allocator_veneer", "noop_release", "open_capture", "state_post_init",
        "state_continuation", "size_compare", "content_check", "digest_helper",
        "digest_mode1", "digest_mode0", "command45", "backend"
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 14) {
            throw new IllegalArgumentException(
                "usage: Process9Pre118RawImgSurvey.java <output> <label> <12 hex addresses>");
        }

        Address[] targets = new Address[NAMES.length];
        for (int i = 0; i < NAMES.length; i++) {
            targets[i] = toAddr(args[i + 2]);
        }

        // Seed only confirmed function entries.  The remaining patch locations are
        // often interior instructions and must not be turned into fake functions.
        setThumb(targets[1]);
        setThumb(targets[7]);
        setArm(targets[0]);
        setArm(targets[10]);
        disassemble(targets[0], false);
        disassemble(targets[1], true);
        disassemble(targets[7], true);
        disassemble(targets[10], false);

        Listing listing = currentProgram.getListing();
        FunctionManager functions = currentProgram.getFunctionManager();
        ReferenceManager refs = currentProgram.getReferenceManager();
        Memory memory = currentProgram.getMemory();
        Set<Function> decompile = new LinkedHashSet<>();

        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            out.println("Process9 pre-11.8 raw-image survey");
            out.println("label=" + args[1]);
            out.println("program=" + currentProgram.getName());
            for (int i = 0; i < targets.length; i++) {
                Address target = targets[i];
                out.println();
                out.println("============================================================");
                out.println(NAMES[i] + "=" + target + " bytes=" + bytes(target, 32));

                if (memory.contains(target)) {
                    Address start = target.subtract(0x20);
                    Address end = target.add(0x40);
                    if (!memory.contains(start)) start = target;
                    if (!memory.contains(end)) end = target;
                    out.println("--- local disassembly ---");
                    InstructionIterator instructions = listing.getInstructions(start, true);
                    while (instructions.hasNext()) {
                        Instruction instruction = instructions.next();
                        if (instruction.getAddress().compareTo(end) > 0) break;
                        out.printf("%s  %s%n", instruction.getAddress(), instruction);
                    }
                }

                Function function = functions.getFunctionContaining(target);
                if (function != null) {
                    out.println("containing_function=" + function.getName() + " entry=" +
                        function.getEntryPoint() + " body=" + function.getBody());
                    decompile.add(function);
                } else {
                    out.println("containing_function=(none)");
                }

                out.println("--- inbound references ---");
                ReferenceIterator iterator = refs.getReferencesTo(target);
                boolean foundReference = false;
                while (iterator.hasNext()) {
                    foundReference = true;
                    Reference reference = iterator.next();
                    Function owner = functions.getFunctionContaining(reference.getFromAddress());
                    out.println("from=" + reference.getFromAddress() + " type=" +
                        reference.getReferenceType() + " owner=" +
                        (owner == null ? "(none)" : owner.getName() + "@" + owner.getEntryPoint()));
                }
                if (!foundReference) out.println("(none)");
            }

            DecompInterface decompiler = new DecompInterface();
            decompiler.toggleCCode(true);
            decompiler.toggleSyntaxTree(true);
            decompiler.setSimplificationStyle("decompile");
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException("failed to open program in decompiler");
            }
            try {
                for (Function function : decompile) {
                    out.println();
                    out.println("============================================================");
                    out.println("--- decompile " + function.getName() + "@" + function.getEntryPoint() + " ---");
                    DecompileResults result = decompiler.decompileFunction(function, 180, monitor);
                    if (!result.decompileCompleted() || result.getDecompiledFunction() == null) {
                        out.println("decompile_error=" + result.getErrorMessage());
                    } else {
                        out.println(result.getDecompiledFunction().getC());
                    }
                }
            } finally {
                decompiler.dispose();
            }
        }
        println("Process9 pre-11.8 raw-image survey written to " + args[0]);
    }

    private String bytes(Address address, int requested) throws Exception {
        int length = requested;
        long remaining = currentProgram.getMemory().getMaxAddress().subtract(address) + 1;
        if (remaining < length) length = (int) remaining;
        byte[] data = getBytes(address, length);
        StringBuilder result = new StringBuilder();
        for (byte item : data) result.append(String.format("%02X", item & 0xff));
        return result.toString();
    }

    private void setThumb(Address address) throws Exception {
        if (currentProgram.getListing().getInstructionAt(address) != null) {
            return;
        }
        Register tmode = currentProgram.getProgramContext().getRegister("TMode");
        if (tmode != null) {
            currentProgram.getProgramContext().setValue(
                tmode, address, address, BigInteger.ONE);
        }
    }

    private void setArm(Address address) throws Exception {
        if (currentProgram.getListing().getInstructionAt(address) != null) {
            return;
        }
        Register tmode = currentProgram.getProgramContext().getRegister("TMode");
        if (tmode != null) {
            currentProgram.getProgramContext().setValue(
                tmode, address, address, BigInteger.ZERO);
        }
    }

    private void disassemble(Address address, boolean thumb) throws Exception {
        if (currentProgram.getListing().getInstructionAt(address) != null) {
            return;
        }
        Register tmode = currentProgram.getProgramContext().getRegister("TMode");
        if (tmode != null) {
            currentProgram.getProgramContext().setValue(
                tmode, address, address, thumb ? BigInteger.ONE : BigInteger.ZERO);
            DisassembleCommand command = new DisassembleCommand(
                new AddressSet(address, address), null, true);
            command.setInitialContext(new RegisterValue(tmode, thumb ? BigInteger.ONE : BigInteger.ZERO));
            command.applyTo(currentProgram, monitor);
        }
    }
}
