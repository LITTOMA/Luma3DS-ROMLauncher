// Seed the known ARM entry points in Boundary's decompressed .code image.
// @category Nintendo3DS

import java.math.BigInteger;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;

public class BoundarySeed extends GhidraScript {
    private static final String[][] SEEDS = {
        {"00100000", "BoundaryEntry"},
        {"00115544", "BoundaryFsOperation8"},
        {"001156D4", "BoundaryFsObjectInitialize"},
        {"00115990", "BoundaryFsObjectAcquire"},
        {"00120D74", "BoundaryFsCommandA"},
        {"00120DE0", "BoundaryFsCommandB"},
        {"00121B10", "BoundaryConvertFsArgument"},
        {"00158F2C", "BoundaryCrashOwner"},
        {"00160784", "BoundaryOpenPersistentArchive"},
        {"00161938", "BoundaryRecordFatalResult"},
        {"0015A450", "BoundaryFatalResultFallback"},
    };

    @Override
    protected void run() throws Exception {
        Register tMode = currentProgram.getLanguage().getRegister("TMode");
        if (tMode == null) {
            throw new IllegalStateException("ARM TMode register is unavailable");
        }

        for (String[] seed : SEEDS) {
            Address address = toAddr(seed[0]);
            currentProgram.getProgramContext().setValue(
                tMode, address, address, BigInteger.ZERO);
            if (getInstructionAt(address) == null) {
                DisassembleCommand command = new DisassembleCommand(
                    new AddressSet(address, address), null, true);
                command.setInitialContext(
                    new RegisterValue(tMode, BigInteger.ZERO));
                command.applyTo(currentProgram, monitor);
            }
            Function function = getFunctionAt(address);
            if (function == null && getInstructionAt(address) != null) {
                function = createFunction(address, seed[1]);
            }
            if (function != null && !seed[1].equals(function.getName())) {
                function.setName(seed[1], SourceType.USER_DEFINED);
            }
            currentProgram.getSymbolTable().addExternalEntryPoint(address);
        }
    }
}
