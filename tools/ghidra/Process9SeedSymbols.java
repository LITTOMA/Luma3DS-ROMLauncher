// Seed confirmed Process9 symbols and ARM/Thumb vtables before another analysis pass.
// @category Nintendo3DS

import java.math.BigInteger;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.Pointer32DataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;

public class Process9SeedSymbols extends GhidraScript {
    private static final String[][] FUNCTIONS = {
        {"0803ED1C", "BuildInstalledTmdPath"},
        {"0803EDD0", "BuildInstalledContentDirectoryPath"},
        {"0803EE88", "ResolveInstalledContentIndex"},
        {"0803EF6C", "SelectCardOrInstalledContentPath"},
        {"0803E548", "PxiPmRegisterProgram"},
        {"0803E704", "PxiPmUnregisterProgram"},
        {"0803E76C", "PxiPmGetProgramInfo"},
        {"0803E7D0", "PxiPmGetAndValidateProgramInfo"},
        {"0803E8A8", "PxiPmFindLiveRecord"},
        {"0803EC74", "PxiPmRetainArm9AccessBits"},
        {"0803ECBC", "PxiPmReleaseArm9AccessBits"},
        {"08059210", "NcchObjectAttachBackingFile"},
        {"0802EBA0", "InstalledTitleStateInitialize"},
        {"08054A90", "InstalledTitleStateResolveSource"},
        {"0805BD6C", "InstalledTitleStateBaseInitialize"},
        {"0805E1F0", "NcchReadExact"},
        {"0805FB0C", "RegisterArchiveObject"},
        {"08061976", "RecursiveLockAcquire"},
        {"08061C14", "RecursiveLockInit"},
        {"0806475C", "SdOuterFileRead"},
        {"080647AC", "ReadNcchHeader200"},
        {"0806A308", "CreateProgramContentRecord"},
        {"0806C384", "InstalledTitleStateOpenContentSource"},
        {"0806C4FC", "InstalledTitleStateAcquireParsedNcch"},
        {"0806C4CE", "InstalledContentIdentityGetPair"},
        {"0806C588", "InstalledTitleStateReleaseParsedNcch"},
        {"0806D058", "InstalledTitleStateCreateArchiveBackend"},
        {"0806D11E", "InstalledTitleStateReleaseArchiveBackend"},
        {"0806D8A0", "InstalledContentLookup"},
        {"0806DA28", "InstalledTitleStateOpenSpecialContent"},
        {"0806E068", "NcchFactoryOpenOrGet"},
        {"0806E444", "NcchArchiveBackendInitialize"},
        {"0806E388", "BuildNcchOpenDescriptor"},
        {"0806E170", "NcchBackingFactoryConstructor"},
        {"0806EE40", "OpenCardOrInstalledNcch"},
        {"0806F840", "NcchBackingFactoryOpen"},
        {"0806FB38", "NcchParserDispatchIdentityPair"},
        {"0806FBE4", "NcchParserDispatchIdentityPairNeighbor"},
        {"0806FDCC", "NcchParserInitialize"},
        {"0806BAE0", "NcchArchiveBackendOpenFile"},
        {"0806B304", "NcchArchiveBackendOpenFileCore"},
        {"0806B6B2", "NcchArchiveBackendPostOpen"},
        {"0806B7C8", "NcchArchiveBackendOpenContent"},
        {"0806B6CC", "NcchArchiveBackendAcquireNcch"},
        {"0806E5C4", "NcchArchiveBackendAcquireParsedNcch"},
        {"0806E6C8", "NcchArchiveBackendReleaseParsedNcch"},
        {"0806E6D4", "NcchArchiveBackendValidateContentSelector"},
        {"0806E750", "InstalledContentSourceGetIdentity"},
        {"0806E780", "NcchArchiveBackendGetContentIdentity"},
        {"0806E840", "InstalledContentSourceNeighbor"},
        {"0806E9E0", "InstalledContentSourcePrepare"},
        {"0806CFFC", "ResolveInstalledContentIdentity"},
        {"0806B7EC", "NcchArchiveBackendOpenContentCase0"},
        {"0806B858", "NcchArchiveBackendOpenContentCase1"},
        {"0806B8FE", "NcchArchiveBackendOpenContentCase2"},
        {"0806B916", "NcchArchiveBackendOpenContentCase3"},
        {"0806B92E", "NcchArchiveBackendOpenContentCase4"},
        {"0806EA66", "NcchArchiveBackendDeletingDestructor"},
        {"0806EA74", "NcchArchiveBackendDestructor"},
        {"080769FC", "OpenProgramAndAllocateHandleSlot"},
        {"08076B24", "OpenAndRegisterProgram"},
        {"08076BBC", "ReadProgramExheader"},
        {"08076BD0", "ReadProgramPart"},
        {"08076F86", "ReadProgramAccessDescriptor"},
        {"08076F9C", "OpenProgramContent"},
        {"08076C1C", "NcchArchiveOpenFile"},
        {"080777A4", "InstalledMediaOpenNcchNeighborA"},
        {"080777AC", "InstalledMediaOpenNcchNeighborB"},
        {"080777B4", "InstalledMediaOpenNcch"},
        {"08082274", "InstalledTitleStateOpenSpecialContentImpl"},
        {"0808A3B0", "PxiPmCommandDispatcher"},
    };

    private static final String[][] VTABLES = {
        {"080915E4", "14", "ProgramContentArchiveVtable"},
        {"08091CEC", "43", "InstalledTitleStateVtable"},
        {"08091ED4", "16", "NcchBackingFactoryVtable"},
        {"08091FE0", "20", "SdOuterFileVtable"},
        {"08091F30", "18", "NcchArchiveBackendVtable"},
        {"08092ED0", "18", "NcchArchiveVtable"},
    };

    private Register tMode;
    private Listing listing;
    private FunctionManager functions;
    private SymbolTable symbols;

    @Override
    protected void run() throws Exception {
        tMode = currentProgram.getProgramContext().getRegister("TMode");
        if (tMode == null) {
            throw new IllegalStateException("selected processor has no ARM TMode register");
        }
        listing = currentProgram.getListing();
        functions = currentProgram.getFunctionManager();
        symbols = currentProgram.getSymbolTable();

        for (String[] table : VTABLES) {
            defineVtable(toAddr(table[0]), Integer.parseInt(table[1]), table[2]);
        }
        for (String[] item : FUNCTIONS) {
            ensureFunction(toAddr(item[0]), item[1], true);
        }

        label(toAddr("080915EC"), "ProgramContentArchive_OpenFileSlot");
        label(toAddr("08091EDC"), "NcchBackingFactory_OpenSlot");
        label(toAddr("08092018"), "SdOuterFile_ReadSlot");
        println("Seeded confirmed Process9 symbols and vtables");
    }

    private void defineVtable(Address base, int count, String name) throws Exception {
        label(base, name);
        for (int index = 0; index < count; index++) {
            Address slot = base.add(index * 4L);
            long rawTarget = Integer.toUnsignedLong(getInt(slot));

            if (!listing.isUndefined(slot, slot.add(3))) {
                clearListing(slot, slot.add(3));
            }
            createData(slot, new Pointer32DataType());

            if (rawTarget == 0) {
                continue;
            }
            boolean thumb = (rawTarget & 1) != 0;
            Address target = toAddr(rawTarget & ~1L);
            if (currentProgram.getMemory().contains(target)) {
                ensureFunction(target, null, thumb);
            }
        }
    }

    private Function ensureFunction(Address address, String name, boolean thumb) throws Exception {
        BigInteger mode = thumb ? BigInteger.ONE : BigInteger.ZERO;
        Function function = functions.getFunctionAt(address);
        if (function == null) {
            if (listing.getInstructionAt(address) == null) {
                currentProgram.getProgramContext().setValue(tMode, address, address, mode);
                DisassembleCommand command = new DisassembleCommand(
                    new AddressSet(address, address), null, true);
                command.setInitialContext(new RegisterValue(tMode, mode));
                command.applyTo(currentProgram, monitor);
            }
            function = functions.getFunctionAt(address);
            if (function == null && listing.getInstructionAt(address) != null) {
                function = createFunction(address, null);
            }
        }
        if (function != null && name != null && !name.equals(function.getName())) {
            function.setName(name, SourceType.USER_DEFINED);
        }
        return function;
    }

    private void label(Address address, String name) throws Exception {
        Symbol primary = symbols.getPrimarySymbol(address);
        if (primary == null) {
            createLabel(address, name, true, SourceType.USER_DEFINED);
        } else if (!name.equals(primary.getName())) {
            primary.setName(name, SourceType.USER_DEFINED);
        }
    }
}
