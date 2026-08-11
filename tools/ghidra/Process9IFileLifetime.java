// Export the Process9 SD outer-IFile lifetime/refcount implementation.
// @category Nintendo3DS

import java.io.File;
import java.io.PrintWriter;
import java.math.BigInteger;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

public class Process9IFileLifetime extends GhidraScript {
    private static final String[][] TARGETS = {
        {"08078EA0", "SdOuterFileAllocateOrConstruct"},
        {"0806EB18", "SdOuterVslot04"},
        {"08064788", "SdOuterVslot08"},
        {"0806EAB8", "SdOuterVslot0C"},
        {"08064778", "SdOuterVslot10"},
        {"0806EB00", "SdOuterVslot14"},
        {"08064770", "SdOuterVslot24"},
        {"080646E6", "SdOuterVslot28"},
        {"0806471C", "SdOuterVslot30"},
        {"0806473A", "SdOuterVslot34"},
        {"0806475C", "SdOuterVslot38_Read"},
        {"0806EAD8", "SdOuterVslot3C"},
        {"080646B0", "SdOuterVslot40"},
        {"080646BE", "SdOuterVslot48"},
        {"080646F6", "SdOuterVslot4C"},
        {"0806F840", "NcchBackingFactoryOpenAdapter"},
        {"0806E068", "NcchFactoryOpenOrGet"},
        {"08059210", "NcchObjectAttachBackingFile"},
        {"080599FC", "DeleteObjectSized"},
        {"080849C4", "OuterOwnerCleanup"},
        {"08084960", "InnerOwnerCleanup"},
        {"0806BC4C", "InnerFileStateInitialize"},
        {"080797A0", "RegisterInnerFileState"},
        {"08078E28", "LookupExistingInnerFileState"},
        {"0806469C", "SdOuterRestrictedMethod0CImpl"},
        {"08064780", "SdOuterRestrictedMethod14Impl"},
        {"08056E24", "SdOuterRestrictedMethod3CImpl"},
        {"080683EC", "SdOuterReadDirectCaller"},
        {"080689F6", "SdOuterVslot08DirectCaller"},
        {"0806BF92", "SdOuterReadCallSite"},
        {"0806BFF6", "SdOuterVslot10CallSite"},
        {"080591B4", "FactoryOpenedFileOwnerCleanup"},
        {"0808499C", "NcchOwnerCleanup"},
        {"0806E164", "NcchDeletingDestructor"},
        {"0806E190", "NcchReleaseBackingFile"},
        {"08057134", "NcchVslot10"},
        {"080848C0", "InnerBackingOwnerCleanup"},
        {"0806BD74", "InnerFileStateDeletingDestructor"},
        {"0806BD60", "InnerFileStateVslot10"},
        {"0806BD6A", "InnerFileStateVslot14"},
        {"0806BCAC", "InnerFileStateRead"},
        {"0806BD04", "InnerFileStateWrite"},
        {"08079B10", "ReleaseOrLookupInnerFileState"},
        {"08079B54", "InnerFileTableMethodBeforeClose"},
        {"08079C00", "InnerFileTableCloseRef"},
        {"08079C3A", "InnerFileTableMethodAfterClose"},
        {"08079C4A", "InnerFileTableMethodC4A"},
        {"08035D26", "DestroyRegisteredInnerFileState"},
        {"0806F854", "NcchBackingFactoryReleaseAdapter"},
        {"08054464", "InnerFileStateBaseDestructor"},
        {"080650C8", "InnerBackingFileInitialize"},
        {"08036600", "InnerBackingFilePreDestroy"},
    };

    private void dumpRefs(PrintWriter out, Address address) {
        out.println("references-to:");
        ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(address);
        if (!refs.hasNext()) {
            out.println("  (none)");
            return;
        }
        while (refs.hasNext()) {
            Reference ref = refs.next();
            Function owner = currentProgram.getFunctionManager().getFunctionContaining(ref.getFromAddress());
            out.println("  from=" + ref.getFromAddress() + " type=" + ref.getReferenceType() +
                " owner=" + (owner == null ? "(none)" : owner.getName() + "@" + owner.getEntryPoint()));
        }
    }

    private void dumpFunction(PrintWriter out, DecompInterface decompiler, String requested, String label) throws Exception {
        Address address = toAddr(requested);
        if (requested.equalsIgnoreCase("0806E164")) {
            Address end = toAddr("0806E18F");
            currentProgram.getListing().clearCodeUnits(address, end, false);
            Register tmode = currentProgram.getProgramContext().getRegister("TMode");
            currentProgram.getProgramContext().setRegisterValue(
                address, end, new RegisterValue(tmode, BigInteger.ONE));
            disassemble(address);
        }
        Function function = currentProgram.getFunctionManager().getFunctionAt(address);
        if (function == null) {
            function = currentProgram.getFunctionManager().getFunctionContaining(address);
        }
        if (function == null) {
            disassemble(address);
            function = createFunction(address, label);
        }
        out.println();
        out.println("================================================================");
        out.println(label + " requested=" + address);
        dumpRefs(out, address);
        if (function == null) {
            out.println("function=(none)");
            return;
        }
        out.println("function=" + function.getName() + " entry=" + function.getEntryPoint() +
            " body=" + function.getBody());
        out.println("calling-convention=" + function.getCallingConventionName() +
            " signature=" + function.getSignature());

        out.println("--- instructions ---");
        InstructionIterator instructions = currentProgram.getListing().getInstructions(function.getBody(), true);
        while (instructions.hasNext()) {
            Instruction instruction = instructions.next();
            out.println(instruction.getAddress() + "  " + instruction);
        }

        out.println("--- decompile ---");
        DecompileResults result = decompiler.decompileFunction(function, 120, monitor);
        if (result.decompileCompleted() && result.getDecompiledFunction() != null) {
            out.println(result.getDecompiledFunction().getC());
        }
        else {
            out.println("decompile failed: " + result.getErrorMessage());
        }
    }

    private void dumpVtable(PrintWriter out, long baseValue, int bytes) throws Exception {
        Address base = toAddr(Long.toHexString(baseValue));
        Memory memory = currentProgram.getMemory();
        out.println("SD OUTER VTABLE base=" + base);
        for (int offset = 0; offset < bytes; offset += 4) {
            Address cell = base.add(offset);
            long value = Integer.toUnsignedLong(memory.getInt(cell));
            out.printf("  +0x%02X cell=%s value=%08X", offset, cell, value);
            if (value != 0) {
                Address target = toAddr(Long.toHexString(value & ~1L));
                Function function = currentProgram.getFunctionManager().getFunctionAt(target);
                out.print(" target=" + target + (function == null ? "" : " function=" + function.getName()));
            }
            out.println();
            ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(cell);
            while (refs.hasNext()) {
                Reference ref = refs.next();
                Function owner = currentProgram.getFunctionManager().getFunctionContaining(ref.getFromAddress());
                out.println("      cell-ref from=" + ref.getFromAddress() + " type=" + ref.getReferenceType() +
                    " owner=" + (owner == null ? "(none)" : owner.getName() + "@" + owner.getEntryPoint()));
            }
        }
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("usage: Process9IFileLifetime.java <output-file>");
        }

        File output = new File(args[0]);
        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("unable to open program in decompiler");
        }

        try (PrintWriter out = new PrintWriter(output, "UTF-8")) {
            dumpVtable(out, 0x08091FE0L, 0x50);
            out.println();
            dumpVtable(out, 0x08091630L, 0x60);
            out.println();
            dumpVtable(out, 0x080919D8L, 0x60);
            out.println();
            dumpVtable(out, 0x08091EC4L, 0x20);
            out.println();
            dumpVtable(out, 0x08091ED4L, 0x10);
            out.println();
            dumpVtable(out, 0x08090B28L, 0x30);
            for (String[] target : TARGETS) {
                dumpFunction(out, decompiler, target[0], target[1]);
            }
        }
        finally {
            decompiler.dispose();
        }
        println("Process9 IFile lifetime report written to " + output.getAbsolutePath());
    }
}
