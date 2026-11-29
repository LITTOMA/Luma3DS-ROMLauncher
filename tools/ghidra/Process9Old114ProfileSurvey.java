// Seed and audit the OLD 3DS Process9 layout shared by system 11.4-11.7.
// Run once as a pre-script with `seed`, then as a post-script with an output path.
// @category Nintendo3DS

import java.io.File;
import java.io.PrintWriter;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.List;
import java.util.Set;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.Pointer32DataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CodeUnitIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;

public class Process9Old114ProfileSurvey extends GhidraScript {
    private static final String[][] FUNCTIONS = {
        // address, name, state (A/T)
        {"0802B134", "Old114_Process9AllocateVeneer", "A"},
        {"080289A0", "Old114_NoopRelease", "T"},
        {"0805E850", "Old114_GetOrCreateInstalledTitleState", "T"},
        {"0806E3DC", "Old114_ValidateInstalledContentSelector", "T"},
        {"0806E488", "Old114_GetInstalledContentIdentity", "T"},
        {"0806E554", "Old114_InstalledDigestHelper", "T"},
        {"0806E600", "Old114_InstalledDigestMode1Wrapper", "T"},
        {"0806E764", "Old114_InstalledDigestMode0Wrapper", "T"},
        {"08078BA8", "Old114_OpenProgramOuterFile", "T"},
        {"0808742C", "Old114_FspxiCommandDispatcher", "A"},
        {"08089590", "Old114_FspxiCommand45", "A"},
        {"08089730", "Old114_FspxiCommand46", "A"},
    };

    private static final String[][] SITES = {
        // aligned address, byte count, description
        {"0802B134", "12", "absolute helper: Process9 allocation veneer"},
        {"080289A0", "4",  "absolute helper: Thumb no-op Release/destructor"},
        {"08078C5A", "4",  "hook 1: capture allocated SD outer IFile"},
        {"0805EA6A", "4",  "hook 2: InstalledTitleState post-init result"},
        {"0805EA96", "16", "absolute continuation after successful state init"},
        {"0806E3E0", "4",  "hook 3: installed-content selector check"},
        {"0806E4D2", "4",  "hook 4: installed-content size comparison"},
        {"0806E554", "16", "absolute helper: installed digest implementation"},
        {"0806E604", "4",  "hook 5: digest mode 1 call"},
        {"0806E768", "4",  "hook 6: digest mode 0 call"},
        {"08089590", "8",  "command 45 replacement start"},
        {"08089730", "8",  "command 46 boundary"},
        {"08093B78", "8",  "backend cave prefix"},
        {"08093C00", "8",  "backend cave suffix"},
    };

    private static final String[][] WINDOWS = {
        {"08078C40", "08078C70", "open allocation/capture context"},
        {"0805EA52", "0805EAB0", "InstalledTitleState post-init and continuation"},
        {"0806E3DC", "0806E410", "installed-content selector prologue"},
        {"0806E4B8", "0806E4E4", "installed-content size compare"},
        {"0806E554", "0806E61C", "digest helper and mode-1 wrapper"},
        {"0806E754", "0806E77C", "digest mode-0 wrapper"},
    };

    private Register tMode;
    private Listing listing;
    private FunctionManager functions;
    private SymbolTable symbols;

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException(
                "usage: Process9Old114ProfileSurvey.java <seed|output-file>");
        }

        initializeProgramAccess();
        if ("seed".equalsIgnoreCase(args[0])) {
            seedProgram();
            println("Seeded OLD 11.4-11.7 Process9 profile functions");
            return;
        }

        seedProgram();
        writeSurvey(new File(args[0]));
        println("OLD 11.4-11.7 Process9 profile survey written to " + args[0]);
    }

    private void initializeProgramAccess() {
        tMode = currentProgram.getProgramContext().getRegister("TMode");
        if (tMode == null) {
            throw new IllegalStateException("selected processor has no ARM TMode register");
        }
        listing = currentProgram.getListing();
        functions = currentProgram.getFunctionManager();
        symbols = currentProgram.getSymbolTable();
    }

    private void seedProgram() throws Exception {
        for (String[] item : FUNCTIONS) {
            ensureFunction(toAddr(item[0]), item[1], "T".equals(item[2]));
        }

        // Make the two jump-table slots explicit data so references are retained.
        definePointer(toAddr("08087564"), "Old114_Command45JumpTableSlot");
        definePointer(toAddr("08087568"), "Old114_Command46JumpTableSlot");
        label(toAddr("08093B80"), "Old114_BackendZeroCaveStart");
        label(toAddr("08093C00"), "Old114_BackendZeroCaveEnd");
    }

    private void writeSurvey(File output) throws Exception {
        ReferenceManager references = currentProgram.getReferenceManager();
        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        decompiler.setSimplificationStyle("decompile");
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("failed to open program in decompiler");
        }

        try (PrintWriter out = new PrintWriter(output, "UTF-8")) {
            out.println("OLD 3DS Process9 11.4-11.7 raw-image profile audit");
            out.println("program=" + currentProgram.getName());
            out.println("language=" + currentProgram.getLanguageID());
            out.println("image_base=" + currentProgram.getImageBase());

            out.println();
            out.println("============================================================");
            out.println("EXACT DEPENDENCY BYTES");
            for (String[] site : SITES) {
                Address address = toAddr(site[0]);
                int size = Integer.parseInt(site[1]);
                out.printf("%s size=0x%x bytes=%s  %s%n",
                    address, size, bytes(address, size), site[2]);
                printReferencesToRange(out, address, address.add(size - 1L), references);
            }

            out.println();
            out.println("============================================================");
            out.println("HOOK CONTEXT WINDOWS");
            for (String[] window : WINDOWS) {
                out.println();
                out.printf("--- %s [%s,%s) ---%n", window[2], window[0], window[1]);
                printDisassembly(out, toAddr(window[0]), toAddr(window[1]).subtract(1));
            }

            out.println();
            out.println("============================================================");
            out.println("FUNCTION SEMANTICS");
            String[] semanticFunctions = {
                "0802B134", "080289A0", "0805E850", "0806E3DC", "0806E488",
                "0806E554", "0806E600", "0806E764", "08078BA8", "0808742C",
                "08089590", "08089730"
            };
            for (String addressText : semanticFunctions) {
                Function function = functions.getFunctionAt(toAddr(addressText));
                printFunction(out, function, references, decompiler);
            }

            out.println();
            out.println("============================================================");
            out.println("COMMAND 45 RANGE AUDIT");
            auditRange(out, toAddr("08089590"), toAddr("08089730"), false, references);
            out.printf("jump_table_slot_45=%s raw_target=0x%08x%n",
                toAddr("08087564"), Integer.toUnsignedLong(getInt(toAddr("08087564"))));
            out.printf("jump_table_slot_46=%s raw_target=0x%08x%n",
                toAddr("08087568"), Integer.toUnsignedLong(getInt(toAddr("08087568"))));

            out.println();
            out.println("============================================================");
            out.println("BACKEND 0x80 RANGE AUDIT");
            out.println("prefix=" + bytes(toAddr("08093B78"), 8));
            auditRange(out, toAddr("08093B80"), toAddr("08093C00"), true, references);
            out.println("suffix=" + bytes(toAddr("08093C00"), 8));
        } finally {
            decompiler.dispose();
        }
    }

    private void auditRange(PrintWriter out, Address start, Address endExclusive,
            boolean requireZero, ReferenceManager references) throws Exception {
        Address end = endExclusive.subtract(1);
        MemoryBlock block = currentProgram.getMemory().getBlock(start);
        boolean allZero = true;
        for (Address at = start; at.compareTo(endExclusive) < 0; at = at.add(1)) {
            if (getByte(at) != 0) allZero = false;
        }
        out.printf("range=[%s,%s) length=0x%x all_zero=%s require_zero=%s%n",
            start, endExclusive, endExclusive.subtract(start), allZero, requireZero);
        out.println("memory_block=" + (block == null ? "(none)" :
            block.getName() + " r=" + block.isRead() + " w=" + block.isWrite() +
            " x=" + block.isExecute() + " initialized=" + block.isInitialized()));

        int codeUnitCount = 0;
        CodeUnitIterator units = listing.getCodeUnits(new AddressSet(start, end), true);
        while (units.hasNext()) {
            CodeUnit unit = units.next();
            codeUnitCount++;
            out.println("defined_unit=" + unit.getAddress() + " " + unit);
        }
        out.println("defined_code_units=" + codeUnitCount);

        int functionCount = 0;
        Iterator<Function> overlap = functions.getFunctionsOverlapping(new AddressSet(start, end));
        while (overlap.hasNext()) {
            Function function = overlap.next();
            functionCount++;
            out.println("overlap_function=" + describe(function) + " body=" + function.getBody());
        }
        out.println("overlap_functions=" + functionCount);
        printReferencesToRange(out, start, end, references);
    }

    private void printFunction(PrintWriter out, Function function,
            ReferenceManager references, DecompInterface decompiler) throws Exception {
        out.println();
        out.println("------------------------------------------------------------");
        if (function == null) {
            out.println("function=NOT_DISCOVERED");
            return;
        }
        out.println("function=" + describe(function) + " body=" + function.getBody());
        out.println("callers=" + formatFunctions(function.getCallingFunctions(monitor)));
        out.println("callees=" + formatFunctions(function.getCalledFunctions(monitor)));
        printReferencesToRange(out, function.getEntryPoint(), function.getEntryPoint(), references);
        out.println("--- disassembly ---");
        InstructionIterator instructions = listing.getInstructions(function.getBody(), true);
        while (instructions.hasNext()) {
            Instruction instruction = instructions.next();
            out.println(instruction.getAddress() + "  " + instruction);
        }
        out.println("--- decompile ---");
        DecompileResults result = decompiler.decompileFunction(function, 240, monitor);
        if (!result.decompileCompleted() || result.getDecompiledFunction() == null) {
            out.println("decompile_error=" + result.getErrorMessage());
        } else {
            out.println(result.getDecompiledFunction().getC());
        }
    }

    private void printDisassembly(PrintWriter out, Address start, Address end) {
        InstructionIterator instructions = listing.getInstructions(new AddressSet(start, end), true);
        while (instructions.hasNext()) {
            Instruction instruction = instructions.next();
            out.println(instruction.getAddress() + "  " + instruction);
        }
    }

    private void printReferencesToRange(PrintWriter out, Address start, Address end,
            ReferenceManager references) {
        int count = 0;
        for (Address at = start; at.compareTo(end) <= 0; at = at.add(1)) {
            ReferenceIterator iterator = references.getReferencesTo(at);
            while (iterator.hasNext()) {
                Reference reference = iterator.next();
                Function owner = functions.getFunctionContaining(reference.getFromAddress());
                out.println("  inbound_ref to=" + at + " from=" + reference.getFromAddress() +
                    " type=" + reference.getReferenceType() + " owner=" + describe(owner));
                count++;
            }
        }
        out.println("  inbound_ref_count=" + count);
    }

    private String bytes(Address start, int size) throws Exception {
        byte[] value = new byte[size];
        currentProgram.getMemory().getBytes(start, value);
        StringBuilder result = new StringBuilder(size * 2);
        for (byte item : value) result.append(String.format("%02X", item & 0xff));
        return result.toString();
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
        if (function != null && !name.equals(function.getName())) {
            function.setName(name, SourceType.USER_DEFINED);
        }
        return function;
    }

    private void definePointer(Address address, String name) throws Exception {
        label(address, name);
        if (!listing.isUndefined(address, address.add(3))) {
            clearListing(address, address.add(3));
        }
        createData(address, new Pointer32DataType());
    }

    private void label(Address address, String name) throws Exception {
        Symbol primary = symbols.getPrimarySymbol(address);
        if (primary == null) {
            createLabel(address, name, true, SourceType.USER_DEFINED);
        } else if (!name.equals(primary.getName())) {
            primary.setName(name, SourceType.USER_DEFINED);
        }
    }

    private String describe(Function function) {
        return function == null ? "(none)" :
            function.getName() + "@" + function.getEntryPoint();
    }

    private String formatFunctions(Set<Function> values) {
        List<Function> sorted = new ArrayList<>(values);
        sorted.sort(Comparator.comparing(Function::getEntryPoint));
        StringBuilder result = new StringBuilder();
        for (Function function : sorted) {
            if (result.length() != 0) result.append(", ");
            result.append(describe(function));
        }
        return result.length() == 0 ? "(none)" : result.toString();
    }
}
