// Trace FSPXI OpenArchive/OpenFile/WriteFile through installed-title and save-data backends.
// @category Nintendo3DS

import java.io.File;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

public class Process9SaveArchiveSurvey extends GhidraScript {
    private static final String[] ADDRESSES = {
        "0802B1E4", // register/archive result pair
        "0802B418", // ARCHIVE_SAVEDATA_AND_CONTENT2 (0x2345678e)
        "0802B588",
        "0802B888",
        "0802BA1C",
        "0802BBA8",
        "0802C248",
        "0805AD1C", // FSPXI OpenArchive frontend
        "08060374", // title-content media dispatcher
        "0802CF90", // installed-title archive open
        "08057EFC", // caller of installed-title state lookup
        "08075CF8", // archive/program-info frontend
        "08075E8C",
        "0806E444", // construct 0x3c NCCH archive backend
        "0806BAE0", // NCCH archive OpenFile
        "0806B304", // NCCH OpenFile core
        "0806B6CC", // selector-0 source/cache open
        "0806B7C8", // NCCH content selector
        "0806E495", // selector 2 backend object
        "0806E751", // save-data object acquire/open
        "0806E841", // save-data object release/failure cleanup
        "0806E903", // save-data metadata/query
        "0806E975", // selector 3 backend object
        "0806DA28", // InstalledTitleState source/file dispatcher (+0x54)
        "0806DAA8", // source descriptor seed
        "0806C348", // InstalledTitleState content/source neighbor
        "0806C7C4", // InstalledTitleState content/source neighbor
        "0806C844", // InstalledTitleState content/source neighbor
        "0806C948", // InstalledTitleState content/source neighbor
        "0806CEB0", // InstalledTitleState content/source neighbor
        "0806D148", // InstalledTitleState content/source neighbor
        "0806D338", // InstalledTitleState content/source neighbor
        "0806D3D0", // InstalledTitleState content/source neighbor
        "0806D4E4", // InstalledTitleState content/source neighbor
        "0806D538", // InstalledTitleState content/source neighbor
        "0806D614", // InstalledTitleState content/source neighbor
        "08054A90", // InstalledTitleState resolve source descriptor
        "08055AFE", // source descriptor decorator
        "0805C458", // source descriptor selector assignment
        "08059ADA", // FS path -> internal NCCH path conversion
        "08061B7C", // source reference extraction
        "08061B1C", // source descriptor/string append
        "08061B48", // source descriptor reference copy
        "08061CEC", // source descriptor construction
        "08061A30", // source descriptor guard construction
        "0806C2F4", // InstalledTitleState source/factory method
        "0806C4FC", // parsed NCCH acquisition through the source factory
        "0806E068", // generic NCCH factory and Source.Open forwarding
        "0806F840", // official factory Source.Open adapter
        "0806F854", // official factory Source.Release adapter
        "0806F824", // factory adapter vtable +0x10
        "0806F7E8", // factory adapter vtable +0x14
        "0806F7F0", // factory adapter vtable +0x18
        "0806F7CA", // factory adapter vtable +0x1c
        "0806F806", // factory adapter vtable +0x20
        "0806F81C", // factory adapter vtable +0x24
        "0806F838", // factory adapter vtable +0x28
        "0806F7E0", // factory adapter vtable +0x2c
        "0806F7B6", // factory adapter vtable +0x30
        "0806F7F8", // factory adapter vtable +0x34
        "0806F7D2", // factory adapter vtable +0x38
        "0806F80E", // factory adapter vtable +0x3c
        "0805EA70", // installed-title state/provider construction
        "0806C4B4", // first save-write path seen in the ARM9 dump
        "0806B2B0", // save file write backend from the ARM9 dump
        "08056E24", // final IFile write dispatch from the ARM9 dump
        "0806C5A8", // InstalledTitleState source/factory method
        "0806C604", // InstalledTitleState source/factory method
        "0806C658", // InstalledTitleState source/factory method
        "0806DFB0", // InstalledTitleState source/factory method
        "0806C060", // InstalledTitleState source/factory method
        "08053048", // FSPXI WriteFile core
        "08074A00", // alternate write frontend
        "08075BB4", // thin write frontend
        "08076934", // program registration/open content
        "08076F9C",
        "0808771C"  // FSPXI dispatcher
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException(
                "usage: Process9SaveArchiveSurvey.java <output-file>");
        }

        FunctionManager functions = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();
        ReferenceManager references = currentProgram.getReferenceManager();
        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        decompiler.setSimplificationStyle("decompile");
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("failed to open program in decompiler");
        }

        Set<Function> targets = new LinkedHashSet<>();
        for (String text : ADDRESSES) {
            Function function = functions.getFunctionContaining(toAddr(text));
            if (function == null) continue;
            targets.add(function);
            targets.addAll(function.getCallingFunctions(monitor));
        }

        List<Function> ordered = new ArrayList<>(targets);
        ordered.sort(Comparator.comparing(Function::getEntryPoint));
        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            out.println("Process9 save/archive routing survey");
            out.println("program=" + currentProgram.getName());
            for (Function function : ordered) {
                out.println();
                out.println("============================================================");
                out.println("function=" + describe(function) + " body=" + function.getBody());
                out.println("callers=" + formatFunctions(function.getCallingFunctions(monitor)));
                out.println("callees=" + formatFunctions(function.getCalledFunctions(monitor)));
                out.println("--- references to entry ---");
                ReferenceIterator refs = references.getReferencesTo(function.getEntryPoint());
                while (refs.hasNext()) {
                    Reference ref = refs.next();
                    Function owner = functions.getFunctionContaining(ref.getFromAddress());
                    out.println("from=" + ref.getFromAddress() + " type=" +
                        ref.getReferenceType() + " owner=" + describe(owner));
                }
                out.println("--- disassembly ---");
                InstructionIterator instructions = listing.getInstructions(function.getBody(), true);
                while (instructions.hasNext()) {
                    Instruction instruction = instructions.next();
                    out.println(instruction.getAddress() + "  " + instruction);
                }
                DecompileResults result = decompiler.decompileFunction(function, 240, monitor);
                out.println("--- decompile ---");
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

    private String describe(Function function) {
        return function == null ? "(none)" :
            function.getName() + "@" + function.getEntryPoint();
    }

    private String formatFunctions(Set<Function> functions) {
        List<Function> sorted = new ArrayList<>(functions);
        sorted.sort(Comparator.comparing(Function::getEntryPoint));
        StringBuilder result = new StringBuilder();
        for (Function function : sorted) {
            if (result.length() != 0) result.append(", ");
            result.append(describe(function));
        }
        return result.length() == 0 ? "(none)" : result.toString();
    }
}
