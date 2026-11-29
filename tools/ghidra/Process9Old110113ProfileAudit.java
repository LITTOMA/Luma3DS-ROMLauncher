// Seed and audit the OLD 3DS Process9 11.0-11.3 raw-image profile candidates.
// Run once as a pre-script with "seed <profile>" and once as a post-script
// with "audit <profile> <output-file>".
// @category Nintendo3DS

import java.io.File;
import java.io.PrintWriter;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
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
import ghidra.program.model.symbol.SourceType;

public class Process9Old110113ProfileAudit extends GhidraScript {
    private static final class Profile {
        final String name;
        final long allocator;
        final long noopRelease;
        final long openFunction;
        final long openHook;
        final long stateFunction;
        final long stateHook;
        final long stateContinuation;
        final long sizeFunction;
        final long sizeHook;
        final long contentFunction;
        final long contentHook;
        final long digestHelper;
        final long digestMode1Function;
        final long digestMode1Call;
        final long digestMode0Function;
        final long digestMode0Call;
        final long command45;
        final long backend;

        Profile(String name, long allocator, long noopRelease,
                long openFunction, long openHook,
                long stateFunction, long stateHook, long stateContinuation,
                long sizeFunction, long sizeHook,
                long contentFunction, long contentHook,
                long digestHelper,
                long digestMode1Function, long digestMode1Call,
                long digestMode0Function, long digestMode0Call,
                long command45, long backend) {
            this.name = name;
            this.allocator = allocator;
            this.noopRelease = noopRelease;
            this.openFunction = openFunction;
            this.openHook = openHook;
            this.stateFunction = stateFunction;
            this.stateHook = stateHook;
            this.stateContinuation = stateContinuation;
            this.sizeFunction = sizeFunction;
            this.sizeHook = sizeHook;
            this.contentFunction = contentFunction;
            this.contentHook = contentHook;
            this.digestHelper = digestHelper;
            this.digestMode1Function = digestMode1Function;
            this.digestMode1Call = digestMode1Call;
            this.digestMode0Function = digestMode0Function;
            this.digestMode0Call = digestMode0Call;
            this.command45 = command45;
            this.backend = backend;
        }
    }

    private static final Map<String, Profile> PROFILES = new LinkedHashMap<>();
    static {
        Profile p110 = new Profile(
            "old-11.0-11.1", 0x0802b134L, 0x080289a0L,
            0x08078b50L, 0x08078c02L,
            0x0805e778L, 0x0805e992L, 0x0805e9beL,
            0x0806e430L, 0x0806e47aL,
            0x0806e384L, 0x0806e388L,
            0x0806e4fcL,
            0x0806e5a8L, 0x0806e5acL,
            0x0806e70cL, 0x0806e710L,
            0x080894d8L, 0x08093a28L);
        PROFILES.put("11.0", p110);
        PROFILES.put("11.1", p110);
        PROFILES.put("11.2", new Profile(
            "old-11.2", 0x0802b134L, 0x080289a0L,
            0x08078b90L, 0x08078c42L,
            0x0805e760L, 0x0805e97aL, 0x0805e9a6L,
            0x0806e470L, 0x0806e4baL,
            0x0806e3c4L, 0x0806e3c8L,
            0x0806e53cL,
            0x0806e5e8L, 0x0806e5ecL,
            0x0806e74cL, 0x0806e750L,
            0x08089524L, 0x08093a74L));
        PROFILES.put("11.3", new Profile(
            "old-11.3", 0x0802b134L, 0x080289a0L,
            0x08078b94L, 0x08078c46L,
            0x0805e83cL, 0x0805ea56L, 0x0805ea82L,
            0x0806e474L, 0x0806e4beL,
            0x0806e3c8L, 0x0806e3ccL,
            0x0806e540L,
            0x0806e5ecL, 0x0806e5f0L,
            0x0806e750L, 0x0806e754L,
            0x08089560L, 0x08093b50L));
    }

    private Register tMode;
    private Listing listing;
    private FunctionManager functions;
    private ReferenceManager references;
    private Memory memory;

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            throw new IllegalArgumentException(
                "usage: Process9Old110113ProfileAudit.java seed <11.0|11.1|11.2|11.3> " +
                "or audit <profile> <output-file>");
        }
        Profile profile = PROFILES.get(args[1]);
        if (profile == null) throw new IllegalArgumentException("unknown profile " + args[1]);

        tMode = currentProgram.getProgramContext().getRegister("TMode");
        if (tMode == null) throw new IllegalStateException("ARM language has no TMode register");
        listing = currentProgram.getListing();
        functions = currentProgram.getFunctionManager();
        references = currentProgram.getReferenceManager();
        memory = currentProgram.getMemory();

        if ("seed".equals(args[0])) {
            seed(profile);
            println("Seeded " + profile.name + " candidate functions");
            return;
        }
        if (!"audit".equals(args[0]) || args.length != 3) {
            throw new IllegalArgumentException("audit mode requires profile and output file");
        }
        audit(profile, new File(args[2]));
    }

    private void seed(Profile p) throws Exception {
        ensureFunction(p.allocator, "RawImageAllocatorVeneer", false);
        ensureFunction(p.noopRelease, "RawImageNoopRelease", true);
        ensureFunction(p.openFunction, "RawImageOpenCaptureOwner", true);
        ensureFunction(p.stateFunction, "RawImageStatePostInitOwner", true);
        ensureFunction(p.sizeFunction, "RawImageContentSizeOwner", true);
        ensureFunction(p.contentFunction, "RawImageContentSelectorOwner", true);
        ensureFunction(p.digestHelper, "RawImageDigestHelper", true);
        ensureFunction(p.digestMode1Function, "RawImageDigestMode1Owner", true);
        ensureFunction(p.digestMode0Function, "RawImageDigestMode0Owner", true);
    }

    private Function ensureFunction(long value, String name, boolean thumb) throws Exception {
        Address address = toAddr(value);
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
            if (listing.getInstructionAt(address) != null) {
                function = functions.getFunctionAt(address);
                if (function == null) function = createFunction(address, null);
            }
        }
        if (function != null && !name.equals(function.getName())) {
            function.setName(name, SourceType.USER_DEFINED);
        }
        return function;
    }

    private void audit(Profile p, File output) throws Exception {
        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        decompiler.setSimplificationStyle("decompile");
        decompiler.openProgram(currentProgram);

        try (PrintWriter out = new PrintWriter(output, "UTF-8")) {
            out.println("profile=" + p.name);
            out.println("program=" + currentProgram.getName());
            out.println("language=" + currentProgram.getLanguageID());
            out.println();

            LinkedHashMap<String, long[]> anchors = new LinkedHashMap<>();
            anchors.put("allocator-veneer", new long[] {p.allocator, 16});
            anchors.put("factory-noop-release", new long[] {p.noopRelease, 8});
            anchors.put("open-capture", new long[] {p.openHook, 16});
            anchors.put("state-post-init", new long[] {p.stateHook, 16});
            anchors.put("state-continuation", new long[] {p.stateContinuation, 16});
            anchors.put("size-compare", new long[] {p.sizeHook, 16});
            anchors.put("content-check", new long[] {p.contentHook, 16});
            anchors.put("digest-helper", new long[] {p.digestHelper, 16});
            anchors.put("digest-mode-1", new long[] {p.digestMode1Call, 16});
            anchors.put("digest-mode-0", new long[] {p.digestMode0Call, 16});
            anchors.put("command-45-start", new long[] {p.command45, 16});
            anchors.put("command-46-start", new long[] {p.command45 + 0x1a0, 16});
            anchors.put("backend-prefix", new long[] {p.backend - 8, 8});
            anchors.put("backend-suffix", new long[] {p.backend + 0x80, 8});

            out.println("== exact bytes ==");
            for (Map.Entry<String, long[]> item : anchors.entrySet()) {
                out.println(item.getKey() + "=" + hexAddress(item.getValue()[0]) +
                    " bytes=" + readHex(item.getValue()[0], (int)item.getValue()[1]));
            }
            out.println("backend-zero-count=" + countZero(p.backend, 0x80) + "/128");
            out.println();

            out.println("== branch and hook contexts ==");
            context(out, "open-capture", p.openHook, 0x18, 0x30);
            context(out, "state-post-init", p.stateHook, 0x18, 0x40);
            context(out, "state-continuation", p.stateContinuation, 0x08, 0x30);
            context(out, "size-compare", p.sizeHook, 0x18, 0x28);
            context(out, "content-check", p.contentHook, 0x08, 0x28);
            context(out, "digest-mode-1", p.digestMode1Call, 0x08, 0x18);
            context(out, "digest-mode-0", p.digestMode0Call, 0x08, 0x18);

            out.println("== helper references ==");
            referencesTo(out, "allocator", p.allocator);
            referencesTo(out, "noop-release", p.noopRelease);
            referencesTo(out, "state-continuation", p.stateContinuation);
            referencesTo(out, "digest-helper", p.digestHelper);
            out.println();

            out.println("== cave audit ==");
            rangeAudit(out, "command45", p.command45, p.command45 + 0x1a0);
            rangeAudit(out, "backend", p.backend, p.backend + 0x80);
            out.println();

            out.println("== function summaries and decompilation ==");
            long[] entries = {
                p.allocator, p.noopRelease, p.openFunction, p.stateFunction,
                p.sizeFunction, p.contentFunction, p.digestHelper,
                p.digestMode1Function, p.digestMode0Function
            };
            Set<Long> seen = new LinkedHashSet<>();
            for (long entry : entries) {
                if (!seen.add(entry)) continue;
                Function function = functions.getFunctionAt(toAddr(entry));
                functionReport(out, function, decompiler);
            }
        } finally {
            decompiler.dispose();
        }
        println("OLD Process9 profile audit written to " + output.getAbsolutePath());
    }

    private void context(PrintWriter out, String name, long at, int before, int after) {
        Address start = toAddr(at - before);
        Address end = toAddr(at + after - 1L);
        out.println("-- " + name + " at " + hexAddress(at) + " --");
        InstructionIterator iterator = listing.getInstructions(new AddressSet(start, end), true);
        while (iterator.hasNext()) {
            Instruction instruction = iterator.next();
            StringBuilder flows = new StringBuilder();
            for (Address flow : instruction.getFlows()) {
                if (flows.length() != 0) flows.append(',');
                flows.append(flow);
            }
            out.println(instruction.getAddress() + "  " + instruction +
                (flows.length() == 0 ? "" : "  flows=" + flows));
        }
        out.println();
    }

    private void referencesTo(PrintWriter out, String name, long target) {
        Address address = toAddr(target);
        out.println("-- " + name + " " + address + " --");
        ReferenceIterator iterator = references.getReferencesTo(address);
        int count = 0;
        while (iterator.hasNext()) {
            Reference reference = iterator.next();
            Function owner = functions.getFunctionContaining(reference.getFromAddress());
            out.println("from=" + reference.getFromAddress() +
                " type=" + reference.getReferenceType() +
                " owner=" + describe(owner));
            count++;
        }
        out.println("reference-count=" + count);
    }

    private void rangeAudit(PrintWriter out, String name, long startValue, long endValue) {
        Address start = toAddr(startValue);
        Address endExclusive = toAddr(endValue);
        int total = 0;
        int external = 0;
        out.println("-- " + name + " [" + start + "," + endExclusive + ") --");
        for (Address at = start; at.compareTo(endExclusive) < 0; at = at.add(1)) {
            ReferenceIterator iterator = references.getReferencesTo(at);
            while (iterator.hasNext()) {
                Reference reference = iterator.next();
                Address from = reference.getFromAddress();
                boolean outside = from.compareTo(start) < 0 || from.compareTo(endExclusive) >= 0;
                out.println("to=" + at + " from=" + from +
                    " type=" + reference.getReferenceType() +
                    " external=" + outside +
                    " owner=" + describe(functions.getFunctionContaining(from)));
                total++;
                if (outside) external++;
            }
        }
        out.println("inbound-total=" + total + " external=" + external);
    }

    private void functionReport(PrintWriter out, Function function, DecompInterface decompiler) {
        out.println("------------------------------------------------------------");
        out.println("function=" + describe(function));
        if (function == null) return;
        out.println("body=" + function.getBody());
        out.println("signature=" + function.getSignature());
        out.println("callers=" + format(function.getCallingFunctions(monitor)));
        out.println("callees=" + format(function.getCalledFunctions(monitor)));
        out.println("disassembly:");
        InstructionIterator iterator = listing.getInstructions(function.getBody(), true);
        while (iterator.hasNext()) {
            Instruction instruction = iterator.next();
            out.println(instruction.getAddress() + "  " + instruction);
        }
        DecompileResults result = decompiler.decompileFunction(function, 240, monitor);
        out.println("decompile:");
        out.println(result.decompileCompleted() && result.getDecompiledFunction() != null ?
            result.getDecompiledFunction().getC() : result.getErrorMessage());
    }

    private String readHex(long value, int length) throws Exception {
        byte[] bytes = new byte[length];
        int read = memory.getBytes(toAddr(value), bytes);
        if (read != length) throw new IllegalStateException("short memory read at " + hexAddress(value));
        StringBuilder text = new StringBuilder(length * 2);
        for (byte item : bytes) text.append(String.format("%02X", item & 0xff));
        return text.toString();
    }

    private int countZero(long value, int length) throws Exception {
        byte[] bytes = new byte[length];
        int read = memory.getBytes(toAddr(value), bytes);
        if (read != length) throw new IllegalStateException("short memory read at " + hexAddress(value));
        int count = 0;
        for (byte item : bytes) if (item == 0) count++;
        return count;
    }

    private String describe(Function function) {
        return function == null ? "(none)" : function.getName() + "@" + function.getEntryPoint();
    }

    private String format(Set<Function> input) {
        List<Function> sorted = new ArrayList<>(input);
        sorted.sort(Comparator.comparing(Function::getEntryPoint));
        StringBuilder text = new StringBuilder();
        for (Function function : sorted) {
            if (text.length() != 0) text.append(", ");
            text.append(describe(function));
        }
        return text.length() == 0 ? "(none)" : text.toString();
    }

    private String hexAddress(long value) {
        return String.format("0x%08X", value);
    }
}
