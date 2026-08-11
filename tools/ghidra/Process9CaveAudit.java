// Audit candidate Process9 patch ranges for code/data/symbol/reference use.
// @category Nintendo3DS

import java.io.File;
import java.io.PrintWriter;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

public class Process9CaveAudit extends GhidraScript {
    private static final String[][] RANGES = {
        {"08094F54", "08095078", "zero_run_a"},
        {"08095079", "08095148", "zero_run_b"},
        {"080940D5", "08094158", "zero_run_c"},
        {"0808F120", "0808F16C", "zero_run_d"},
        {"0808FE4C", "0808FE94", "zero_run_e"},
        {"0809015C", "080901A4", "zero_run_f"},
        {"080901CC", "08090214", "zero_run_g"},
        {"08090240", "08090294", "zero_run_h"},
        {"08094C4D", "08094C8F", "zero_run_i"},
        {"08095660", "080956A0", "zero_run_j"},
        {"08089880", "08089A20", "command45_body"},
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("usage: Process9CaveAudit.java <output-file>");
        }

        File output = new File(args[0]);
        try (PrintWriter out = new PrintWriter(output, "UTF-8")) {
            for (String[] range : RANGES) {
                Address start = toAddr(range[0]);
                Address endExclusive = toAddr(range[1]);
                Address end = endExclusive.subtract(1);
                MemoryBlock block = currentProgram.getMemory().getBlock(start);
                out.println(range[2] + " [" + start + "," + endExclusive + ")" +
                    " length=0x" + Long.toHexString(endExclusive.subtract(start)));
                out.println("  block=" + (block == null ? "(none)" :
                    block.getName() + " r=" + block.isRead() + " w=" + block.isWrite() +
                    " x=" + block.isExecute() + " init=" + block.isInitialized()));

                int refCount = 0;
                ReferenceManager referenceManager = currentProgram.getReferenceManager();
                for (Address at = start; at.compareTo(endExclusive) < 0; at = at.add(1)) {
                    ReferenceIterator refs = referenceManager.getReferencesTo(at);
                    while (refs.hasNext()) {
                        Reference ref = refs.next();
                        refCount++;
                        Function owner = currentProgram.getFunctionManager()
                            .getFunctionContaining(ref.getFromAddress());
                        out.println("  ref to=" + at + " from=" + ref.getFromAddress() +
                            " type=" + ref.getReferenceType() + " owner=" +
                            (owner == null ? "(none)" : owner.getName() + "@" + owner.getEntryPoint()));
                    }
                }
                out.println("  inbound_refs=" + refCount);
            }
        }
        println("Process9 cave audit written to " + output.getAbsolutePath());
    }
}
