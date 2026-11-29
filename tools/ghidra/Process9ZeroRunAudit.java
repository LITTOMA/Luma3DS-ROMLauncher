// Find zero-filled Process9 ranges and report direct inbound references.
// @category Nintendo3DS

import java.io.File;
import java.io.PrintWriter;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.ReferenceIterator;

public class Process9ZeroRunAudit extends GhidraScript {
    private static final int MIN_RUN = 0x18;

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1 && args.length != 4) {
            throw new IllegalArgumentException(
                "usage: Process9ZeroRunAudit.java <output-file> [start end min-length]");
        }

        Address start = args.length == 4 ? toAddr(args[1]) : currentProgram.getMinAddress();
        Address end = args.length == 4 ? toAddr(args[2]) : currentProgram.getMaxAddress().add(1);
        int minimum = args.length == 4 ? parseLength(args[3]) : MIN_RUN;
        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            Address at = start;
            while (at.compareTo(end) < 0) {
                if (currentProgram.getMemory().getByte(at) != 0) {
                    at = at.add(1);
                    continue;
                }
                Address runStart = at;
                while (at.compareTo(end) < 0 && currentProgram.getMemory().getByte(at) == 0) {
                    at = at.add(1);
                }
                long length = at.subtract(runStart);
                if (length < minimum) {
                    continue;
                }
                int refs = 0;
                for (Address p = runStart; p.compareTo(at) < 0; p = p.add(1)) {
                    ReferenceIterator iterator = currentProgram.getReferenceManager().getReferencesTo(p);
                    while (iterator.hasNext()) {
                        iterator.next();
                        refs++;
                    }
                }
                out.println(runStart + " " + at + " length=0x" +
                    Long.toHexString(length) + " refs=" + refs);
            }
        }
        println("Process9 zero-run audit written");
    }

    private int parseLength(String value) {
        String normalized = value.startsWith("0x") || value.startsWith("0X") ?
            value.substring(2) : value;
        int result = Integer.parseUnsignedInt(normalized, 16);
        if (result <= 0 || result > 0x10000) {
            throw new IllegalArgumentException("invalid minimum length: " + value);
        }
        return result;
    }
}
