// Audit arbitrary Process9 candidate ranges for bytes, inbound references,
// defined data, and overlapping functions.
// Arguments: <output> <label> <start:length> [start:length ...]
// @category Nintendo3DS

import java.io.File;
import java.io.PrintWriter;
import java.util.LinkedHashSet;
import java.util.Set;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

public class Process9MultiRangeAudit extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 3) {
            throw new IllegalArgumentException(
                "usage: Process9MultiRangeAudit.java <output> <label> " +
                "<start:length> [start:length ...]");
        }

        ReferenceManager references = currentProgram.getReferenceManager();
        FunctionManager functions = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();
        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            out.println("label=" + args[1]);
            for (int index = 2; index < args.length; index++) {
                String[] parts = args[index].split(":", -1);
                if (parts.length != 2) {
                    throw new IllegalArgumentException("invalid range: " + args[index]);
                }
                Address start = toAddr(parts[0]);
                long length = parseLength(parts[1]);
                Address end = start.add(length);
                audit(out, start, end, references, functions, listing);
            }
        }
        println("Process9 multi-range audit written");
    }

    private void audit(PrintWriter out, Address start, Address end,
            ReferenceManager references, FunctionManager functions, Listing listing)
            throws Exception {
        int inbound = 0;
        int nonzero = 0;
        Set<Address> dataStarts = new LinkedHashSet<>();
        Set<Address> functionEntries = new LinkedHashSet<>();

        out.println();
        out.println("range=[" + start + "," + end + ") length=0x" +
            Long.toHexString(end.subtract(start)));
        for (Address at = start; at.compareTo(end) < 0; at = at.add(1)) {
            if (currentProgram.getMemory().getByte(at) != 0) nonzero++;
            ReferenceIterator iterator = references.getReferencesTo(at);
            while (iterator.hasNext()) {
                inbound++;
                Reference reference = iterator.next();
                out.println("ref to=" + at + " from=" + reference.getFromAddress() +
                    " type=" + reference.getReferenceType() + " owner=" +
                    describe(functions.getFunctionContaining(reference.getFromAddress())));
            }
            Data data = listing.getDefinedDataAt(at);
            if (data != null) dataStarts.add(data.getAddress());
            Function function = functions.getFunctionContaining(at);
            if (function != null) functionEntries.add(function.getEntryPoint());
        }
        out.println("nonzero_bytes=" + nonzero);
        out.println("inbound_refs=" + inbound);
        out.println("defined_data_count=" + dataStarts.size());
        for (Address address : dataStarts) out.println("defined_data=" + address);
        out.println("function_overlap_count=" + functionEntries.size());
        for (Address address : functionEntries) out.println("function_overlap=" + address);
    }

    private long parseLength(String value) {
        String normalized = value.startsWith("0x") || value.startsWith("0X") ?
            value.substring(2) : value;
        long result = Long.parseUnsignedLong(normalized, 16);
        if (result <= 0 || result > 0x10000) {
            throw new IllegalArgumentException("invalid range length: " + value);
        }
        return result;
    }

    private String describe(Function function) {
        return function == null ? "(none)" :
            function.getName() + "@" + function.getEntryPoint();
    }
}
