// Audit inbound references and defined data at two Process9 ranges.
// Arguments: <output> <label> <command-start> <backend-start>
//            [command-length] [backend-length]
// The default command span is 0x1a0 bytes; early layouts may pass another
// hexadecimal length.  The backend span is fixed at 0x80 bytes.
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

public class Process9RangeBoundaryAudit extends GhidraScript {
    private static final long DEFAULT_COMMAND_LENGTH = 0x1a0;
    private static final long BACKEND_LENGTH = 0x80;

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 4 || args.length > 6) {
            throw new IllegalArgumentException(
                "usage: Process9RangeBoundaryAudit.java <output> <label> " +
                "<command-start> <backend-start> [command-length] [backend-length]");
        }

        Address commandStart = toAddr(args[2]);
        long commandLength = args.length == 5 ? parseLength(args[4]) : DEFAULT_COMMAND_LENGTH;
        if (args.length == 6) commandLength = parseLength(args[4]);
        Address commandEnd = commandStart.add(commandLength);
        Address backendStart = toAddr(args[3]);
        long backendLength = args.length == 6 ? parseLength(args[5]) : BACKEND_LENGTH;
        Address backendEnd = backendStart.add(backendLength);
        ReferenceManager refs = currentProgram.getReferenceManager();
        FunctionManager functions = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();

        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            out.println("label=" + args[1]);
            auditCommand(out, commandStart, commandEnd, refs, functions);
            auditBackend(out, backendStart, backendEnd, refs, functions, listing);
        }
        println("Process9 range boundary audit written to " + args[0]);
    }

    private long parseLength(String value) {
        String normalized = value.startsWith("0x") || value.startsWith("0X") ?
            value.substring(2) : value;
        long result = Long.parseUnsignedLong(normalized, 16);
        if (result <= 0 || result > 0x10000) {
            throw new IllegalArgumentException("invalid command length: " + value);
        }
        return result;
    }

    private void auditCommand(PrintWriter out, Address start, Address end,
            ReferenceManager refs, FunctionManager functions) {
        out.println("command [" + start + "," + end + ") length=0x" +
            Long.toHexString(end.subtract(start)));
        Function entryFunction = functions.getFunctionContaining(start);
        out.println("command_entry_function=" + describeFunction(entryFunction));
        int internal = 0;
        int external = 0;
        for (Address at = start; at.compareTo(end) < 0; at = at.add(1)) {
            ReferenceIterator iterator = refs.getReferencesTo(at);
            while (iterator.hasNext()) {
                Reference reference = iterator.next();
                boolean isInternal = inRange(reference.getFromAddress(), start, end);
                if (isInternal) internal++; else external++;
                out.println("command_ref to=" + at + " from=" + reference.getFromAddress() +
                    " type=" + reference.getReferenceType() + " class=" +
                    (isInternal ? "internal" : "external") + " owner=" +
                    describeFunction(functions.getFunctionContaining(reference.getFromAddress())));
            }
        }
        out.println("command_inbound_internal=" + internal);
        out.println("command_inbound_external=" + external);
    }

    private void auditBackend(PrintWriter out, Address start, Address end,
            ReferenceManager refs, FunctionManager functions, Listing listing) {
        out.println("backend [" + start + "," + end + ") length=0x" +
            Long.toHexString(end.subtract(start)));
        int references = 0;
        Set<Address> dataStarts = new LinkedHashSet<>();
        Set<Address> functionEntries = new LinkedHashSet<>();
        for (Address at = start; at.compareTo(end) < 0; at = at.add(1)) {
            ReferenceIterator iterator = refs.getReferencesTo(at);
            while (iterator.hasNext()) {
                references++;
                Reference reference = iterator.next();
                out.println("backend_ref to=" + at + " from=" + reference.getFromAddress() +
                    " type=" + reference.getReferenceType() + " owner=" +
                    describeFunction(functions.getFunctionContaining(reference.getFromAddress())));
            }
            Data data = listing.getDefinedDataAt(at);
            if (data != null) dataStarts.add(data.getAddress());
            Function function = functions.getFunctionContaining(at);
            if (function != null) functionEntries.add(function.getEntryPoint());
        }
        out.println("backend_inbound_refs=" + references);
        out.println("backend_defined_data_count=" + dataStarts.size());
        for (Address address : dataStarts) out.println("backend_defined_data=" + address);
        out.println("backend_function_overlap_count=" + functionEntries.size());
        for (Address address : functionEntries) out.println("backend_function_overlap=" + address);
    }

    private boolean inRange(Address address, Address start, Address end) {
        return address.compareTo(start) >= 0 && address.compareTo(end) < 0;
    }

    private String describeFunction(Function function) {
        return function == null ? "(none)" : function.getName() + "@" + function.getEntryPoint();
    }
}
