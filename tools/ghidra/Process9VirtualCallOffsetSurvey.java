// Find indirect virtual calls through one or more requested vtable offsets.
// Arguments: <output> <label> <offset> [offset ...]
// @category Nintendo3DS

import java.io.File;
import java.io.PrintWriter;
import java.util.LinkedHashSet;
import java.util.Set;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;

public class Process9VirtualCallOffsetSurvey extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 3) {
            throw new IllegalArgumentException(
                "usage: Process9VirtualCallOffsetSurvey.java <output> <label> " +
                "<offset> [offset ...]");
        }

        Set<Long> offsets = new LinkedHashSet<>();
        for (int index = 2; index < args.length; index++) {
            offsets.add(Long.decode(args[index]));
        }

        Listing listing = currentProgram.getListing();
        FunctionManager functions = currentProgram.getFunctionManager();
        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            out.println("label=" + args[1]);
            out.println("offsets=" + offsets);
            InstructionIterator iterator = listing.getInstructions(true);
            while (iterator.hasNext()) {
                Instruction load = iterator.next();
                if (!load.getMnemonicString().equalsIgnoreCase("ldr")) continue;

                String rendered = load.toString().toLowerCase();
                if (rendered.contains("[sp")) continue;
                long matchedOffset = -1;
                for (long offset : offsets) {
                    String hexadecimal = "#0x" + Long.toHexString(offset);
                    if (rendered.contains(hexadecimal + "]") ||
                        rendered.contains(hexadecimal + ",")) {
                        matchedOffset = offset;
                        break;
                    }
                }
                if (matchedOffset < 0) continue;

                String destination = load.getDefaultOperandRepresentation(0)
                    .toLowerCase();
                Instruction call = load.getNext();
                for (int distance = 0; distance < 8 && call != null; distance++) {
                    if (call.getMnemonicString().equalsIgnoreCase("blx") &&
                        call.getDefaultOperandRepresentation(0).toLowerCase()
                            .equals(destination)) {
                        Function owner = functions.getFunctionContaining(
                            load.getAddress());
                        out.println("============================================================");
                        out.printf("offset=0x%x load=%s  %s call=%s  %s%n",
                            matchedOffset, load.getAddress(), load,
                            call.getAddress(), call);
                        out.println("function=" + (owner == null ? "(none)" :
                            owner.getName() + "@" + owner.getEntryPoint() +
                            " body=" + owner.getBody()));

                        Instruction cursor = load;
                        for (int before = 0; before < 8 &&
                             cursor.getPrevious() != null; before++) {
                            cursor = cursor.getPrevious();
                        }
                        for (int count = 0; count < 20 && cursor != null; count++) {
                            out.println(cursor.getAddress() + "  " + cursor);
                            cursor = cursor.getNext();
                        }
                        break;
                    }
                    call = call.getNext();
                }
            }
        }
        println("Process9 virtual-call offset survey written to " + args[0]);
    }
}
