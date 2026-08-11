// Find virtual dispatches through selected vtable offsets.
// @category Nintendo3DS

import java.io.File;
import java.io.PrintWriter;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;

public class Process9VtableOffsetSurvey extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("usage: Process9VtableOffsetSurvey.java <output-file>");
        }

        Listing listing = currentProgram.getListing();
        FunctionManager functions = currentProgram.getFunctionManager();
        try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
            InstructionIterator it = listing.getInstructions(true);
            while (it.hasNext()) {
                Instruction instruction = it.next();
                String rendered = instruction.toString().toLowerCase();
                if (!instruction.getMnemonicString().equalsIgnoreCase("ldr") ||
                    !rendered.contains("#0x64") || rendered.contains("[sp")) {
                    continue;
                }

                String destination = instruction.getDefaultOperandRepresentation(0).toLowerCase();
                boolean dispatched = false;
                Instruction lookahead = instruction.getNext();
                for (int distance = 0; distance < 8 && lookahead != null; distance++) {
                    if (lookahead.getMnemonicString().equalsIgnoreCase("blx") &&
                        lookahead.getDefaultOperandRepresentation(0).toLowerCase().equals(destination)) {
                        dispatched = true;
                        break;
                    }
                    lookahead = lookahead.getNext();
                }
                if (!dispatched) {
                    continue;
                }

                Function owner = functions.getFunctionContaining(instruction.getAddress());
                out.println("============================================================");
                out.println("match=" + instruction.getAddress() + "  " + instruction);
                out.println("function=" + (owner == null ? "(none)" :
                    owner.getName() + "@" + owner.getEntryPoint()));

                Instruction cursor = instruction;
                for (int before = 0; before < 8 && cursor.getPrevious() != null; before++) {
                    cursor = cursor.getPrevious();
                }
                for (int count = 0; count < 18 && cursor != null; count++) {
                    out.println(cursor.getAddress() + "  " + cursor);
                    cursor = cursor.getNext();
                }
            }
        }
        println("Process9 vtable-offset survey written to " + args[0]);
    }
}
