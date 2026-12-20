import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.FunctionIterator;

public class CompatibilityProbe extends GhidraScript {
    @Override
    protected void run() throws Exception {
        FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
        int count = 0;
        while (functions.hasNext()) {
            monitor.checkCancelled();
            functions.next();
            count++;
        }
        println("COMPAT_FUNCTIONS=" + count);
        println("COMPAT_SHA256=" + currentProgram.getExecutableSHA256());
    }
}
