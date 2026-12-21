import java.nio.file.Path;
import java.util.zip.ZipFile;

// Run in Java source-file mode so access is checked by the JVM used by Ghidra.
class BintraEnvironmentProbe {
    public static void main(String[] args) {
        System.out.println("jdk=" + Runtime.version().feature());
        System.out.println("bits=" + System.getProperty("sun.arch.data.model"));
        for (String path : args) {
            try (ZipFile jar = new ZipFile(Path.of(path).toRealPath().toFile())) {
                if (jar.size() == 0) throw new java.io.IOException();
            } catch (java.nio.file.AccessDeniedException e) {
                System.out.println("issue=java_library_access_denied");
            } catch (java.io.IOException e) {
                System.out.println("issue=java_library_unreadable");
            }
        }
    }
}
