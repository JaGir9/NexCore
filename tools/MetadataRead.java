// Read declaration metadata using the official JetBrains reader.
// Does not load application classes or print metadata strings or declaration names.
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Arrays;
import kotlin.metadata.jvm.KotlinClassHeader;
import kotlin.metadata.jvm.KotlinClassMetadata;

class MetadataRead {
    static String[] readArray(BufferedReader in) throws Exception {
        int n = Integer.parseInt(in.readLine());
        if (n < 0 || n > 2048) throw new IllegalArgumentException();
        String[] result = new String[n];
        int total = 0;
        for (int i = 0; i < n; i++) {
            String line = in.readLine();
            if (line == null || line.length() > 4194304) throw new IllegalArgumentException();
            total += line.length();
            if (total > 8388608) throw new IllegalArgumentException();
            result[i] = new String(Base64.getDecoder().decode(line), StandardCharsets.UTF_8);
        }
        return result;
    }
    public static void main(String[] args) throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        int kind = Integer.parseInt(in.readLine());
        int[] version = Arrays.stream(in.readLine().split(",")).mapToInt(Integer::parseInt).toArray();
        int flags = Integer.parseInt(in.readLine());
        String[] d1 = readArray(in), d2 = readArray(in);
        KotlinClassHeader header = new KotlinClassHeader(kind, version, d1, d2, null, null, flags);
        KotlinClassMetadata meta = KotlinClassMetadata.readLenient(header);
        int functions = -1, properties = -1, constructors = -1;
        if (meta instanceof KotlinClassMetadata.Class c) {
            functions = c.getKmClass().getFunctions().size();
            properties = c.getKmClass().getProperties().size();
            constructors = c.getKmClass().getConstructors().size();
        } else if (meta instanceof KotlinClassMetadata.FileFacade f) {
            functions = f.getKmPackage().getFunctions().size();
            properties = f.getKmPackage().getProperties().size();
        } else if (meta instanceof KotlinClassMetadata.MultiFileClassPart p) {
            functions = p.getKmPackage().getFunctions().size();
            properties = p.getKmPackage().getProperties().size();
        }
        System.out.println("{\"status\":\"PARSED\",\"reader\":\"kotlin-metadata-jvm\","
            + "\"function_count\":" + functions + ",\"property_count\":" + properties
            + ",\"constructor_count\":" + constructors + ",\"lenient\":true}");
    }
}
