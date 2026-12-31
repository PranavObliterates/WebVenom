import java.io.IOException;
import java.lang.reflect.Method;

class ThrowsReceipt {
    public void narrow() throws IOException {}
    public void broad() throws Exception {}
    public void empty() {}

    public static void main(String[] args) throws ReflectiveOperationException {
        for (String name : new String[]{"narrow", "broad", "empty"}) {
            Method method = ThrowsReceipt.class.getMethod(name);
            System.out.print(name);
            for (Class<?> type : method.getExceptionTypes()) {
                System.out.print(" " + type.getName());
            }
            System.out.println();
        }
    }
}
