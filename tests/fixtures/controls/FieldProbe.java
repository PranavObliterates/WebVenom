import java.lang.reflect.Modifier;
class FieldProbe {
    public final int immutable = 7;
    public int mutable = 7;
    public static final int sharedConstant = 7;
    public static int sharedVariable = 7;

    public static void main(String[] args) throws Exception {
        for (var field : FieldProbe.class.getDeclaredFields()) {
            int flags = field.getModifiers();
            System.out.println(field.getName() + " " + Modifier.isPublic(flags) + " " +
                               Modifier.isStatic(flags) + " " + Modifier.isFinal(flags));
        }
    }
}
