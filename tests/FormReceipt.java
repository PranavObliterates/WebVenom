/* Local fixture for the Java class hierarchy contract. No dependency on Struts. */
class FormReceipt {
    static class ValidationBase {}
    static class Intermediate extends ValidationBase {}
    static class Validated extends Intermediate {}
    static class Plain {}

    public static void main(String[] args) {
        for (Class<?> form : new Class<?>[]{Validated.class, Plain.class}) {
            System.out.print(form.getSimpleName());
            for (Class<?> base = form.getSuperclass(); base != null; base = base.getSuperclass()) {
                System.out.print(" " + base.getName());
            }
            System.out.println();
        }
    }
}
