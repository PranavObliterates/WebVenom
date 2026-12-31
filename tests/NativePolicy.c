/* Local observations from a benign switch and a guarded null input. */
#include <stdio.h>

static int read_value(const int *value) {
    if (value == NULL) {
        puts("rejected missing");
        return 0;
    }
    puts("read available");
    return *value;
}

static void dispatch(int label) {
    switch (label) {
        case 1:
            puts("first");
            break;
        case 2:
            puts("second");
            /* Intentional continuation into common cleanup. */
        default:
            puts("cleanup");
    }
}

int main(void) {
    const int value = 7;
    if (read_value(NULL) != 0 || read_value(&value) != 7)
        return 1;
    dispatch(1);
    dispatch(2);
    return 0;
}
