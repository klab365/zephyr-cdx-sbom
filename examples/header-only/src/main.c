#include <zephyr/sys/printk.h>
#include <demo_header_used/value.h>

int main(void)
{
    volatile int input = 21;
    printk("Header-only result: %d\n", demo_header_double(input));
    return 0;
}
