/* Minimal C99 Cortex-M3 startup, CMSDK UART0 console, and ARM semihosting exit for QEMU mps2-an385. */
#include <stdint.h>

extern uint32_t _estack;
extern uint32_t _sidata;
extern uint32_t _sdata;
extern uint32_t _edata;
extern uint32_t _sbss;
extern uint32_t _ebss;

int main(void);

#define CMSDK_UART0_BASE  UINT32_C(0x40004000)
#define CMSDK_UART0_DATA  (*(volatile uint32_t *)(CMSDK_UART0_BASE + 0x00U))
#define CMSDK_UART0_STATE (*(volatile uint32_t *)(CMSDK_UART0_BASE + 0x04U))
#define CMSDK_UART0_CTRL  (*(volatile uint32_t *)(CMSDK_UART0_BASE + 0x08U))

void cm3_puts(const char *s) {
    while (*s != '\0') {
        while ((CMSDK_UART0_STATE & 1U) != 0U) {
        }
        CMSDK_UART0_DATA = (uint32_t)(uint8_t)(*s++);
    }
}

static void semihost_exit(int rc) {
    /* ARM semihosting SYS_EXIT (0x18): 0x20026 = ADP_Stopped_ApplicationExit, 1 = failure. */
    uint32_t reason = (rc == 0) ? UINT32_C(0x20026) : UINT32_C(1);
    __asm__ volatile(
        "mov r1, %0\n\t"
        "mov r0, #0x18\n\t"
        "bkpt #0xAB"
        :
        : "r"(reason)
        : "r0", "r1", "memory");
    for (;;) {
        __asm__ volatile("wfi");
    }
}

void Default_Handler(void) {
    cm3_puts("FAIL: cortex_m3 fault exception\n");
    semihost_exit(1);
}

void Reset_Handler(void) {
    uint32_t *src = &_sidata;
    uint32_t *dst = &_sdata;
    while (dst < &_edata) {
        *dst++ = *src++;
    }
    dst = &_sbss;
    while (dst < &_ebss) {
        *dst++ = 0U;
    }
    CMSDK_UART0_CTRL = 1U;
    int rc = main();
    semihost_exit(rc);
}

typedef void (*isr_fn_t)(void);

__attribute__((section(".isr_vector"), used))
const isr_fn_t g_vectors[16] = {
    (isr_fn_t)&_estack,
    Reset_Handler,
    Default_Handler, /* NMI */
    Default_Handler, /* HardFault */
    Default_Handler, /* MemManage */
    Default_Handler, /* BusFault */
    Default_Handler, /* UsageFault */
    0, 0, 0, 0,
    Default_Handler, /* SVCall */
    Default_Handler, /* DebugMon */
    0,
    Default_Handler, /* PendSV */
    Default_Handler, /* SysTick */
};
