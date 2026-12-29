/* SPDX-License-Identifier: Apache-2.0
 * ohos_crt_start.c - Minimal AArch64 PIE entry trampoline for OpenHarmony musl
 * (`__libc_start_main`) with explicit PAC+BTI (`hint #34` = `bti c`) and zero
 * `AARCH64_PAC_PLT` / `autia1716` / `abort` / `emutls` emissions.
 */
#if defined(__aarch64__) && defined(__OHOS__)

int main(int argc, char **argv, char **envp);
int __libc_start_main(int (*main_fn)(int, char **, char **), int argc, char **argv,
                      void (*init_fn)(void), void (*fini_fn)(void), void (*ldso_fini)(void));

__attribute__((used, visibility("hidden")))
void _start_c(long *sp, void (*ldso_fini)(void))
{
    int argc = (int)sp[0];
    char **argv = (char **)(sp + 1);
    __libc_start_main(main, argc, argv, 0, 0, ldso_fini);
    for (;;) {
        __asm__ volatile("wfi" ::: "memory");
    }
}

__asm__(
    ".text\n"
    ".global _start\n"
    ".type _start, %function\n"
    ".balign 16\n"
    "_start:\n"
    "    hint #34\n"
    "    mov x29, #0\n"
    "    mov x30, #0\n"
    "    mov x1, x0\n"
    "    mov x0, sp\n"
    "    and sp, x0, #-16\n"
    "    bl _start_c\n"
    ".size _start, .-_start\n"
);

#endif
