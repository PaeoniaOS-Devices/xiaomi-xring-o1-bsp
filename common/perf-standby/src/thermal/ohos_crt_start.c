/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Minimal AArch64 OHOS musl PIE `_start` (`Scrt1` equivalent)
 * Calls `.115` `/lib/ld-musl-aarch64.so.1` `__libc_start_main` with BTI/PAC
 * compatibility and zero external GCC crt object dependencies.
 */
#if defined(__aarch64__) && defined(__OHOS__)

int main(int argc, char **argv, char **envp);
int __libc_start_main(
    int (*main_fn)(int, char **, char **),
    int argc,
    char **argv,
    void (*init_fn)(void),
    void (*fini_fn)(void),
    void (*ldso_fini)(void));

__attribute__((used, visibility("hidden")))
void __dijun_start_c(long *sp)
{
    int argc = (int)sp[0];
    char **argv = (char **)(sp + 1);
    __libc_start_main(main, argc, argv, 0, 0, 0);
    for (;;) {
        __asm__ volatile("wfi" ::: "memory");
    }
}

__asm__(
    ".text\n"
    ".global _start\n"
    ".type _start, %function\n"
    "_start:\n"
    "    bti c\n"
    "    mov x29, #0\n"
    "    mov x30, #0\n"
    "    mov x0, sp\n"
    "    and sp, x0, #0xfffffffffffffff0\n"
    "    b __dijun_start_c\n"
    ".size _start, .-_start\n"
);

#endif
