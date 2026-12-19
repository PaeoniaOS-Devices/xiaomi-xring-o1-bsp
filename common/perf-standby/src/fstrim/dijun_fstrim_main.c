/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * dijun_fstrim_main.c - Entrypoint for /vendor/bin/dijun_fstrim
 */
#include "dijun_fstrim.h"

#include <stdio.h>

int main(int argc, char **argv)
{
    return dijun_fstrim_main_run(argc, argv, NULL, stdout, stderr);
}
