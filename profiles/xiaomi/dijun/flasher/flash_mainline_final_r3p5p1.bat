@echo off
setlocal EnableExtensions DisableDelayedExpansion
REM SPDX-License-Identifier: Apache-2.0
REM Xiaomi 15S Pro (dijun / XRING O1) HarmonyOS NEXT 7.0 R3.5.1 Dual-Slot Bootloader Flasher (Windows)
REM Build Version : MAINLINE-FINAL-R3P5P1-OS4050-ENFORCING-ANCO-OPT1-S1S4B-FASTDEV-20261208
REM Required Base : Xiaomi HyperOS OS4.0.5.0.XODCNXM
REM ASCII Policy  : 100% 7-bit ASCII, strict CRLF, zero BOM. Read FLASH-GUIDE.zh-CN.md for Chinese guide.
REM
REM Safety and Ordering Contract:
REM   1. Pre-flash verification: checks every selected image byte size and SHA-256 via certutil
REM      against RELEASE-MANIFEST.json before invoking fastboot; rejects symlinks/junctions across
REM      parent directories and target files.
REM   2. Pre-flash single-device check + dual sentinels: fastboot devices == 1, getvar product == dijun
REM      twice, unlocked == yes, is-userspace == no.
REM   3. Strict XRING O1 hardware order: small physical partitions FIRST
REM      (boot/vendor_boot/init_boot/optional recovery), then super LAST, then mandatory
REM      fastboot reboot-bootloader + reconnect wait + post-super dual sentinels.
REM   4. Userdata is preserved by default; --wipe-data requires explicit double confirmation and
REM      never touches metadata or calibration partitions.
REM   5. Strict partition write whitelist; never relocks Bootloader or touches critical boot chain.

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" if not "%SCRIPT_DIR:~3,1%"=="" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
set "BUILD_VERSION=MAINLINE-FINAL-R3P5P1-OS4050-ENFORCING-ANCO-OPT1-S1S4B-FASTDEV-20261208"
if "%SCRIPT_DIR:~-1%"=="\" (
    set "MANIFEST_FILE=%SCRIPT_DIR%RELEASE-MANIFEST.json"
) else (
    set "MANIFEST_FILE=%SCRIPT_DIR%\RELEASE-MANIFEST.json"
)
set "MANIFEST_DIR=%SCRIPT_DIR%"
set "IMAGES_DIR="

set "SLOT="
set "SLOT_EXPLICIT=0"
set "SKIP_RECOVERY=0"
set "SUPER_ONLY=0"
set "WIPE_DATA=0"
set "CONFIRM_WIPE_DATA=0"
set "DRY_RUN=0"
set "AUTO_YES=0"
set "NO_REBOOT=0"
set "NO_PAUSE=0"
set "HAD_ARGS=0"
set "SERIAL="
set "SERIAL_ARGS="
set "RC=0"

if not defined REBOOT_SETTLE_SEC set "REBOOT_SETTLE_SEC=3"
if not defined REBOOT_WAIT_TIMEOUT_SEC set "REBOOT_WAIT_TIMEOUT_SEC=90"
if not defined REBOOT_POLL_INTERVAL_SEC set "REBOOT_POLL_INTERVAL_SEC=2"

:parse_args
if "%~1"=="" goto args_done
set "HAD_ARGS=1"
if /I "%~1"=="--slot" goto opt_slot
if /I "%~1"=="--skip-recovery" goto opt_skip_recovery
if /I "%~1"=="--super-only" goto opt_super_only
if /I "%~1"=="--wipe-data" goto opt_wipe_data
if /I "%~1"=="--confirm-wipe-data" goto opt_confirm_wipe_data
if /I "%~1"=="--images-dir" goto opt_images_dir
if /I "%~1"=="--manifest" goto opt_manifest
if /I "%~1"=="--dry-run" goto opt_dry_run
if /I "%~1"=="-y" goto opt_yes
if /I "%~1"=="--yes" goto opt_yes
if /I "%~1"=="--no-reboot" goto opt_no_reboot
if /I "%~1"=="--no-pause" goto opt_no_pause
if /I "%~1"=="-s" goto opt_serial
if /I "%~1"=="--serial" goto opt_serial
if /I "%~1"=="-h" goto show_help
if /I "%~1"=="--help" goto show_help
set "ARG1=%~1"
goto parse_eq_arg

:parse_eq_arg
set "EQ_KIND="
set "EQ_ERR=0"
setlocal EnableDelayedExpansion
set A_NOQ=!ARG1:"=!
if /I "!A_NOQ:~0,7!"=="--slot=" set "EQ_KIND=slot"
if /I "!A_NOQ:~0,13!"=="--images-dir=" set "EQ_KIND=images_dir"
if /I "!A_NOQ:~0,11!"=="--manifest=" set "EQ_KIND=manifest"
if /I "!A_NOQ:~0,9!"=="--serial=" set "EQ_KIND=serial"
if not defined EQ_KIND (
    echo [FATAL] Unknown option: "!ARG1!" [run with --help for usage] 1>&2
    endlocal
    goto abort_parse_arg
)
REM Verify prefix before '=' has zero quotes and value has at most one outer quote pair
set "EQ_PFX="
set "EQ_RAW="
if "!EQ_KIND!"=="slot" (
    set "EQ_PFX=!ARG1:~0,7!"
    set "EQ_RAW=!ARG1:~7!"
)
if "!EQ_KIND!"=="images_dir" (
    set "EQ_PFX=!ARG1:~0,13!"
    set "EQ_RAW=!ARG1:~13!"
)
if "!EQ_KIND!"=="manifest" (
    set "EQ_PFX=!ARG1:~0,11!"
    set "EQ_RAW=!ARG1:~11!"
)
if "!EQ_KIND!"=="serial" (
    set "EQ_PFX=!ARG1:~0,9!"
    set "EQ_RAW=!ARG1:~9!"
)
set PFX_NOQ=!EQ_PFX:"=!
if not "!PFX_NOQ!"=="!EQ_PFX!" set "EQ_ERR=1"
set "EQ_CLEAN="
if "!EQ_ERR!"=="0" if defined EQ_RAW (
    set EQ_NOQ=!EQ_RAW:"=!
    if "!EQ_NOQ!"=="!EQ_RAW!" (
        set "EQ_CLEAN=!EQ_RAW!"
    ) else (
        set "EQ_HEAD=!EQ_RAW:~0,1!"
        set "EQ_TAIL=!EQ_RAW:~-1!"
        set EQ_HEAD_N=!EQ_HEAD:"=!
        set EQ_TAIL_N=!EQ_TAIL:"=!
        if "!EQ_HEAD_N!"=="" if "!EQ_TAIL_N!"=="" (
            if "!EQ_RAW:~1,1!"=="" (
                set "EQ_ERR=1"
            ) else (
                set "EQ_INNER=!EQ_RAW:~1,-1!"
                if defined EQ_INNER (
                    set INNER_NOQ=!EQ_INNER:"=!
                    if "!INNER_NOQ!"=="!EQ_INNER!" (
                        set "EQ_CLEAN=!EQ_INNER!"
                    ) else (
                        set "EQ_ERR=1"
                    )
                )
            )
        ) else (
            set "EQ_ERR=1"
        )
    )
)
if not "!EQ_ERR!"=="0" (
    echo [FATAL] Invalid embedded quotes in option: "!ARG1!" 1>&2
    endlocal
    goto abort_parse_arg
)
for /f "delims=" %%V in ("X!EQ_CLEAN!") do (
    for /f "tokens=1,2" %%E in ("!EQ_KIND! !EQ_ERR!") do (
        endlocal
        set "EQ_KIND=%%E"
        set "EQ_ERR=%%F"
        set "EQ_VAL=%%V"
    )
)
if defined EQ_VAL set "EQ_VAL=%EQ_VAL:~1%"
if "%EQ_KIND%"=="slot" goto opt_slot_eq
if "%EQ_KIND%"=="images_dir" goto opt_images_dir_eq
if "%EQ_KIND%"=="manifest" goto opt_manifest_eq
if "%EQ_KIND%"=="serial" goto opt_serial_eq
echo [FATAL] Internal option dispatch error 1>&2
goto abort_parse_arg

:abort_parse_arg
set "RC=1"
:scan_nopause_loop
set "NP_A=%~1"
setlocal EnableDelayedExpansion
if not defined NP_A (
    endlocal
    goto finish
)
set "NP_HIT=0"
set NP_NOQ=!NP_A:"=!
if /I "!NP_NOQ!"=="--no-pause" if "!NP_NOQ!"=="!NP_A!" set "NP_HIT=1"
for /f "delims=" %%H in ("!NP_HIT!") do (
    endlocal
    if "%%H"=="1" set "NO_PAUSE=1"
)
shift
goto scan_nopause_loop

:opt_slot
if "%~2"=="" goto err_slot_missing
set "SLOT=%~2"
set "SLOT_EXPLICIT=1"
shift
shift
goto parse_args

:opt_slot_eq
set "SLOT=%EQ_VAL%"
set "SLOT_EXPLICIT=1"
if "%SLOT%"=="" goto err_slot_missing
shift
goto parse_args

:err_slot_missing
echo [FATAL] --slot requires an argument [a or b] 1>&2
goto abort_parse_arg

:opt_skip_recovery
set "SKIP_RECOVERY=1"
shift
goto parse_args

:opt_super_only
set "SUPER_ONLY=1"
shift
goto parse_args

:opt_wipe_data
set "WIPE_DATA=1"
shift
goto parse_args

:opt_confirm_wipe_data
set "CONFIRM_WIPE_DATA=1"
shift
goto parse_args

:opt_images_dir
if "%~2"=="" goto err_images_dir_missing
set "IMAGES_DIR=%~2"
shift
shift
goto parse_args

:opt_images_dir_eq
set "IMAGES_DIR=%EQ_VAL%"
if "%IMAGES_DIR%"=="" goto err_images_dir_missing
shift
goto parse_args

:err_images_dir_missing
echo [FATAL] --images-dir requires a directory path 1>&2
goto abort_parse_arg

:opt_manifest
if "%~2"=="" goto err_manifest_missing
set "MANIFEST_FILE=%~2"
for %%P in ("%~2") do set "MANIFEST_DIR=%%~dpP"
shift
shift
goto parse_args

:opt_manifest_eq
set "MANIFEST_FILE=%EQ_VAL%"
if "%MANIFEST_FILE%"=="" goto err_manifest_missing
for %%P in ("%MANIFEST_FILE%") do set "MANIFEST_DIR=%%~dpP"
shift
goto parse_args

:err_manifest_missing
echo [FATAL] --manifest requires a manifest file path 1>&2
goto abort_parse_arg

:opt_dry_run
set "DRY_RUN=1"
shift
goto parse_args

:opt_yes
set "AUTO_YES=1"
shift
goto parse_args

:opt_no_reboot
set "NO_REBOOT=1"
shift
goto parse_args

:opt_no_pause
set "NO_PAUSE=1"
shift
goto parse_args

:opt_serial
if "%~2"=="" goto err_serial_missing
set "SERIAL=%~2"
shift
shift
goto parse_args

:opt_serial_eq
set "SERIAL=%EQ_VAL%"
if "%SERIAL%"=="" goto err_serial_missing
shift
goto parse_args

:err_serial_missing
echo [FATAL] -s / --serial requires a device serial number 1>&2
goto abort_parse_arg

:show_help
echo Usage:
echo   flash_mainline_final_r3p5p1.bat [options]
echo.
echo Description:
echo   Xiaomi 15S Pro [dijun] HarmonyOS NEXT 7.0 R3.5.1 dual-slot Bootloader flasher.
echo   Double-click without arguments to open the interactive ASCII menu, or pass flags below.
echo   Power off phone, hold Volume-Down + Power for Fastboot [is-userspace=no], connect USB.
echo   For full Chinese instructions and rollback steps, read FLASH-GUIDE.zh-CN.md.
echo.
echo Options:
echo   --slot a^|b            Target slot [exact lowercase a or b]
echo   --skip-recovery        Skip flashing recovery_slot [keep existing Recovery]
echo   --super-only           Incremental update: flash super ONLY [skip small partitions]
echo   --wipe-data            Explicitly erase userdata [requires double confirmation; never touches metadata]
echo   --confirm-wipe-data    Secondary confirmation paired with --wipe-data --yes
echo   --images-dir DIR       Directory containing image files [default: resolve via RELEASE-MANIFEST.json]
echo   --manifest FILE        Path to RELEASE-MANIFEST.json [default: next to this script]
echo   --dry-run              Verify SHA-256 and print execution plan without touching device
echo   -y, --yes              Skip standard prompts [non-super-only still requires explicit --slot]
echo   --no-reboot            Stay in Bootloader after sync and set_active [skip final reboot]
echo   --no-pause             Do not wait for keypress on exit
echo   -s, --serial ID        Target fastboot device serial number
echo   -h, --help             Show this help message
echo.
echo Environment Variables [optional]:
echo   FASTBOOT_BIN             Custom path to fastboot executable
echo   REBOOT_SETTLE_SEC        Initial wait seconds after reboot-bootloader [default: 3]
echo   REBOOT_WAIT_TIMEOUT_SEC  Reconnect timeout seconds [default: 90]
echo   REBOOT_POLL_INTERVAL_SEC Poll interval seconds [default: 2]
set "NO_PAUSE=1"
set "RC=0"
goto finish

:args_done
setlocal EnableExtensions EnableDelayedExpansion

if "!DRY_RUN!"=="1" if "!AUTO_YES!"=="1" (
    echo [FATAL] Refusing mutually exclusive options: --dry-run and --yes 1>&2
    set "RC=1"
    goto finish
)

if "!CONFIRM_WIPE_DATA!"=="1" if not "!WIPE_DATA!"=="1" (
    echo [FATAL] --confirm-wipe-data can only be used together with --wipe-data 1>&2
    set "RC=1"
    goto finish
)

if "!SLOT_EXPLICIT!"=="1" (
    if not "!SLOT!"=="a" if not "!SLOT!"=="b" (
        echo [FATAL] Invalid --slot value "!SLOT!" [must be exact lowercase a or b] 1>&2
        set "RC=1"
        goto finish
    )
)

if defined SERIAL (
    call :validate_serial
    if not "!ERRORLEVEL!"=="0" (
        set "RC=1"
        goto finish
    )
    set "SERIAL_ARGS=-s !SERIAL!"
)

call :assert_nonneg_int REBOOT_SETTLE_SEC
if not "!ERRORLEVEL!"=="0" (
    set "RC=1"
    goto finish
)
call :assert_pos_int REBOOT_WAIT_TIMEOUT_SEC
if not "!ERRORLEVEL!"=="0" (
    set "RC=1"
    goto finish
)
call :assert_nonneg_int REBOOT_POLL_INTERVAL_SEC
if not "!ERRORLEVEL!"=="0" (
    set "RC=1"
    goto finish
)

if "!AUTO_YES!"=="1" if "!SUPER_ONLY!"=="0" if "!SLOT_EXPLICIT!"=="0" (
    echo [FATAL] Security block: non-interactive --yes full mode requires explicit --slot a or --slot b 1>&2
    set "RC=1"
    goto finish
)

if "!AUTO_YES!"=="1" if "!WIPE_DATA!"=="1" if not "!CONFIRM_WIPE_DATA!"=="1" (
    echo [FATAL] Security block: --wipe-data with --yes requires --confirm-wipe-data for double confirmation 1>&2
    set "RC=1"
    goto finish
)

if defined IMAGES_DIR (
    call :trim_trailing_slash IMAGES_DIR
    call :assert_no_symlink_chain IMAGES_DIR "images directory"
    if not "!ERRORLEVEL!"=="0" (
        set "RC=1"
        goto finish
    )
    if not exist "!IMAGES_DIR!\" (
        echo [FATAL] Images directory does not exist: "!IMAGES_DIR!" 1>&2
        set "RC=1"
        goto finish
    )
)

call :trim_trailing_slash MANIFEST_FILE
call :trim_trailing_slash MANIFEST_DIR
call :assert_no_symlink_chain MANIFEST_FILE "manifest file"
if not "!ERRORLEVEL!"=="0" (
    set "RC=1"
    goto finish
)
call :assert_no_symlink_chain MANIFEST_DIR "manifest directory"
if not "!ERRORLEVEL!"=="0" (
    set "RC=1"
    goto finish
)
if not exist "!MANIFEST_FILE!" (
    echo [FATAL] Missing manifest file: "!MANIFEST_FILE!" 1>&2
    set "RC=1"
    goto finish
)
if exist "!MANIFEST_FILE!\" (
    echo [FATAL] Security block: manifest path is a directory: "!MANIFEST_FILE!" 1>&2
    set "RC=1"
    goto finish
)

REM Reject exclamation mark in manifest inside a DisableDelayedExpansion subroutine
call :check_manifest_no_bang
if "!ERRORLEVEL!"=="2" (
    echo [FATAL] Security block: manifest contains forbidden exclamation mark: "!MANIFEST_FILE!" 1>&2
    set "RC=1"
    goto finish
)
if not "!ERRORLEVEL!"=="0" (
    echo [FATAL] Failed to inspect manifest file: "!MANIFEST_FILE!" 1>&2
    set "RC=1"
    goto finish
)

REM ---------------------------------------------------------------------------
REM Parse and strictly validate RELEASE-MANIFEST.json (pure cmd.exe state machine)
REM ---------------------------------------------------------------------------
set "MAN_BUILD_VER=!BUILD_VERSION!"
set "MAN_PRODUCT="
set "MAN_SUPER_LAYOUT=dual-ab"
set "MAN_STARTED=0"
set "MAN_DEPTH=0"
set "MAN_ROOT_CLOSED=0"
set "MAN_SAW_IMAGES=0"
set "IN_IMAGES=0"
set "IN_OBJ=0"
set "PARSED_ROLES=0"
set "CUR_ROLE="
set "CUR_FILE="
set "CUR_KIT="
set "CUR_SZ="
set "CUR_SHA="

for /f "usebackq eol=@ delims=" %%L in ("!MANIFEST_FILE!") do (
    set "LINE=%%L"
    if defined LINE (
        call :parse_manifest_line
        if not "!ERRORLEVEL!"=="0" (
            set "RC=1"
            goto finish
        )
    )
)

if not "!MAN_STARTED!"=="1" (
    echo [FATAL] Manifest JSON empty or missing root object 1>&2
    set "RC=1"
    goto finish
)
if not "!MAN_ROOT_CLOSED!"=="1" (
    echo [FATAL] Manifest JSON truncated: root object not closed 1>&2
    set "RC=1"
    goto finish
)
if not "!MAN_DEPTH!"=="0" (
    echo [FATAL] Manifest JSON malformed: unbalanced brace depth [!MAN_DEPTH!] 1>&2
    set "RC=1"
    goto finish
)
if not "!MAN_SAW_IMAGES!"=="1" (
    echo [FATAL] Manifest JSON missing images array 1>&2
    set "RC=1"
    goto finish
)
if not "!IN_IMAGES!"=="0" (
    echo [FATAL] Manifest JSON truncated: images array not closed 1>&2
    set "RC=1"
    goto finish
)
if not "!IN_OBJ!"=="0" (
    echo [FATAL] Manifest JSON truncated: image entry object not closed 1>&2
    set "RC=1"
    goto finish
)
if not "!MAN_PRODUCT!"=="dijun" (
    echo [FATAL] Manifest device_product check failed: expected dijun, got "!MAN_PRODUCT!" 1>&2
    set "RC=1"
    goto finish
)
if not "!PARSED_ROLES!"=="5" (
    echo [FATAL] Manifest image count invalid: expected 5, got "!PARSED_ROLES!" 1>&2
    set "RC=1"
    goto finish
)
for %%R in (boot vendor_boot init_boot recovery super) do (
    if not defined MAN_SHA_%%R (
        echo [FATAL] Manifest missing required image role: %%R 1>&2
        set "RC=1"
        goto finish
    )
)

REM ---------------------------------------------------------------------------
REM Interactive ASCII menu when launched without CLI arguments (double-click safe)
REM ---------------------------------------------------------------------------
if "!HAD_ARGS!"=="0" (
    call :interactive_menu
    if "!ERRORLEVEL!"=="2" (
        set "RC=0"
        goto finish
    )
    if not "!ERRORLEVEL!"=="0" (
        set "RC=1"
        goto finish
    )
)

if "!SUPER_ONLY!"=="0" if "!SLOT_EXPLICIT!"=="0" (
    if "!DRY_RUN!"=="1" (
        set "SLOT=b"
        echo [INFO] No --slot given; dry-run previews target slot _b [pass --slot a or --slot b for live flash].
    ) else (
        echo.
        set "SLOT_IN="
        set /p "SLOT_IN=Select target slot [b recommended / a, press Enter for b]: "
        if defined SLOT_IN set SLOT_IN=!SLOT_IN:"=_!
        if "!SLOT_IN!"=="" (
            set "SLOT=b"
            set "SLOT_EXPLICIT=1"
        ) else if "!SLOT_IN!"=="b" (
            set "SLOT=b"
            set "SLOT_EXPLICIT=1"
        ) else if "!SLOT_IN!"=="a" (
            set "SLOT=a"
            set "SLOT_EXPLICIT=1"
        ) else (
            echo [FATAL] Invalid slot input "!SLOT_IN!" [must be exact lowercase b or a] 1>&2
            set "RC=1"
            goto finish
        )
    )
)

REM ---------------------------------------------------------------------------
REM Resolve target image paths
REM ---------------------------------------------------------------------------
set "BOOT_PATH="
set "VBOOT_PATH="
set "IBOOT_PATH="
set "REC_PATH="
set "SUPER_PATH="

if "!SUPER_ONLY!"=="0" (
    call :resolve_image_path boot BOOT_PATH
    if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)
    call :resolve_image_path vendor_boot VBOOT_PATH
    if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)
    call :resolve_image_path init_boot IBOOT_PATH
    if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)
    if "!SKIP_RECOVERY!"=="0" (
        call :resolve_image_path recovery REC_PATH
        if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)
    )
)
call :resolve_image_path super SUPER_PATH
if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)

echo ========================================================================
echo  Xiaomi 15S Pro [dijun] HarmonyOS NEXT 7.0 R3.5.1 Dual-Slot Flasher
echo  Build Version   : !MAN_BUILD_VER!
if "!SUPER_ONLY!"=="1" (
    echo  Flash Mode      : SUPER-ONLY incremental update [skip small partitions]
) else (
    echo  Flash Mode      : FULL dual-slot flash [skip_recovery=!SKIP_RECOVERY!]
)
if defined SLOT (
    echo  Target Slot     : _!SLOT! [super_layout=!MAN_SUPER_LAYOUT!]
) else (
    echo  Target Slot     : KEEP current active slot [no --slot specified]
)
if "!DRY_RUN!"=="1" (
    echo  Execution Type  : DRY-RUN [verify SHA-256 only, zero device writes]
) else (
    echo  Execution Type  : EXECUTE [live Bootloader flash]
)
if "!WIPE_DATA!"=="1" (
    echo  Userdata Policy : WIPE [--wipe-data; metadata untouched]
) else (
    echo  Userdata Policy : KEEP [existing /data preserved]
)
echo  Chinese Guide   : FLASH-GUIDE.zh-CN.md
echo ------------------------------------------------------------------------
echo  [Safety and Ordering Checklist]
echo    1. Phone is officially unlocked [unlocked=yes] on base OS4.0.5.0.XODCNXM.
echo    2. Phone is in Bootloader Fastboot mode [is-userspace=no] via USB.
echo    3. Strict hardware order: single-device check + sentinels, small physical
echo       partitions FIRST, super LAST, reboot-bootloader + post-super sentinels.
echo    4. Never relocks Bootloader; never touches critical boot chain or metadata.
echo ========================================================================

if not "!DRY_RUN!"=="1" if not "!AUTO_YES!"=="1" (
    if "!WIPE_DATA!"=="1" (
        echo.
        echo [WARNING] --wipe-data is enabled: ALL /data user files will be erased.
        echo [WARNING] metadata and calibration partitions are NOT touched.
        echo [WARNING] After flashing, format /data inside PaeoniaOS Recovery for UFS geometry-aligned F2FS.
        set "WIPE_ACK="
        set /p "WIPE_ACK=Type WIPE_DATA to confirm erasing userdata [anything else aborts]: "
        if defined WIPE_ACK set WIPE_ACK=!WIPE_ACK:"=_!
        if not "!WIPE_ACK!"=="WIPE_DATA" (
            echo [FATAL] User cancelled --wipe-data [did not type WIPE_DATA] 1>&2
            set "RC=1"
            goto finish
        )
    )
    echo.
    set "CONFIRM_ACK="
    if "!SUPER_ONLY!"=="1" (
        set /p "CONFIRM_ACK=Type YES to flash super in Bootloader mode [anything else aborts]: "
    ) else (
        set /p "CONFIRM_ACK=Type YES to flash target slot _!SLOT! in Bootloader mode [anything else aborts]: "
    )
    if defined CONFIRM_ACK set CONFIRM_ACK=!CONFIRM_ACK:"=_!
    if not "!CONFIRM_ACK!"=="YES" (
        echo [FATAL] User cancelled flashing [did not type YES] 1>&2
        set "RC=1"
        goto finish
    )
)

echo.
echo [STEP 1] Verifying image byte sizes and SHA-256 against RELEASE-MANIFEST.json ...
if "!SUPER_ONLY!"=="0" (
    call :verify_image_file boot BOOT_PATH
    if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)
    call :verify_image_file vendor_boot VBOOT_PATH
    if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)
    call :verify_image_file init_boot IBOOT_PATH
    if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)
    if "!SKIP_RECOVERY!"=="0" (
        call :verify_image_file recovery REC_PATH
        if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)
    )
)
call :verify_image_file super SUPER_PATH
if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)

if "!DRY_RUN!"=="1" (
    set "PLAN_SLOT=!SLOT!"
    if not defined PLAN_SLOT set "PLAN_SLOT=keep"
    echo.
    echo [DRY-RUN PLAN] super_only=!SUPER_ONLY! slot=!PLAN_SLOT! skip_recovery=!SKIP_RECOVERY! wipe_data=!WIPE_DATA! no_reboot=!NO_REBOOT!
    echo   1. pre-flash single-device check + dual sentinel check [getvar product == dijun x2, unlocked == yes, is-userspace == no]
    if "!SUPER_ONLY!"=="0" (
        echo   2. flash boot_!SLOT! "!BOOT_PATH!"
        echo   3. flash vendor_boot_!SLOT! "!VBOOT_PATH!"
        echo   4. flash init_boot_!SLOT! "!IBOOT_PATH!"
        if "!SKIP_RECOVERY!"=="0" (
            echo   5. flash recovery_!SLOT! "!REC_PATH!"
        ) else (
            echo   5. [SKIP] recovery_!SLOT! [--skip-recovery]
        )
    ) else (
        echo   2-5. [SKIP] all small physical partitions [--super-only]
    )
    echo   6. flash super "!SUPER_PATH!"
    echo   7. reboot-bootloader + wait reconnect + post-super dual sentinel check [product == dijun x2, unlocked == yes, is-userspace == no]
    if "!WIPE_DATA!"=="1" (
        echo   8. erase userdata [--wipe-data confirmed; metadata untouched]
    ) else (
        echo   8. [KEEP] userdata [preserved]
    )
    if defined SLOT (
        echo   9. set_active !SLOT!
    ) else (
        echo   9. [KEEP] active slot unchanged [--super-only without --slot]
    )
    if "!NO_REBOOT!"=="0" (
        echo   10. reboot
    ) else (
        echo   10. [STOP] stay in Bootloader [--no-reboot]
    )
    echo [DRY-RUN PASS] All image integrity checks passed; zero device writes performed.
    set "RC=0"
    goto finish
)

if "!FASTBOOT_BIN!"=="" (
    where fastboot >nul 2>&1
    if not "!ERRORLEVEL!"=="0" (
        call :join_path SCRIPT_DIR "platform-tools\fastboot.exe" FB_LOCAL
        if exist "!FB_LOCAL!" (
            set "FASTBOOT_BIN=!FB_LOCAL!"
        ) else (
            set "FASTBOOT_BIN=fastboot"
        )
    ) else (
        set "FASTBOOT_BIN=fastboot"
    )
)

set "FB_IS_PATH=0"
if not "!FASTBOOT_BIN:\=!"=="!FASTBOOT_BIN!" set "FB_IS_PATH=1"
if not "!FASTBOOT_BIN:/=!"=="!FASTBOOT_BIN!" set "FB_IS_PATH=1"
if not "!FASTBOOT_BIN::=!"=="!FASTBOOT_BIN!" set "FB_IS_PATH=1"
if "!FB_IS_PATH!"=="1" (
    if exist "!FASTBOOT_BIN!\" (
        echo [FATAL] Invalid FASTBOOT_BIN path [directory instead of executable]: "!FASTBOOT_BIN!" 1>&2
        set "RC=1"
        goto finish
    )
    if not exist "!FASTBOOT_BIN!" if not exist "!FASTBOOT_BIN!.exe" (
        echo [FATAL] fastboot executable not found: "!FASTBOOT_BIN!" 1>&2
        echo [HINT] Install Google Android platform-tools into PATH or into platform-tools\ next to this script. 1>&2
        set "RC=1"
        goto finish
    )
) else (
    where "!FASTBOOT_BIN!" >nul 2>&1
    if not "!ERRORLEVEL!"=="0" (
        echo [FATAL] fastboot executable not found in PATH: "!FASTBOOT_BIN!" 1>&2
        echo [HINT] Install Google Android platform-tools into PATH or into platform-tools\ next to this script. 1>&2
        set "RC=1"
        goto finish
    )
)

echo.
echo [STEP 2] Running pre-flash single-device check and dual-sentinel verification ...
call :assert_single_fastboot_device
if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)
call :verify_bootloader_sentinels pre-flash
if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)

if "!SUPER_ONLY!"=="0" (
    echo.
    echo [STEP 3] Flashing small physical partitions to slot _!SLOT! FIRST [strictly before super] ...
    call :fb_flash_guarded "boot_!SLOT!" BOOT_PATH
    if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)
    call :fb_flash_guarded "vendor_boot_!SLOT!" VBOOT_PATH
    if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)
    call :fb_flash_guarded "init_boot_!SLOT!" IBOOT_PATH
    if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)
    if "!SKIP_RECOVERY!"=="0" (
        call :fb_flash_guarded "recovery_!SLOT!" REC_PATH
        if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)
    ) else (
        echo [SKIP] Skipped recovery_!SLOT! per --skip-recovery.
    )
) else (
    echo.
    echo [STEP 3] --super-only enabled: skipping all small physical partitions.
)

echo.
echo [STEP 4] Flashing dynamic partition image super LAST ...
call :fb_flash_guarded super SUPER_PATH
if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)

echo.
echo [STEP 5] Forcing fastboot reboot-bootloader to flush UFS write cache and re-verifying dual sentinels ...
echo [INFO] The phone will briefly reboot back into Fastboot mode; DO NOT unplug USB.
"!FASTBOOT_BIN!" !SERIAL_ARGS! reboot-bootloader
if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)
call :wait_for_bootloader_reconnect
if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)
call :verify_bootloader_sentinels post-super
if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)

echo.
echo [STEP 6] Finalizing [optional userdata wipe / set_active / reboot] ...
if "!WIPE_DATA!"=="1" (
    echo   [WIPE] Erasing userdata [metadata and calibration partitions untouched] ...
    call :fb_erase_guarded userdata
    if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)
    echo   [TIP] Before first boot, enter PaeoniaOS Recovery and run Wipe -^> Format /data [type yes] for UFS geometry-aligned F2FS.
)

if defined SLOT (
    echo   [SLOT] Setting active slot to _!SLOT! ...
    "!FASTBOOT_BIN!" !SERIAL_ARGS! set_active !SLOT!
    if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)
)

if "!NO_REBOOT!"=="0" (
    echo   [BOOT] Rebooting device ...
    "!FASTBOOT_BIN!" !SERIAL_ARGS! reboot
    if not "!ERRORLEVEL!"=="0" (set "RC=1" & goto finish)
) else (
    echo   [STOP] Staying in Bootloader per --no-reboot.
)

echo.
echo [SUCCESS] MAINLINE-FINAL-R3.5.1 Bootloader flash and sync complete.
set "RC=0"
goto finish

REM ===========================================================================
REM Subroutines
REM ===========================================================================

:interactive_menu
echo ========================================================================
echo  Xiaomi 15S Pro [dijun] Mainline Final R3.5.1 Dual-Slot Flasher Menu
echo  Build Version : !MAN_BUILD_VER!
echo  Chinese Guide : FLASH-GUIDE.zh-CN.md
echo ========================================================================
echo   [1] Full Bootloader Flash to Slot B [recommended, preserves /data]
echo   [2] Full Bootloader Flash to Slot A [preserves /data]
echo   [3] Incremental Super-Only Update [keep current boot and recovery]
echo   [4] Dry-Run Verification Only [verify SHA-256, zero device writes]
echo   [0] Exit
echo ========================================================================
set "MENU_CHOICE="
set /p "MENU_CHOICE=Select an option [0-4]: "
if defined MENU_CHOICE set MENU_CHOICE=!MENU_CHOICE:"=_!
if "!MENU_CHOICE!"=="0" exit /b 2
if "!MENU_CHOICE!"=="1" (
    set "SLOT=b"
    set "SLOT_EXPLICIT=1"
    goto menu_full_opts
)
if "!MENU_CHOICE!"=="2" (
    set "SLOT=a"
    set "SLOT_EXPLICIT=1"
    goto menu_full_opts
)
if "!MENU_CHOICE!"=="3" (
    set "SUPER_ONLY=1"
    exit /b 0
)
if "!MENU_CHOICE!"=="4" (
    set "DRY_RUN=1"
    set "SLOT=b"
    set "SLOT_EXPLICIT=1"
    exit /b 0
)
echo [FATAL] Invalid menu choice "!MENU_CHOICE!" [expected 0, 1, 2, 3, or 4] 1>&2
exit /b 1

:menu_full_opts
set "MENU_REC="
set /p "MENU_REC=Flash PaeoniaOS Recovery to recovery_!SLOT!? [Y/n, default Y]: "
if defined MENU_REC set MENU_REC=!MENU_REC:"=_!
if "!MENU_REC!"=="" (
    set "SKIP_RECOVERY=0"
) else if /I "!MENU_REC!"=="Y" (
    set "SKIP_RECOVERY=0"
) else if /I "!MENU_REC!"=="N" (
    set "SKIP_RECOVERY=1"
) else (
    echo [FATAL] Invalid input "!MENU_REC!" [expected Y or N] 1>&2
    exit /b 1
)
set "MENU_KEEP="
set /p "MENU_KEEP=Keep existing /data user files? [Y/n, default Y]: "
if defined MENU_KEEP set MENU_KEEP=!MENU_KEEP:"=_!
if "!MENU_KEEP!"=="" (
    set "WIPE_DATA=0"
) else if /I "!MENU_KEEP!"=="Y" (
    set "WIPE_DATA=0"
) else if /I "!MENU_KEEP!"=="N" (
    set "WIPE_DATA=1"
) else (
    echo [FATAL] Invalid input "!MENU_KEEP!" [expected Y or N] 1>&2
    exit /b 1
)
exit /b 0

:parse_manifest_line
set "TRIM="
for /f "tokens=*" %%T in ("!LINE!") do set "TRIM=%%T"
if not defined TRIM exit /b 0
call :trim_trailing_spaces TRIM
if not defined TRIM exit /b 0
set CLEAN=!TRIM:"=!
if "!CLEAN:~-1!"=="," set "CLEAN=!CLEAN:~0,-1!"
call :trim_trailing_spaces CLEAN
if not defined CLEAN exit /b 0

if "!MAN_STARTED!"=="0" (
    if not "!CLEAN!"=="{" (
        echo [FATAL] Manifest JSON must begin with root opening brace 1>&2
        exit /b 1
    )
    set "MAN_STARTED=1"
    set "MAN_DEPTH=1"
    exit /b 0
)

if "!MAN_ROOT_CLOSED!"=="1" (
    echo [FATAL] Manifest JSON contains unexpected trailing content after root object 1>&2
    exit /b 1
)

if "!IN_IMAGES!"=="0" (
    if "!CLEAN!"=="}" (
        set /a MAN_DEPTH-=1
        if !MAN_DEPTH! LSS 0 (
            echo [FATAL] Manifest JSON malformed: brace depth underflow 1>&2
            exit /b 1
        )
        if "!MAN_DEPTH!"=="0" set "MAN_ROOT_CLOSED=1"
        exit /b 0
    )
    if "!CLEAN!"=="{" (
        set /a MAN_DEPTH+=1
        exit /b 0
    )
    set "JK="
    set "JV="
    if not "!CLEAN::=!"=="!CLEAN!" (
        for /f "tokens=1,* delims=:" %%K in ("!CLEAN!") do (
            set "JK=%%K"
            set "JV=%%L"
        )
    )
    if defined JK call :trim_trailing_spaces JK
    if defined JV (
        for /f "tokens=*" %%V in ("!JV!") do set "JV=%%V"
        call :trim_trailing_spaces JV
    )
    if "!JV!"=="{" (
        set /a MAN_DEPTH+=1
        exit /b 0
    )
    if "!JK!"=="images" if "!JV!"=="[" (
        if not "!MAN_DEPTH!"=="1" (
            echo [FATAL] Manifest JSON malformed: images array must be at root depth 1>&2
            exit /b 1
        )
        if "!MAN_SAW_IMAGES!"=="1" (
            echo [FATAL] Manifest JSON contains duplicate images array 1>&2
            exit /b 1
        )
        set "MAN_SAW_IMAGES=1"
        set "IN_IMAGES=1"
        exit /b 0
    )
    if "!JK!"=="device_product" set "MAN_PRODUCT=!JV!"
    if "!JK!"=="build_version" set "MAN_BUILD_VER=!JV!"
    if "!JK!"=="super_layout" set "MAN_SUPER_LAYOUT=!JV!"
    exit /b 0
)

if "!CLEAN!"=="]" (
    if "!IN_OBJ!"=="1" (
        echo [FATAL] Manifest JSON malformed: closing bracket inside unclosed image object 1>&2
        exit /b 1
    )
    set "IN_IMAGES=0"
    exit /b 0
)
if "!CLEAN!"=="{" (
    if "!IN_OBJ!"=="1" (
        echo [FATAL] Manifest JSON malformed: nested opening brace inside image object 1>&2
        exit /b 1
    )
    set "IN_OBJ=1"
    set "CUR_ROLE="
    set "CUR_FILE="
    set "CUR_KIT="
    set "CUR_SZ="
    set "CUR_SHA="
    exit /b 0
)
if "!CLEAN!"=="}" (
    if not "!IN_OBJ!"=="1" (
        echo [FATAL] Manifest JSON malformed: unexpected closing brace inside images array 1>&2
        exit /b 1
    )
    set "IN_OBJ=0"
    call :commit_manifest_image || exit /b 1
    exit /b 0
)
if not "!IN_OBJ!"=="1" (
    echo [FATAL] Manifest JSON malformed: unexpected content inside images array 1>&2
    exit /b 1
)

set "JK="
set "JV="
if not "!CLEAN::=!"=="!CLEAN!" (
    for /f "tokens=1,* delims=:" %%K in ("!CLEAN!") do (
        set "JK=%%K"
        set "JV=%%L"
    )
)
if defined JK call :trim_trailing_spaces JK
if defined JV (
    for /f "tokens=*" %%V in ("!JV!") do set "JV=%%V"
    call :trim_trailing_spaces JV
)
if "!JK!"=="role" set "CUR_ROLE=!JV!"
if "!JK!"=="filename" set "CUR_FILE=!JV!"
if "!JK!"=="kit_relpath" set "CUR_KIT=!JV!"
if "!JK!"=="bytes" set "CUR_SZ=!JV!"
if "!JK!"=="sha256" set "CUR_SHA=!JV!"
exit /b 0

:commit_manifest_image
set "ROLE_OK=0"
for %%R in (boot vendor_boot init_boot recovery super) do (
    if "!CUR_ROLE!"=="%%R" set "ROLE_OK=1"
)
if not "!ROLE_OK!"=="1" (
    echo [FATAL] Security block: unauthorized image role in manifest: "!CUR_ROLE!" 1>&2
    exit /b 1
)
if defined MAN_SHA_!CUR_ROLE! (
    echo [FATAL] Duplicate image role in manifest: "!CUR_ROLE!" 1>&2
    exit /b 1
)
if not defined CUR_FILE (
    echo [FATAL] Manifest entry missing filename for role "!CUR_ROLE!" 1>&2
    exit /b 1
)
if not "!CUR_FILE:..=!"=="!CUR_FILE!" (
    echo [FATAL] Security block: traversal forbidden in filename "!CUR_FILE!" 1>&2
    exit /b 1
)
if not "!CUR_FILE:/=!"=="!CUR_FILE!" (
    echo [FATAL] Security block: slash forbidden in filename "!CUR_FILE!" 1>&2
    exit /b 1
)
if not "!CUR_FILE:\=!"=="!CUR_FILE!" (
    echo [FATAL] Security block: backslash forbidden in filename "!CUR_FILE!" 1>&2
    exit /b 1
)
if not "!CUR_FILE:;=!"=="!CUR_FILE!" (
    echo [FATAL] Security block: semicolon forbidden in filename "!CUR_FILE!" 1>&2
    exit /b 1
)
set "BAD_FN="
for /f "delims=ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-" %%X in ("!CUR_FILE!") do set "BAD_FN=1"
if defined BAD_FN (
    echo [FATAL] Invalid filename character in manifest: "!CUR_FILE!" 1>&2
    exit /b 1
)
if not defined CUR_KIT (
    echo [FATAL] Manifest entry missing kit_relpath for role "!CUR_ROLE!" 1>&2
    exit /b 1
)
if "!CUR_KIT:~0,1!"=="/" (
    echo [FATAL] Security block: absolute kit_relpath forbidden: "!CUR_KIT!" 1>&2
    exit /b 1
)
if not "!CUR_KIT:\=!"=="!CUR_KIT!" (
    echo [FATAL] Security block: backslash forbidden in kit_relpath: "!CUR_KIT!" 1>&2
    exit /b 1
)
if not "!CUR_KIT::=!"=="!CUR_KIT!" (
    echo [FATAL] Security block: drive colon forbidden in kit_relpath: "!CUR_KIT!" 1>&2
    exit /b 1
)
if not "!CUR_KIT:;=!"=="!CUR_KIT!" (
    echo [FATAL] Security block: semicolon forbidden in kit_relpath: "!CUR_KIT!" 1>&2
    exit /b 1
)
set "BAD_KR="
for /f "delims=ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./-" %%X in ("!CUR_KIT!") do set "BAD_KR=1"
if defined BAD_KR (
    echo [FATAL] Invalid kit_relpath character in manifest: "!CUR_KIT!" 1>&2
    exit /b 1
)
if not defined CUR_SZ (
    echo [FATAL] Manifest entry missing bytes for role "!CUR_ROLE!" 1>&2
    exit /b 1
)
if not "!CUR_SZ:;=!"=="!CUR_SZ!" (
    echo [FATAL] Manifest invalid bytes for role "!CUR_ROLE!" 1>&2
    exit /b 1
)
set "BAD_SZ="
for /f "delims=0123456789" %%X in ("!CUR_SZ!") do set "BAD_SZ=1"
if defined BAD_SZ (
    echo [FATAL] Manifest non-numeric bytes for role "!CUR_ROLE!": "!CUR_SZ!" 1>&2
    exit /b 1
)
if "!CUR_SZ:~0,1!"=="0" (
    echo [FATAL] Manifest bytes cannot start with 0 for role "!CUR_ROLE!" 1>&2
    exit /b 1
)
if not defined CUR_SHA (
    echo [FATAL] Manifest entry missing sha256 for role "!CUR_ROLE!" 1>&2
    exit /b 1
)
if "!CUR_SHA:~63,1!"=="" (
    echo [FATAL] Manifest SHA-256 shorter than 64 hex chars for role "!CUR_ROLE!" 1>&2
    exit /b 1
)
if not "!CUR_SHA:~64,1!"=="" (
    echo [FATAL] Manifest SHA-256 longer than 64 hex chars for role "!CUR_ROLE!" 1>&2
    exit /b 1
)
if not "!CUR_SHA:;=!"=="!CUR_SHA!" (
    echo [FATAL] Manifest invalid SHA-256 for role "!CUR_ROLE!" 1>&2
    exit /b 1
)
set "BAD_SHA="
for /f "delims=0123456789abcdefABCDEF" %%X in ("!CUR_SHA!") do set "BAD_SHA=1"
if defined BAD_SHA (
    echo [FATAL] Manifest non-hex SHA-256 for role "!CUR_ROLE!" 1>&2
    exit /b 1
)
set "MAN_FILE_!CUR_ROLE!=!CUR_FILE!"
set "MAN_KIT_!CUR_ROLE!=!CUR_KIT!"
set "MAN_SZ_!CUR_ROLE!=!CUR_SZ!"
set "MAN_SHA_!CUR_ROLE!=!CUR_SHA!"
set /a PARSED_ROLES+=1
exit /b 0

:join_path
set "JP_DIR=!%~1!"
set "JP_SUB=%~2"
set "JP_OUT=%~3"
if "!JP_DIR:~-1!"=="\" (
    set "!JP_OUT!=!JP_DIR!!JP_SUB!"
) else (
    set "!JP_OUT!=!JP_DIR!\!JP_SUB!"
)
exit /b 0

:path_present_or_link
set "PPL_PATH=!%~1!"
if exist "!PPL_PATH!" exit /b 0
dir /a "!PPL_PATH!" >nul 2>&1
if "!ERRORLEVEL!"=="0" exit /b 0
exit /b 1

:assert_no_symlink_chain
set "ANSC_CUR=!%~1!"
set "ANSC_LBL=%~2"
set "ANSC_CUR=!ANSC_CUR:/=\!"
if not "!ANSC_CUR:~0,1!"=="\" if not "!ANSC_CUR:~1,1!"==":" (
    set "ANSC_CWD=!CD!"
    call :join_path ANSC_CWD "!ANSC_CUR!" ANSC_CUR
)
call :trim_trailing_slash ANSC_CUR
:ansc_loop
if not defined ANSC_CUR exit /b 0
if "!ANSC_CUR!"=="\" exit /b 0
if "!ANSC_CUR:~1,1!"==":" if "!ANSC_CUR:~3,1!"=="" exit /b 0
set "ANSC_ATTR="
for %%X in ("!ANSC_CUR!") do set "ANSC_ATTR=%%~aX"
if defined ANSC_ATTR (
    if /I "!ANSC_ATTR:~8,1!"=="l" (
        echo [FATAL] Security block: !ANSC_LBL! path contains symlink/reparse component: "!ANSC_CUR!" 1>&2
        exit /b 1
    )
)
REM Walk up one parent segment without using %%~dp (preserves exclamation marks)
set "ANSC_PREV=!ANSC_CUR!"
:ansc_pop
if not defined ANSC_CUR exit /b 0
if "!ANSC_CUR:~-1!"=="\" (
    set "ANSC_CUR=!ANSC_CUR:~0,-1!"
    if "!ANSC_CUR:~1,1!"==":" if "!ANSC_CUR:~2,1!"=="" exit /b 0
    if not defined ANSC_CUR exit /b 0
    if "!ANSC_CUR!"=="!ANSC_PREV!" exit /b 0
    goto ansc_loop
)
set "ANSC_CUR=!ANSC_CUR:~0,-1!"
if not defined ANSC_CUR exit /b 0
goto ansc_pop

:assert_no_symlink_rel_walk
set "ARW_CUR=!%~1!"
set "ARW_REM=!%~2!"
set "ARW_LBL=%~3"
set "ARW_CUR=!ARW_CUR:/=\!"
set "ARW_REM=!ARW_REM:/=\!"
call :trim_trailing_slash ARW_CUR
:arw_loop
if not defined ARW_REM exit /b 0
set "ARW_SEG="
set "ARW_NEXT="
for /f "tokens=1,* delims=\" %%A in ("!ARW_REM!") do (
    set "ARW_SEG=%%A"
    set "ARW_NEXT=%%B"
)
set "ARW_REM=!ARW_NEXT!"
if not defined ARW_SEG goto arw_loop
if "!ARW_SEG!"=="." goto arw_loop
if "!ARW_SEG!"==".." (
    call :pop_one_segment ARW_CUR
    call :assert_no_symlink_chain ARW_CUR "!ARW_LBL!" || exit /b 1
    goto arw_loop
)
call :join_path ARW_CUR "!ARW_SEG!" ARW_CUR
set "ARW_ATTR="
for %%X in ("!ARW_CUR!") do set "ARW_ATTR=%%~aX"
if defined ARW_ATTR (
    if /I "!ARW_ATTR:~8,1!"=="l" (
        echo [FATAL] Security block: !ARW_LBL! relative path contains symlink/reparse component: "!ARW_CUR!" 1>&2
        exit /b 1
    )
)
goto arw_loop

:pop_one_segment
set "POS_VAR=%~1"
set "POS_VAL=!%~1!"
:pos_loop
if not defined POS_VAL (
    set "!POS_VAR!="
    exit /b 0
)
if "!POS_VAL:~-1!"=="\" (
    set "POS_VAL=!POS_VAL:~0,-1!"
    if "!POS_VAL:~1,1!"==":" if "!POS_VAL:~2,1!"=="" set "POS_VAL=!POS_VAL!\"
    set "!POS_VAR!=!POS_VAL!"
    exit /b 0
)
set "POS_VAL=!POS_VAL:~0,-1!"
goto pos_loop

:resolve_image_path
set "RIP_ROLE=%~1"
set "RIP_OUT=%~2"
set "RIP_DEF=!MAN_FILE_%~1!"
set "RIP_KIT=!MAN_KIT_%~1!"
set "RIP_SDIR="
if defined IMAGES_DIR (
    set "RIP_SDIR=!IMAGES_DIR!"
) else (
    call :join_path MANIFEST_DIR "images" RIP_KIT_IMGDIR
    call :path_present_or_link RIP_KIT_IMGDIR
    if "!ERRORLEVEL!"=="0" (
        call :assert_no_symlink_chain RIP_KIT_IMGDIR "bundle images directory" || exit /b 1
        if exist "!RIP_KIT_IMGDIR!\" set "RIP_SDIR=!RIP_KIT_IMGDIR!"
    )
)
if defined RIP_SDIR (
    if "!RIP_ROLE!"=="super" (
        call :join_path RIP_SDIR "!RIP_DEF!" RIP_C1
        call :path_present_or_link RIP_C1
        if "!ERRORLEVEL!"=="0" (
            call :assert_no_symlink_chain RIP_C1 "image !RIP_ROLE!" || exit /b 1
            set "!RIP_OUT!=!RIP_C1!"
            exit /b 0
        )
        call :join_path RIP_SDIR "super.img" RIP_C2
        call :path_present_or_link RIP_C2
        if "!ERRORLEVEL!"=="0" (
            call :assert_no_symlink_chain RIP_C2 "image !RIP_ROLE!" || exit /b 1
            set "!RIP_OUT!=!RIP_C2!"
            exit /b 0
        )
    ) else (
        if defined SLOT (
            call :join_path RIP_SDIR "!RIP_ROLE!_!SLOT!.img" RIP_C0
            call :path_present_or_link RIP_C0
            if "!ERRORLEVEL!"=="0" (
                call :assert_no_symlink_chain RIP_C0 "image !RIP_ROLE!" || exit /b 1
                set "!RIP_OUT!=!RIP_C0!"
                exit /b 0
            )
        )
        call :join_path RIP_SDIR "!RIP_DEF!" RIP_C1
        call :path_present_or_link RIP_C1
        if "!ERRORLEVEL!"=="0" (
            call :assert_no_symlink_chain RIP_C1 "image !RIP_ROLE!" || exit /b 1
            set "!RIP_OUT!=!RIP_C1!"
            exit /b 0
        )
        call :join_path RIP_SDIR "!RIP_ROLE!.img" RIP_C2
        call :path_present_or_link RIP_C2
        if "!ERRORLEVEL!"=="0" (
            call :assert_no_symlink_chain RIP_C2 "image !RIP_ROLE!" || exit /b 1
            set "!RIP_OUT!=!RIP_C2!"
            exit /b 0
        )
    )
    echo [FATAL] Could not find !RIP_ROLE! image in "!RIP_SDIR!" [expected !RIP_DEF! or !RIP_ROLE!.img] 1>&2
    exit /b 1
)
call :assert_no_symlink_rel_walk MANIFEST_DIR RIP_KIT "image !RIP_ROLE!" || exit /b 1
set "RIP_WIN=!RIP_KIT:/=\!"
call :join_path MANIFEST_DIR "!RIP_WIN!" RIP_CAND
call :path_present_or_link RIP_CAND
if not "!ERRORLEVEL!"=="0" (
    echo [FATAL] Could not find !RIP_ROLE! image at "!RIP_CAND!" [use --images-dir DIR to specify custom folder] 1>&2
    exit /b 1
)
call :assert_no_symlink_chain RIP_CAND "image !RIP_ROLE!" || exit /b 1
set "!RIP_OUT!=!RIP_CAND!"
exit /b 0

:verify_image_file
set "VIF_ROLE=%~1"
set "VIF_PATH=!%~2!"
set "VIF_EXP_SZ=!MAN_SZ_%~1!"
set "VIF_EXP_SHA=!MAN_SHA_%~1!"
call :assert_no_symlink_chain VIF_PATH "image !VIF_ROLE!" || exit /b 1
if not exist "!VIF_PATH!" (
    echo [FATAL] Missing image file [!VIF_ROLE!]: "!VIF_PATH!" 1>&2
    exit /b 1
)
if exist "!VIF_PATH!\" (
    echo [FATAL] Security block: image path is a directory [!VIF_ROLE!]: "!VIF_PATH!" 1>&2
    exit /b 1
)
for %%I in ("!VIF_PATH!") do (
    set "VIF_GOT_SZ=%%~zI"
    set "VIF_ATTR=%%~aI"
)
if /I "!VIF_ATTR:~8,1!"=="l" (
    echo [FATAL] Security block: refusing symlink image [!VIF_ROLE!]: "!VIF_PATH!" 1>&2
    exit /b 1
)
if not "!VIF_GOT_SZ!"=="!VIF_EXP_SZ!" (
    echo [FATAL] Image byte size mismatch [!VIF_ROLE!]: expected=!VIF_EXP_SZ!, got=!VIF_GOT_SZ! 1>&2
    exit /b 1
)
set "VIF_GOT_SHA="
set "VIF_HITS=0"
set "VIF_CERR=0"
for /f "usebackq delims=" %%H in (`^"certutil -hashfile "!VIF_PATH!" SHA256 2^>nul ^|^| echo __CERTUTIL_ERR__^"`) do (
    set "HLINE=%%H"
    if "!HLINE!"=="__CERTUTIL_ERR__" (
        set "VIF_CERR=1"
    ) else (
        set "SKIP_HL=0"
        if not "!HLINE::=!"=="!HLINE!" set "SKIP_HL=1"
        if not "!HLINE:\=!"=="!HLINE!" set "SKIP_HL=1"
        if not "!HLINE:/=!"=="!HLINE!" set "SKIP_HL=1"
        if "!SKIP_HL!"=="0" (
            set "CAND=!HLINE: =!"
            if not "!CAND:~63,1!"=="" if "!CAND:~64,1!"=="" (
                set "BAD_HEX="
                if not "!CAND:;=!"=="!CAND!" set "BAD_HEX=1"
                for /f "delims=0123456789abcdefABCDEF" %%X in ("!CAND!") do set "BAD_HEX=1"
                if not defined BAD_HEX (
                    set "VIF_GOT_SHA=!CAND!"
                    set /a VIF_HITS+=1
                )
            )
        )
    )
)
if not "!VIF_CERR!"=="0" (
    echo [FATAL] certutil SHA256 execution failed for [!VIF_ROLE!]: "!VIF_PATH!" 1>&2
    exit /b 1
)
if not "!VIF_HITS!"=="1" (
    echo [FATAL] certutil SHA256 returned unexpected hash line count [!VIF_HITS!] for [!VIF_ROLE!] 1>&2
    exit /b 1
)
if /I not "!VIF_GOT_SHA!"=="!VIF_EXP_SHA!" (
    echo [FATAL] Image SHA-256 mismatch [!VIF_ROLE!]: expected=!VIF_EXP_SHA!, got=!VIF_GOT_SHA! 1>&2
    exit /b 1
)
echo [VERIFY OK] !VIF_ROLE! [!VIF_GOT_SZ! B, sha256=!VIF_GOT_SHA:~0,16!...]
exit /b 0

:assert_safe_flash_partition
set "ASP_PART=%~1"
set "ASP_OK=0"
for %%P in (super boot_a boot_b vendor_boot_a vendor_boot_b init_boot_a init_boot_b recovery_a recovery_b) do (
    if "!ASP_PART!"=="%%P" set "ASP_OK=1"
)
if not "!ASP_OK!"=="1" (
    echo [FATAL] Security block: refusing write to non-whitelisted partition "!ASP_PART!" 1>&2
    exit /b 1
)
exit /b 0

:assert_safe_erase_partition
set "ASE_PART=%~1"
if not "!ASE_PART!"=="userdata" (
    echo [FATAL] Security block: erase is restricted to userdata only, refusing "!ASE_PART!" 1>&2
    exit /b 1
)
exit /b 0

:fb_flash_guarded
set "FFG_PART=%~1"
set "FFG_PATH=!%~2!"
call :assert_safe_flash_partition "!FFG_PART!" || exit /b 1
"!FASTBOOT_BIN!" !SERIAL_ARGS! flash "!FFG_PART!" "!FFG_PATH!" || exit /b 1
exit /b 0

:fb_erase_guarded
set "FEG_PART=%~1"
call :assert_safe_erase_partition "!FEG_PART!" || exit /b 1
"!FASTBOOT_BIN!" !SERIAL_ARGS! erase "!FEG_PART!" || exit /b 1
exit /b 0

:count_fastboot_devices
set "CFD_OUT=%~1"
set "CFD_HITS=0"
set "CFD_ERR=0"
for /f "usebackq delims=" %%L in (`^""!FASTBOOT_BIN!" devices 2^>^&1 ^|^| echo __FB_DEV_ERR__^"`) do (
    set "CFD_LN=%%L"
    if "!CFD_LN!"=="__FB_DEV_ERR__" (
        set "CFD_ERR=1"
    ) else (
        set "CFD_DEV="
        set "CFD_ST="
        for /f "tokens=1,2" %%A in ("!CFD_LN!") do (
            set "CFD_DEV=%%A"
            set "CFD_ST=%%B"
        )
        if /I "!CFD_ST!"=="fastboot" (
            if defined SERIAL (
                if "!CFD_DEV!"=="!SERIAL!" set /a CFD_HITS+=1
            ) else (
                set /a CFD_HITS+=1
            )
        )
    )
)
if not "!CFD_ERR!"=="0" exit /b 1
set "!CFD_OUT!=!CFD_HITS!"
exit /b 0

:assert_single_fastboot_device
set "PRE_HITS=0"
call :count_fastboot_devices PRE_HITS
if not "!ERRORLEVEL!"=="0" (
    echo [FATAL] fastboot devices failed; verify fastboot executable and USB drivers 1>&2
    exit /b 1
)
if "!PRE_HITS!"=="0" (
    if defined SERIAL (
        echo [FATAL] Target Fastboot device "!SERIAL!" not detected; check USB cable and Fastboot mode. 1>&2
    ) else (
        echo [FATAL] No Fastboot device detected. Power off phone, hold Volume-Down + Power, check USB cable and driver. 1>&2
    )
    exit /b 1
)
if !PRE_HITS! GTR 1 (
    echo [FATAL] Multiple Fastboot devices detected [!PRE_HITS!]; pass -s SERIAL to target one device. 1>&2
    exit /b 1
)
exit /b 0

:getvar_value
set "GVAR_KEY=%~1"
set "GVAR_OUT=%~2"
set "GVAR_VAL="
set "GVAR_FAIL=0"
set "GVAR_HITS=0"
for /f "usebackq delims=" %%L in (`^""!FASTBOOT_BIN!" !SERIAL_ARGS! getvar !GVAR_KEY! 2^>^&1 ^|^| echo __FB_CMD_ERR__^"`) do (
    set "RAW_L=%%L"
    if "!RAW_L!"=="__FB_CMD_ERR__" (
        set "GVAR_FAIL=1"
    ) else if defined RAW_L (
        if /I not "!RAW_L:FAILED (=!"=="!RAW_L!" set "GVAR_FAIL=1"
        if /I "!RAW_L:~0,13!"=="(bootloader) " set "RAW_L=!RAW_L:~13!"
        if not "!RAW_L::=!"=="!RAW_L!" (
            for /f "tokens=1,* delims=:" %%A in ("!RAW_L!") do (
                set "KPART=%%A"
                set "VPART=%%B"
                for /f "tokens=*" %%K in ("!KPART!") do set "KPART=%%K"
                call :trim_trailing_spaces KPART
                if /I "!KPART!"=="!GVAR_KEY!" (
                    set "GVAR_VAL="
                    for /f "tokens=*" %%C in ("!VPART!") do set "GVAR_VAL=%%C"
                    call :trim_trailing_spaces GVAR_VAL
                    set /a GVAR_HITS+=1
                )
            )
        )
    )
)
if not "!GVAR_FAIL!"=="0" (
    echo [FATAL] fastboot getvar !GVAR_KEY! returned error or FAILED status 1>&2
    exit /b 1
)
if not "!GVAR_HITS!"=="1" (
    echo [FATAL] fastboot getvar !GVAR_KEY! unexpected match count [hits=!GVAR_HITS!] or device missing 1>&2
    exit /b 1
)
if "!GVAR_VAL!"=="" (
    echo [FATAL] fastboot getvar !GVAR_KEY! returned empty value 1>&2
    exit /b 1
)
set "!GVAR_OUT!=!GVAR_VAL!"
exit /b 0

:verify_bootloader_sentinels
set "VBS_PHASE=%~1"
call :getvar_value product PROD1 || exit /b 1
call :getvar_value product PROD2 || exit /b 1
echo   [SENTINEL:!VBS_PHASE!] product #1   = "!PROD1!", product #2 = "!PROD2!"
if not "!PROD1!"=="dijun" (
    echo [FATAL] !VBS_PHASE! dual sentinel #1 mismatch: expected dijun, got "!PROD1!" 1>&2
    exit /b 1
)
if not "!PROD2!"=="dijun" (
    echo [FATAL] !VBS_PHASE! dual sentinel #2 mismatch: expected dijun, got "!PROD2!" 1>&2
    exit /b 1
)
call :getvar_value unlocked UNLOCKED || exit /b 1
echo   [SENTINEL:!VBS_PHASE!] unlocked     = "!UNLOCKED!"
if /I not "!UNLOCKED!"=="yes" (
    echo [FATAL] !VBS_PHASE! lock check failed: Bootloader is not unlocked [unlocked="!UNLOCKED!"] 1>&2
    exit /b 1
)
call :getvar_value is-userspace IS_USERSPACE || exit /b 1
echo   [SENTINEL:!VBS_PHASE!] is-userspace = "!IS_USERSPACE!"
if /I not "!IS_USERSPACE!"=="no" (
    echo [FATAL] !VBS_PHASE! mode check failed: Bootloader mode required [is-userspace=no], got "!IS_USERSPACE!" 1>&2
    exit /b 1
)
exit /b 0

:wait_for_bootloader_reconnect
echo   [SYNC] Waiting for device to reconnect in Bootloader [settle=!REBOOT_SETTLE_SEC!s, timeout=!REBOOT_WAIT_TIMEOUT_SEC!s, poll=!REBOOT_POLL_INTERVAL_SEC!s] ...
call :sleep_seconds !REBOOT_SETTLE_SEC!
set "WBR_REM=!REBOOT_WAIT_TIMEOUT_SEC!"
set "WBR_TRY=0"
:wbr_loop
set /a WBR_TRY+=1
set "WBR_HITS=0"
call :count_fastboot_devices WBR_HITS
if "!ERRORLEVEL!"=="0" (
    if "!WBR_HITS!"=="1" (
        echo   [SYNC] Device reconnected in Bootloader [attempt=!WBR_TRY!].
        exit /b 0
    )
    if !WBR_HITS! GTR 1 (
        echo [FATAL] Multiple Fastboot devices detected [!WBR_HITS!]; pass -s SERIAL to target one device. 1>&2
        exit /b 1
    )
)
if !REBOOT_POLL_INTERVAL_SEC! GTR 0 (
    if !WBR_REM! LEQ 0 (
        echo [FATAL] Timed out waiting for device to return to Bootloader after reboot-bootloader. 1>&2
        exit /b 1
    )
    set "WBR_STEP=!REBOOT_POLL_INTERVAL_SEC!"
    if !WBR_STEP! GTR !WBR_REM! set "WBR_STEP=!WBR_REM!"
    call :sleep_seconds !WBR_STEP!
    set /a WBR_REM-=WBR_STEP
    goto wbr_loop
) else (
    if !WBR_TRY! GEQ !REBOOT_WAIT_TIMEOUT_SEC! (
        echo [FATAL] Timed out waiting for device to return to Bootloader after reboot-bootloader. 1>&2
        exit /b 1
    )
    goto wbr_loop
)

:validate_serial
set SER_NOQ=!SERIAL:"=!
if not "!SER_NOQ!"=="!SERIAL!" (
    echo [FATAL] Invalid serial number [quotes forbidden] 1>&2
    exit /b 1
)
set "SER_FIRST=!SERIAL:~0,1!"
set "BAD_FIRST="
for /f "delims=ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789" %%X in ("!SER_FIRST!") do set "BAD_FIRST=1"
if defined BAD_FIRST (
    echo [FATAL] Invalid serial number "!SERIAL!" [must start with alphanumeric character] 1>&2
    exit /b 1
)
if not "!SERIAL:~64,1!"=="" (
    echo [FATAL] Serial number exceeds 64-character limit 1>&2
    exit /b 1
)
if not "!SERIAL!"=="!SERIAL: =!" (
    echo [FATAL] Invalid serial number "!SERIAL!" [spaces forbidden] 1>&2
    exit /b 1
)
if not "!SERIAL!"=="!SERIAL:;=!" (
    echo [FATAL] Invalid serial number "!SERIAL!" [semicolon forbidden] 1>&2
    exit /b 1
)
set "BAD_SER="
for /f "delims=ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:-" %%X in ("!SERIAL!") do set "BAD_SER=1"
if defined BAD_SER (
    echo [FATAL] Invalid character in serial number "!SERIAL!" 1>&2
    exit /b 1
)
exit /b 0

:trim_trailing_slash
set "TTSL_VAR=%~1"
set "TTSL_VAL=!%~1!"
if not defined TTSL_VAL exit /b 0
set "TTSL_VAL=!TTSL_VAL:/=\!"
:ttsl_loop
if not defined TTSL_VAL exit /b 0
if "!TTSL_VAL:~-1!"=="\" (
    if "!TTSL_VAL:~1,1!"==":" (
        if not "!TTSL_VAL:~3,1!"=="" (
            set "TTSL_VAL=!TTSL_VAL:~0,-1!"
            goto ttsl_loop
        )
    ) else if not "!TTSL_VAL!"=="\" (
        set "TTSL_VAL=!TTSL_VAL:~0,-1!"
        goto ttsl_loop
    )
)
set "!TTSL_VAR!=!TTSL_VAL!"
exit /b 0

:trim_trailing_spaces
set "TTS_VAR=%~1"
set "TTS_VAL=!%~1!"
:tts_loop
if not defined TTS_VAL (
    set "!TTS_VAR!="
    exit /b 0
)
if "!TTS_VAL:~-1!"==" " (
    set "TTS_VAL=!TTS_VAL:~0,-1!"
    goto tts_loop
)
if "!TTS_VAL:~-1!"=="	" (
    set "TTS_VAL=!TTS_VAL:~0,-1!"
    goto tts_loop
)
set "!TTS_VAR!=!TTS_VAL!"
exit /b 0

:assert_nonneg_int
set "ANI_NAME=%~1"
set "ANI_VAL=!%~1!"
if not defined ANI_VAL (
    echo [FATAL] Invalid !ANI_NAME!: empty value 1>&2
    exit /b 1
)
set ANI_NOQ=!ANI_VAL:"=!
if not "!ANI_NOQ!"=="!ANI_VAL!" (
    echo [FATAL] Invalid !ANI_NAME!: quotes forbidden 1>&2
    exit /b 1
)
if not "!ANI_VAL:~5,1!"=="" (
    echo [FATAL] Invalid !ANI_NAME! "!ANI_VAL!" [exceeds 5-digit safety cap] 1>&2
    exit /b 1
)
if not "!ANI_VAL:;=!"=="!ANI_VAL!" (
    echo [FATAL] Invalid !ANI_NAME!: semicolon forbidden 1>&2
    exit /b 1
)
set "ANI_BAD="
for /f "delims=0123456789" %%X in ("!ANI_VAL!") do set "ANI_BAD=1"
if defined ANI_BAD (
    echo [FATAL] Invalid !ANI_NAME! "!ANI_VAL!" [must be non-negative integer] 1>&2
    exit /b 1
)
if "!ANI_VAL:~0,1!"=="0" if not "!ANI_VAL:~1,1!"=="" (
    echo [FATAL] Invalid !ANI_NAME! "!ANI_VAL!" [leading zero forbidden] 1>&2
    exit /b 1
)
exit /b 0

:assert_pos_int
set "API_NAME=%~1"
call :assert_nonneg_int "!API_NAME!" || exit /b 1
set "API_VAL=!%~1!"
if "!API_VAL:~0,1!"=="0" (
    echo [FATAL] Invalid !API_NAME! "!API_VAL!" [must be positive integer without leading zero] 1>&2
    exit /b 1
)
exit /b 0

:sleep_seconds
set "SS_SEC=%~1"
if !SS_SEC! GTR 0 (
    set /a SS_COUNT=SS_SEC+1
    ping -n !SS_COUNT! 127.0.0.1 >nul 2>&1
)
exit /b 0

:check_manifest_no_bang
setlocal DisableDelayedExpansion
findstr /c:"!" "%MANIFEST_FILE%" >nul 2>&1
if "%ERRORLEVEL%"=="0" (
    endlocal
    exit /b 2
)
if not "%ERRORLEVEL%"=="1" (
    endlocal
    exit /b 3
)
endlocal
exit /b 0

:finish
echo.
if "%RC%"=="0" (
    echo [DONE] Script finished cleanly [exit code 0].
) else (
    echo [FAILED] Script aborted [exit code %RC%]. Review the error output above.
)
if not "%NO_PAUSE%"=="1" pause
exit /b %RC%
