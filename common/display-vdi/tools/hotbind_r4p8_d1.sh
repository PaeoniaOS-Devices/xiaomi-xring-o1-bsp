#!/system/bin/sh
# SPDX-License-Identifier: Apache-2.0
# D1-R4 offline only. Single operator. Refuse pre-existing overlays, stale holds, and corrupted journals.
set -u
umask 077
root= table= action=
stage=$(dirname "$0") || exit 2
while [ "$#" -gt 0 ]; do
    case "$1" in
        --mount|--unmount|--status) [ -z "$action" ] || exit 2; action=$1 ;;
        --root-prefix) root=$2; [ -n "$root" ] && [ "$root" != / ] || exit 2; shift ;;
        --mounts-file) table=$2; shift ;;
        --stage-dir) stage=$2; shift ;;
        *) exit 2 ;;
    esac
    shift
done
[ -n "$action" ] || exit 2
proc=$root/proc
if [ -n "$root" ]; then
    [ "$root" = "$PWD" ] && [ "$PATH" = "$root/bin" ] || exit 60
    [ -d "$root" ] && [ -f "$root/.d1-fixture" ] || exit 2
    [ "${table:-$proc/mounts}" = "$proc/mounts" ] || exit 2
    [ "$(command -v mount)" = "$root/bin/mount" ] || exit 2
    [ "$(command -v umount)" = "$root/bin/umount" ] || exit 2
    [ "$(command -v service_control)" = "$root/bin/service_control" ] || exit 2
    [ "$(command -v pidof)" = "$root/bin/pidof" ] || exit 2
elif [ -n "$table" ]; then exit 2
fi
table=$proc/mounts
data=$root/data/vendor/dijun
conf=$data/aod_gesture.conf
tx=$data/.r4p8_d1_hotbind_bak
v=libdisplay_composer_vdi_impl.z.so
a=dijun_smart_aod_daemon
vt=$root/vendor/lib64/$v
at=$root/vendor/bin/$a
vh=0be6e594fa6c7cfc6bc9e24039ebb2f149f29053df351248be716bb29d7c465b
ah=89b28319a987d38718f15bc318fea71cf0537faa930fea6cd1c4816b67aafc26
mh=1b4c130bbcd31f2677c717d5fa59d98f8996a6cdc710e7260f054809514cd184
CR=$(printf '\r')
regular() { [ -f "$1" ] && [ ! -L "$1" ]; }
digest() {
    sum=$(sha256sum "$1") || return 42
    [ "${#sum}" -ge 64 ] || return 42
    printf '%s' "${sum%% *}"
}
matches() { got=$(digest "$1") && [ "$got" = "$2" ]; }
identity() { stat -Lc '%d:%i' "$1"; }
nlinks() { stat -Lc '%h' "$1"; }
same() {
    left=$(identity "$1") && right=$(identity "$2") && [ "$left" = "$right" ]
}
flush_paths() {
    if command -v fsync >/dev/null 2>&1; then
        fsync "$@" || return 1
    elif command -v sync >/dev/null 2>&1; then
        sync "$@" || return 1
    fi
}
hex64() {
    case "$1" in
        *[!0-9a-f]*) return 1 ;;
        *) [ "${#1}" -eq 64 ] ;;
    esac
}
exact_line() {
    local p=$1 first= extra= sz
    regular "$p" || return 1
    sz=$(stat -Lc '%s' "$p") || return 1
    {
        IFS= read -r first || [ -n "$first" ] || return 1
        if IFS= read -r extra || [ -n "$extra" ]; then return 1; fi
    } < "$p"
    case "$first" in *"$CR"*) return 1 ;; esac
    [ "$sz" = "${#first}" ] || [ "$sz" = "$((${#first} + 1))" ] || return 1
    printf '%s' "$first"
}
exact_value() {
    local got
    got=$(exact_line "$1") && [ "$got" = "$2" ]
}
# An unreadable, empty or stacked table cannot authorize any unmount.
count() {
    n=0 seen=0 srcmount=
    rows=$(cat "$table") || return 12
    while read -r src dst fs opts rest; do
        [ -n "$opts" ] || return 12
        seen=1
        if [ "$dst" = "$1" ]; then srcmount=$src; n=$((n+1)); fi
    done <<ROWS
$rows
ROWS
    [ "$seen" = 1 ] && [ "$n" -le 1 ]
}
clear_target() { count "$1" && [ "$n" = 0 ]; }
owned() {
    regular "$tx/$2" && same "$1" "$tx/$2" && matches "$1" "$3"
}
stage_file() {
    regular "$1" && regular "$3" && [ ! -L "$2" ] && [ ! -e "$2" ] || return 10
    (set -C; cat "$1" > "$2") || return 43
    cmp -s "$1" "$2" || return 43
    owner=$(stat -c '%u:%g' "$3") && mode=$(stat -c '%a' "$3") || return 41
    chown "$owner" "$2" && chmod "$mode" "$2" || return 41
    label=$(ls -Z "$3") || return 41
    case "$label" in u:object_r:*) chcon "${label%% *}" "$2" || return 41 ;; *) return 41 ;; esac
    reference=$(attrs "$3") && [ "$(attrs "$2")" = "$reference" ] || return 41
    [ "$(nlinks "$2")" = 1 ] || return 41
    flush_paths "$2" || return 43
}
orig_identity_ok() {
    local cid oid
    regular "$tx/original" && [ "$(nlinks "$tx/original")" = 1 ] &&
        [ "$(attrs "$tx/original")" = "$ca" ] && matches "$tx/original" "$old" || return 1
    oid=$(identity "$tx/original") || return 1
    if [ -e "$conf" ]; then
        cid=$(identity "$conf") || return 1
        [ "$oid" != "$cid" ] || return 1
    fi
    [ -z "${oi:-}" ] || [ "$oi" = none ] || [ "$oid" = "$oi" ]
}
replace_conf() {
    local tmp=$tx/swap.$$
    err=0
    stage_file "$1" "$tmp" "$tx/original" || err=$?
    if [ "$err" != 0 ]; then
        rm -f "$tmp" 2>/dev/null || :
        return "$err"
    fi
    if [ -n "${oi:-}" ] && [ "$oi" != none ] && ! orig_identity_ok; then
        rm -f "$tmp" 2>/dev/null || :
        return 55
    fi
    if ! (policy && config "$2"); then
        rm -f "$tmp" 2>/dev/null || :
        return 45
    fi
    if ! mv -f "$tmp" "$conf"; then
        rm -f "$tmp" 2>/dev/null || :
        return 46
    fi
    if ! (flush_paths "$conf" "$data" && [ ! -e "$tmp" ] && regular "$conf" && matches "$conf" "$3"); then
        rm -f "$tmp" 2>/dev/null || :
        return 47
    fi
}
migrate() {
    [ ! -L "$tx" ] || return 33
    [ "$old" != absent ] || return 0
    stage_file "$conf" "$tx/original" "$conf" || return $?
    matches "$tx/original" "$old" || return 45
    oi=$(identity "$tx/original") || return 41
    orig_identity_ok || return 55
    stage_file "$tx/original" "$tx/aod_gesture.conf" "$conf" || return $?
    if [ -e "$data/smart_aod.conf" ]; then
        stage_file "$data/smart_aod.conf" "$tx/smart_aod.conf" "$data/smart_aod.conf" || return $?
    fi
    regular "$stage/dijun_aod_conf_migrate.sh" || return 10
    sh "$stage/dijun_aod_conf_migrate.sh" --vendor-dir "$tx" || return $?
    new=$(digest "$tx/aod_gesture.conf") || return 42
    [ "$new" != "$old" ] || return 0
    change=replacing
    record replacing 0 || return $?
    if replace_conf "$tx/aod_gesture.conf" "$old" "$new"; then
        if ! orig_identity_ok; then
            change=changed_unrecoverable
            record changed_unrecoverable 55 || return $?
            return 55
        fi
        change=changed
        record changed 0 || return $?
    else
        err=$?
        if config "$old"; then
            change=none
            record unchanged 0 || return $?
        fi
        return "$err"
    fi
}
# R4: no device adapter. Policy stubs require exact whole-file values and same-generation IDs.
[ -n "$root" ] || exit 60
c=composer_host
pol_ids=
policy() {
    local m_id u_id c_id
    exact_value "$root/mode" "0" &&
    exact_value "$data/unattended_mode" "0" &&
    exact_value "$root/capabilities" "control both enabled deps-ready private stable" &&
    [ "$(identity "$proc/self/ns/mnt")" = "$ns" ] &&
    [ "$(identity "$proc/1/ns/mnt")" = "$ns" ] || return 1
    if [ -n "$pol_ids" ]; then
        m_id=$(identity "$root/mode") &&
        u_id=$(identity "$data/unattended_mode") &&
        c_id=$(identity "$root/capabilities") &&
        [ "$m_id|$u_id|$c_id" = "$pol_ids" ] || return 1
    fi
}
attrs() {
    local attr label
    attr=$(stat -Lc '%a:%u:%g' "$1") && label=$(ls -Z "$1") || return 1
    case "$label" in u:object_r:*:s0*) printf '%s:%s' "$attr" "${label%% *}" ;; *) return 1 ;; esac
}
config() {
    [ ! -L "$conf" ] || return 1
    if [ ! -e "$conf" ]; then [ "$1" = absent ]; return; fi
    regular "$conf" && [ "$(attrs "$conf")" = "$ca" ] && matches "$conf" "$1"
}
# Compare the two views. No adoption of an unjournalled mount on recovery.
observe() {
    local id parent dev src dst opts more seen=0
    count "$1" || return 1
    observed=0
    while read -r id parent dev src dst opts more; do
        case "$id" in ''|0|*[!0-9]*) return 1 ;; esac
        case "$more" in *shared:*|*master:*|*propagate_from:*) return 1 ;; esac
        [ "$dst" != / ] || seen=1
        if [ "$dst" = "$1" ]; then
            [ "$observed" = 0 ] && [ "$src" = "$tx/$2" ] || return 1
            observed=$id
        fi
    done < "$proc/self/mountinfo" || return 1
    [ "$seen" = 1 ] || return 1
    if [ "$n" = 0 ]; then [ "$observed" = 0 ]; else
        [ "$observed" != 0 ] && [ "$srcmount" = fixture ]
    fi
}
stamp() {
    local s
    IFS= read -r s < "$proc/$1/stat" && [ "${s%% *}" = "$1" ] || return 1
    set -- ${s##*) }
    [ "$#" -ge 20 ] || return 1
    case "$1" in S|R) ;; *) return 1 ;; esac
    case "${20}" in ''|*[!0-9]*) return 1 ;; esac
    [ "${20}" -gt 0 ] && printf '%s' "${20}"
}
sample() {
    local pid tick pd img range perm off dev ino path found=0 live=0 key state rest
    pid=$(pidof "$1") || return 1
    case "$pid" in ''|0|1|*[!0-9]*) return 1 ;; esac
    pd=$proc/$pid
    tick=$(stamp "$pid") && [ "$(identity "$pd/ns/mnt")" = "$ns" ] || return 1
    while read -r key state rest; do
        if [ "$key" = State: ]; then case "$state" in R|S) live=1 ;; esac; fi
    done < "$pd/status" || return 1
    [ "$live" = 1 ] || return 1
    if [ "$1" = "$c" ]; then
        [ "$(identity "$pd/exe")" = "$ci" ] && matches "$pd/exe" "$ch" || return 1
        while read -r range perm off dev ino path; do
            case "$path" in */"$v"|*/"$v (deleted)")
                [ "$path" = "$vt" ] || return 1
                case "$perm" in *x*) ;; *) continue ;; esac
                img=$pd/map_files/$range
                [ "$(identity "$img")" = "$2" ] && matches "$img" "$3" || return 1
                found=1 ;;
            esac
        done < "$pd/maps" || return 1
        [ "$found" = 1 ] || return 1
    else
        [ "$(identity "$pd/exe")" = "$2" ] && matches "$pd/exe" "$3" || return 1
    fi
    [ "$(stamp "$pid")" = "$tick" ] && [ "$(pidof "$1")" = "$pid" ] &&
        [ "$(identity "$pd/ns/mnt")" = "$ns" ] || return 1
    gen=$pid:$tick
}
stable() {
    local first
    policy && sample "$@" || return 1
    first=$gen
    policy && sample "$@" && [ "$gen" = "$first" ]
}
# Each snapshot references the previous digest. Journal write failure halts side effects immediately.
record() {
    local tmp=$tx/tmp.$$ row sum
    if [ "$2" != 0 ]; then echo "stage=$1 error=$2" >&2; fi
    seq=$((seq+1))
    if [ -e "$tx/r.$seq" ] || [ -L "$tx/r.$seq" ]; then
        jerr=44
        echo "stage=journal error=44" >&2
        return 44
    fi
    row="R4 $seq $seal $phase $vm $am $change $new $oi $cs $cg $as $ag $app $rec $1 $2"
    if ! ( (set -C; printf '%s\n' "$row" > "$tmp") && flush_paths "$tmp" &&
          mv "$tmp" "$tx/r.$seq" && flush_paths "$tx/r.$seq" "$tx" &&
          [ "$(exact_line "$tx/r.$seq")" = "$row" ] ); then
        jerr=44
        echo "stage=journal error=44" >&2
        return 44
    fi
    if ! sum=$(digest "$tx/r.$seq"); then
        jerr=44
        echo "stage=journal error=44" >&2
        return 44
    fi
    if ! ( (set -C; printf '%s %s\n' "$seq" "$sum" > "$tmp") && flush_paths "$tmp" &&
          mv -f "$tmp" "$tx/head" && flush_paths "$tx/head" "$tx" &&
          [ "$(exact_line "$tx/head")" = "$seq $sum" ] ); then
        jerr=44
        echo "stage=journal error=44" >&2
        return 44
    fi
    seal=$sum
}
harvest_row() {
    local f=$1 rtag rseq rprev rphase rvm ram rchg rnew roi rcs rcg ras rag rapp rrec ract rcode rest
    regular "$f" || return 0
    if read -r rtag rseq rprev rphase rvm ram rchg rnew roi rcs rcg ras rag rapp rrec ract rcode rest < "$f"; then
        [ "$rtag" = R4 ] || return 0
        case "$rapp" in ''|*[!0-9]*) ;; *) if [ "$app" = 0 ] && [ "$rapp" != 0 ]; then app=$rapp; fi ;; esac
        case "$rrec" in ''|*[!0-9]*) ;; *) if [ "$rec" = 0 ] && [ "$rrec" != 0 ]; then rec=$rrec; fi ;; esac
        case "$rcode" in
            ''|0|*[!0-9]*) ;;
            *)
                case "$ract" in
                    apply) if [ "$app" = 0 ]; then app=$rcode; fi ;;
                    undo-a|undo-v|composer|aod|snapshot|conflict|conflict_unrecoverable|config|final|dependency)
                        if [ "$rec" = 0 ]; then rec=$rcode; fi ;;
                esac ;;
        esac
    fi
}
harvest_unrecorded_errors() {
    local hf h_app h_rec h_res h_jerr h_rest f
    for hf in "$data"/.r4p8_d1_hold.*; do
        [ -f "$hf" ] && [ ! -L "$hf" ] || continue
        if read -r h_app h_rec h_res h_jerr h_rest < "$hf"; then
            case "$h_app" in ''|*[!0-9]*) ;; *) if [ "$app" = 0 ] && [ "$h_app" != 0 ]; then app=$h_app; fi ;; esac
            case "$h_rec" in ''|*[!0-9]*) ;; *) if [ "$rec" = 0 ] && [ "$h_rec" != 0 ]; then rec=$h_rec; fi ;; esac
            case "$h_jerr" in ''|*[!0-9]*) ;; *) if [ "$h_jerr" != 0 ]; then jerr=$h_jerr; fi ;; esac
        fi
    done
    for f in "$tx"/r.* "$tx"/tmp.*; do
        [ -f "$f" ] && [ ! -L "$f" ] || continue
        harvest_row "$f"
    done
}
has_pending_journal_hold() {
    local hf h_app h_rec h_res h_jerr h_rest
    for hf in "$data"/.r4p8_d1_hold.*; do
        [ -f "$hf" ] && [ ! -L "$hf" ] || continue
        if read -r h_app h_rec h_res h_jerr h_rest < "$hf"; then
            case "$h_jerr" in
                ''|0|*[!0-9]*) ;;
                *) return 0 ;;
            esac
        fi
    done
    return 1
}
tx_entries_clean() {
    local f bn num max=$1
    for f in "$tx"/* "$tx"/.*; do
        bn=${f##*/}
        case "$bn" in
            .|..|'*'|'.*') [ -e "$f" ] || [ -L "$f" ] || continue ;;
        esac
        case "$bn" in
            .|..) continue ;;
            base|change|services|head|original|aod_gesture.conf|smart_aod.conf|"$v"|"$a")
                [ ! -L "$f" ] && [ -f "$f" ] || return 1 ;;
            r.*)
                [ ! -L "$f" ] && [ -f "$f" ] || return 1
                num=${bn#r.}
                case "$num" in ''|0|*[!0-9]*) jerr=44; return 1 ;; esac
                if [ "$num" -gt "$max" ]; then jerr=44; return 1; fi ;;
            tmp.*|swap.*)
                jerr=44
                return 1 ;;
            *)
                return 1 ;;
        esac
    done
}
load() {
    local ix=0 tag prev action_col code max end base_line head_line row_line rest
    if has_pending_journal_hold; then
        jerr=44
        harvest_unrecorded_errors
        return 50
    fi
    if ! ([ -d "$tx" ] && [ ! -L "$tx" ] && [ "$(stat -c %a "$tx")" = 700 ]); then
        harvest_unrecorded_errors
        return 50
    fi
    for item in base change services head; do
        if ! regular "$tx/$item"; then
            harvest_unrecorded_errors
            return 50
        fi
    done
    if ! base_line=$(exact_line "$tx/base"); then
        harvest_unrecorded_errors
        return 50
    fi
    set -f; set -- $base_line; set +f
    if [ "$#" != 13 ] || [ "$1" != R4 ]; then
        harvest_unrecorded_errors
        return 50
    fi
    tag=$1 ns=$2 pol_ids=$3 ci=$4 ch=$5 vi=$6 bv=$7 pre_v=$8 ai=$9
    shift 9
    ba=$1 pre_a=$2 old=$3 ca=$4
    if ! seal=$(digest "$tx/base") || ! matches "$tx/change" "$seal" || ! matches "$tx/services" "$seal"; then
        harvest_unrecorded_errors
        return 50
    fi
    if ! head_line=$(exact_line "$tx/head"); then
        harvest_unrecorded_errors
        return 50
    fi
    set -f; set -- $head_line; set +f
    if [ "$#" != 2 ]; then
        harvest_unrecorded_errors
        return 50
    fi
    max=$1 end=$2
    case "$max" in ''|0|*[!0-9]*) harvest_unrecorded_errors; return 50 ;; esac
    if ! tx_entries_clean "$max"; then
        harvest_unrecorded_errors
        return 50
    fi
    while [ "$ix" -lt "$max" ]; do
        ix=$((ix+1))
        if ! regular "$tx/r.$ix" || ! row_line=$(exact_line "$tx/r.$ix"); then
            harvest_unrecorded_errors
            return 50
        fi
        set -f; set -- $row_line; set +f
        if [ "$#" != 17 ] || [ "$1 $2 $3" != "R4 $ix $seal" ]; then
            harvest_unrecorded_errors
            return 50
        fi
        tag=$1 seq=$2 prev=$3 phase=$4 vm=$5 am=$6 change=$7 new=$8 oi=$9
        shift 9
        cs=$1 cg=$2 as=$3 ag=$4 app=$5 rec=$6 action_col=$7 code=$8
        seal=$(digest "$tx/r.$ix") || { harvest_unrecorded_errors; return 50; }
    done
    if [ "$end" != "$seal" ] || [ -e "$tx/r.$((ix+1))" ] || [ -L "$tx/r.$((ix+1))" ]; then
        jerr=44
        harvest_unrecorded_errors
        return 50
    fi
    case "$phase" in applying|active|recovering|verified) ;; *) return 50 ;; esac
    if [ "$phase" = active ]; then
        [ "$cs:$as" = new:new ] && [ "$vm" != 0 ] && [ "$am" != 0 ] || return 50
    fi
    policy || return 60
    case "$cs:$as" in *:new|*:old|*:restored|*:stopping|*:starting|*:stopped) ;; *) return 50 ;; esac
    if [ "$phase" = active ]; then
        if [ "$new" = "$old" ]; then [ "$change" = none ] || return 50
        else [ "$change" = changed ] || return 50; fi
    fi
}
bind_file() {
    local rc=0
    policy && clear_target "$1" || return 13
    case "$2" in vm) vm=pending ;; am) am=pending ;; *) return 50 ;; esac
    record "$2-intent" 0 || return $?
    mount -o bind "$tx/$3" "$1" || rc=15
    observe "$1" "$3" || return 16
    if [ "$observed" != 0 ]; then owned "$1" "$3" "$4" || return 16; else rc=15; fi
    case "$2" in vm) vm=$observed ;; am) am=$observed ;; esac
    record "$2-result" 0 || return $?
    return "$rc"
}
slot() {
    observe "$1" "$2" && [ "$observed" = "$3" ] || return 52
    if [ "$3" = 0 ]; then
        regular "$1" && [ "$(identity "$1")" = "$4" ] && matches "$1" "$5" &&
            [ "$(attrs "$1")" = "$7" ] || return 54
    else
        owned "$1" "$2" "$6" && [ "$(attrs "$1")" = "$7" ] &&
            [ "$(attrs "$tx/$2")" = "$7" ] || return 52
    fi
}
undo() {
    slot "$1" "$2" "$3" "$4" "$5" "$6" "$8" || return $?
    [ "$3" != 0 ] || return 0
    record "$7-undo" 0 || return $?
    policy && slot "$1" "$2" "$3" "$4" "$5" "$6" "$8" || return 52
    umount "$1" || return 53
    case "$7" in vm) vm=0 ;; am) am=0 ;; esac
    record "$7-cleared" 0 || return $?
    slot "$1" "$2" 0 "$4" "$5" "$6" "$8"
}
# Role states are old/new, stop-intent, stopped, start-intent or restored.
image() {
    case "$1:$2" in
        composer_host:new) iid=$(identity "$tx/$v") || return 1; ih=$vh ;;
        composer_host:*) iid=$vi; ih=$bv ;;
        *:new) iid=$(identity "$tx/$a") || return 1; ih=$ah ;;
        *) iid=$ai; ih=$ba ;;
    esac
}
check_role() {
    image "$1" "$2" && stable "$1" "$iid" "$ih" && [ "$gen" = "$3" ]
}
mark() {
    if [ "$1" = "$c" ]; then cs=$2; cg=$3; else as=$2; ag=$3; fi
    record "$1-$2" 0
}
gone() {
    local result
    if result=$(pidof "$1"); then return 1; else [ "$?" = 1 ] && [ -z "$result" ]; fi &&
        [ ! -e "$proc/${2%:*}/stat" ]
}
target() {
    if [ "$1" = "$c" ]; then slot "$vt" "$v" "$vm" "$vi" "$bv" "$vh" "$pre_v"
    else slot "$at" "$a" "$am" "$ai" "$ba" "$ah" "$pre_a"; fi
}
restart() {
    local role=$1 state=$2 prior=$3 want=$4
    policy && target "$role" || return 60
    if [ "$role" = "$a" ]; then target "$c" && check_role "$c" "$cs" "$cg" || return 64; fi
    case "$state" in
        stopped) gone "$role" "$prior" || return 63 ;;
        old|new|restored)
            check_role "$role" "$state" "$prior" || return 63
            mark "$role" stopping "$prior" || return $?
            policy && check_role "$role" "$state" "$prior" || return 63
            if ! service_control stop "$role"; then
                if check_role "$role" "$state" "$prior"; then
                    mark "$role" "$state" "$prior" || return $?
                fi
                return 61
            fi
            gone "$role" "$prior" || return 63
            mark "$role" stopped "$prior" || return $? ;;
        *) return 63 ;;
    esac
    mark "$role" starting "$prior" || return $?
    policy && target "$role" && gone "$role" "$prior" || return 60
    if [ "$role" = "$a" ]; then target "$c" && check_role "$c" "$cs" "$cg" || return 64; fi
    if ! service_control start "$role"; then
        if gone "$role" "$prior"; then
            mark "$role" stopped "$prior" || return $?
        fi
        return 62
    fi
    image "$role" "$want" && stable "$role" "$iid" "$ih" &&
        [ "${gen%:*}" != "${prior%:*}" ] && [ "${gen#*:}" -gt "${prior#*:}" ] &&
        [ ! -e "$proc/${prior%:*}/stat" ] || return 63
    mark "$role" "$want" "$gen"
}
finish() {
    local expected=$1
    check_role "$c" "$cs" "$cg" && check_role "$a" "$as" "$ag" || return 63
    policy && config "$expected" || return 45
    target "$c" || return $?
    target "$a" || return $?
}
problem() {
    if [ "$rec" = 0 ]; then rec=$2; fi
    if [ "$failed" = 0 ]; then failed=$2; fi
    record "$1" "$2"
}
recover() {
    local failed=0 goodv=1 gooda=1 uerr=0
    load || return $?
    if [ "$phase" = applying ] && [ "$app" = 0 ]; then
        app=130
        record interrupted 130 || return 44
    fi
    phase=recovering
    record recovery 0 || return 44
    if [ "$change" = changed ] || [ "$change" = restoring ]; then
        orig_identity_ok || { problem snapshot 55 || return "$jerr"; return "$failed"; }
    fi
    case "$change" in
        changed) config "$new" || { problem conflict 45 || return "$jerr"; return "$failed"; } ;;
        changed_unrecoverable) problem conflict_unrecoverable 55 || return "$jerr"; return "$failed" ;;
        none|restored) config "$old" || { problem conflict 45 || return "$jerr"; return "$failed"; } ;;
        *) problem uncertain-config 55 || return "$jerr"; return "$failed" ;;
    esac
    uerr=0
    undo "$at" "$a" "$am" "$ai" "$ba" "$ah" am "$pre_a" || uerr=$?
    if [ "$uerr" != 0 ]; then
        [ "$jerr" = 0 ] || return "$jerr"
        problem undo-a "$uerr" || return "$jerr"
        gooda=0
    fi
    uerr=0
    undo "$vt" "$v" "$vm" "$vi" "$bv" "$vh" vm "$pre_v" || uerr=$?
    if [ "$uerr" != 0 ]; then
        [ "$jerr" = 0 ] || return "$jerr"
        problem undo-v "$uerr" || return "$jerr"
        goodv=0
    fi
    if [ "$change" = changed ]; then
        orig_identity_ok && config "$new" || { problem snapshot 55 || return "$jerr"; return "$failed"; }
        change=restoring
        record restoring 0 || return 44
        uerr=0
        replace_conf "$tx/original" "$new" "$old" || uerr=$?
        if [ "$uerr" != 0 ]; then
            problem config "$uerr" || return "$jerr"
            return "$failed"
        fi
        if ! orig_identity_ok; then
            problem snapshot 55 || return "$jerr"
            return "$failed"
        fi
        change=restored
        record restored 0 || return 44
    fi
    if [ "$goodv" = 1 ]; then
        case "$cs" in
            old|restored) check_role "$c" "$cs" "$cg" || { problem composer 63 || return "$jerr"; goodv=0; } ;;
            *)
                uerr=0
                restart "$c" "$cs" "$cg" restored || uerr=$?
                if [ "$uerr" != 0 ]; then
                    [ "$jerr" = 0 ] || return "$jerr"
                    problem composer "$uerr" || return "$jerr"
                    goodv=0
                fi ;;
        esac
    fi
    if [ "$goodv" = 0 ]; then
        problem dependency 64 || return "$jerr"
    elif [ "$gooda" = 1 ]; then
        case "$as" in
            old|restored) check_role "$a" "$as" "$ag" || { problem aod 63 || return "$jerr"; } ;;
            *)
                uerr=0
                restart "$a" "$as" "$ag" restored || uerr=$?
                if [ "$uerr" != 0 ]; then
                    [ "$jerr" = 0 ] || return "$jerr"
                    problem aod "$uerr" || return "$jerr"
                fi ;;
        esac
    fi
    [ "$failed" = 0 ] || return "$failed"
    [ "$jerr" = 0 ] || return "$jerr"
    uerr=0
    finish "$old" || uerr=$?
    if [ "$uerr" != 0 ]; then
        problem final "$uerr" || return "$jerr"
        return "$failed"
    fi
    phase=verified
    record verified 0 || return 44
    load && [ "$phase" = verified ] && [ "$vm:$am" = 0:0 ] && finish "$old" || return 50
    # Retain history separately, including initial errors after a successful retry.
    dst=$tx.done.$$
    [ ! -e "$dst" ] && [ ! -L "$dst" ] && mv "$tx" "$dst" && flush_paths "$dst" "$data" || return 56
    [ ! -e "$tx" ] && [ -d "$dst" ] && [ "$(exact_line "$dst/head")" = "$seq $seal" ] || return 56
}
apply_pair() {
    stage_file "$stage/$v" "$tx/$v" "$vt" || return $?
    stage_file "$stage/$a" "$tx/$a" "$at" || return $?
    matches "$tx/$v" "$vh" && matches "$tx/$a" "$ah" || return 14
    bind_file "$vt" vm "$v" "$vh" || return $?
    bind_file "$at" am "$a" "$ah" || return $?
    migrate || return $?
    config "$new" && target "$c" && target "$a" || return 45
    restart "$c" "$cs" "$cg" new || return $?
    restart "$a" "$as" "$ag" new || return $?
    finish "$new" || return $?
    phase=active
    record active 0 || return $?
    load && [ "$phase" = active ] || return 50
}
[ -d "$data" ] && [ ! -L "$data" ] || exit 30
[ ! -L "$conf" ] && [ ! -L "$data/smart_aod.conf" ] || exit 31
[ ! -L "$tx" ] || exit 33
regular "$vt" && regular "$at" || exit 11
app=0 rec=0 jerr=0 oi=none
case "$action" in
--status) count "$vt" && echo "vdi_mounted=$n" && count "$at" && echo "aod_mounted=$n" || exit 12; exit 0 ;;
--mount)
    clear_target "$vt" && clear_target "$at" || exit 13
    [ ! -e "$tx" ] || exit 34
    if has_pending_journal_hold; then exit 34; fi
    matches "$stage/dijun_aod_conf_migrate.sh" "$mh" || exit 14
    ns=$(identity "$proc/self/ns/mnt") && policy || exit 60
    pol_ids="$(identity "$root/mode")|$(identity "$data/unattended_mode")|$(identity "$root/capabilities")" || exit 60
    vi=$(identity "$vt") && ai=$(identity "$at") && ci=$(identity "$root/vendor/bin/$c") || exit 60
    trusted_line=$(exact_line "$root/trusted") || exit 60
    set -f; set -- $trusted_line; set +f
    [ "$#" = 3 ] && hex64 "$1" && hex64 "$2" && hex64 "$3" || exit 60
    bv=$1 ba=$2 ch=$3
    vm=0 am=0 cs=old as=old phase=applying seq=0 change=none
    pre_v=$(attrs "$vt") && pre_a=$(attrs "$at") || exit 41
    target "$c" && target "$a" || exit 13
    stable "$c" "$vi" "$bv" || exit 63
    cg=$gen
    stable "$a" "$ai" "$ba" || exit 63
    ag=$gen
    [ "${ag%:*}" != "${cg%:*}" ] || exit 63
    old=absent ca=absent
    if [ -e "$conf" ]; then regular "$conf" && old=$(digest "$conf") && ca=$(attrs "$conf") || exit 41; fi
    new=$old
    mkdir "$tx" || exit 34
    for key in base change services; do
        (set -C; echo "R4 $ns $pol_ids $ci $ch $vi $bv $pre_v $ai $ba $pre_a $old $ca" > "$tx/$key") || exit 44
    done
    flush_paths "$tx/base" "$tx/change" "$tx/services" "$tx" || exit 44
    seal=$(digest "$tx/base") || exit 44
    if ! record prepared 0; then
        app=44
    else
        lerr=0
        load || lerr=$?
        if [ "$lerr" != 0 ]; then
            app=$lerr
        elif apply_pair; then
            echo HOTBIND_R4P8_D1_MOUNT_OK=1
            exit 0
        else
            app=$?
            if [ "$jerr" = 0 ]; then
                record apply "$app" || :
            fi
        fi
    fi ;;
--unmount)
    if [ ! -e "$tx" ]; then
        if has_pending_journal_hold; then exit 50; fi
        # Only a single verified archive can authorize an idempotent no-op.
        set -- "$tx".done.*
        [ "$#" = 1 ] && [ -d "$1" ] || exit 50
        tx=$1
        load && [ "$phase" = verified ] && [ "$vm:$am" = 0:0 ] && finish "$old" || exit 50
        echo HOTBIND_R4P8_D1_UNMOUNT_OK=1
        exit 0
    fi ;;
esac
# A rejected or failed-write journal must never be repaired implicitly or proceed with side effects.
apply_exit=$app
result=0
if [ "$jerr" != 0 ]; then
    result=$jerr
else
    recover || result=$?
fi
if [ "$result" != 0 ] || [ "$jerr" != 0 ]; then
    if [ "$result" = 0 ]; then result=$jerr; fi
    if [ "$jerr" = 0 ] && [ "$rec" = 0 ] && [ "$action" = --unmount ]; then rec=$result; fi
    if ! has_pending_journal_hold; then
        if ! ( (set -C; echo "$app $rec $result $jerr" > "$data/.r4p8_d1_hold.$$") &&
              flush_paths "$data/.r4p8_d1_hold.$$" "$data" ); then
            echo "HOLD_LOG_WRITE_FAILED=1" >&2
        fi
    fi
fi
echo "HOTBIND_R4P8_D1_FIRST_RC=$app RECOVERY_RC=$result RECOVERY_FIRST=$rec JOURNAL_RC=$jerr" >&2
if [ "$result" != 0 ] || [ "$jerr" != 0 ]; then
    echo HOTBIND_R4P8_D1_RECOVERY_FAILED=1 >&2
    if [ "$action" = --mount ]; then
        if [ "$jerr" != 0 ]; then exit "$jerr"; fi
        exit "$apply_exit"
    fi
    exit "$result"
fi
if [ "$action" = --mount ]; then exit "$apply_exit"; fi
echo HOTBIND_R4P8_D1_UNMOUNT_OK=1
