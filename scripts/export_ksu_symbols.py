#!/usr/bin/env python3
"""
Export internal kernel symbols required by in-tree KernelSU LKM (CONFIG_KSU=m)
so modpost resolves every symbol cleanly AND the kernel's native module loader
binds them after verifying the RSA-4096 PKCS#7 signature under
CONFIG_MODULE_SIG_FORCE=y (zero in-memory ELF tampering by ksuinit).

Empirically pruned against real muzel 6.18 kernelsu.ko (`nm -u`):
- Zero unused candidate exports (removed kallsyms_on_each_match_symbol,
  ksys_unshare, security_inode_getsecid, vfs_getattr).
- Exact Linux 6.18 preferred file mappings with deterministic fallback scan
  and Fail-Closed error if any required symbol is neither exported nor found.
- Records newly inserted exports to KSU_ADDED_EXPORTS_FILE (or argv[2]) and
  prints `git diff -U2` for CI symbol auditing.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

# Empirically verified minimal required symbol set referenced by kernelsu.ko (6.18 LKM).
# Any symbol already exported via EXPORT_SYMBOL* in common/ is automatically skipped.
REQUIRED_SYMBOLS = sorted({
    "___ratelimit",
    "__alloc_pages_noprof",
    "__arch_copy_from_user",
    "__arch_copy_to_user",
    "__check_object_size",
    "__copy_overflow",
    "__cpu_online_mask",
    "__fortify_panic",
    "__free_pages",
    "__hashtab_insert",
    "__init_waitqueue_head",
    "__kmalloc_cache_noprof",
    "__kmalloc_noprof",
    "__kvmalloc_node_noprof",
    "__list_add_valid_or_report",
    "__list_del_entry_valid_or_report",
    "__mutex_init",
    "__num_online_cpus",
    "__put_cred",
    "__put_task_struct_rcu_cb",
    "__rcu_read_lock",
    "__rcu_read_unlock",
    "__set_fixmap",
    "__stack_chk_fail",
    "__task_pid_nr_ns",
    "__wake_up",
    "__warn_printk",
    "_copy_to_iter",
    "_find_first_bit",
    "_find_next_bit",
    "_printk",
    "_raw_read_lock",
    "_raw_read_unlock",
    "_raw_spin_lock",
    "_raw_spin_lock_irq",
    "_raw_spin_lock_irqsave",
    "_raw_spin_unlock",
    "_raw_spin_unlock_irq",
    "_raw_spin_unlock_irqrestore",
    "_raw_write_lock_irq",
    "_raw_write_unlock_irq",
    "abort_creds",
    "alloc_uid",
    "alt_cb_patch_nops",
    "anon_inode_create_getfile",
    "anon_inode_getfd",
    "anon_inode_getfile",
    "arm64_use_ng_mappings",
    "avc_has_perm",
    "avc_ss_reset",
    "avtab_alloc",
    "avtab_destroy",
    "avtab_insert_nonunique",
    "avtab_search_node",
    "avtab_search_node_next",
    "bcmp",
    "bin2hex",
    "bpf_get_btf_vmlinux",
    "btf_find_by_name_kind",
    "btf_name_by_offset",
    "btf_type_by_id",
    "btf_type_skip_modifiers",
    "caches_clean_inval_pou",
    "call_rcu",
    "change_pid",
    "commit_creds",
    "cond_compute_av",
    "copy_from_kernel_nofault",
    "copy_from_user_nofault",
    "copy_to_kernel_nofault",
    "copy_to_user_nofault",
    "crypto_alloc_shash",
    "crypto_destroy_tfm",
    "crypto_shash_digest",
    "current_is_single_threaded",
    "d_path",
    "dentry_open",
    "dentry_open_nonotify",
    "down_read",
    "down_write",
    "ebitmap_contains",
    "ebitmap_destroy",
    "ebitmap_equal",
    "ebitmap_get_bit",
    "ebitmap_set_bit",
    "ext4_unregister_sysfs",
    "fd_install",
    "fget",
    "filp_close",
    "filp_open",
    "find_pid_ns",
    "find_task_by_vpid",
    "find_vpid",
    "finish_wait",
    "fput",
    "free_pids",
    "free_uid",
    "fsnotify_add_mark",
    "fsnotify_alloc_group",
    "fsnotify_destroy_group",
    "fsnotify_destroy_mark",
    "fsnotify_init_mark",
    "fsnotify_put_group",
    "fsnotify_put_mark",
    "generic_file_llseek",
    "get_pid_task",
    "get_task_cred",
    "get_unused_fd_flags",
    "groups_alloc",
    "groups_free",
    "groups_sort",
    "ihold",
    "init_mm",
    "init_pid_ns",
    "init_task",
    "init_wait_entry",
    "iput",
    "iterate_dir",
    "kallsyms_lookup",
    "kallsyms_lookup_name",
    "kallsyms_lookup_size_offset",
    "kallsyms_on_each_symbol",
    "kasan_flag_enabled",
    "kasprintf",
    "kern_path",
    "kernel_read",
    "kernel_write",
    "kfree",
    "kick_all_cpus_sync",
    "kmalloc_caches",
    "kmemdup_noprof",
    "kmemdup_nul",
    "kobject_del",
    "krealloc_node_align_noprof",
    "kstrdup",
    "kstrtouint",
    "kstrtoull",
    "ktime_get",
    "kvfree",
    "kvfree_call_rcu",
    "kvrealloc_node_align_noprof",
    "mem_alloc_profiling_key",
    "memchr",
    "memcpy",
    "memset",
    "memstart_addr",
    "mls_compute_context_len",
    "mls_context_to_sid",
    "mls_sid_to_context",
    "mntns_operations",
    "module_put",
    "mutex_lock",
    "mutex_lock_interruptible",
    "mutex_trylock",
    "mutex_unlock",
    "noop_llseek",
    "ns_get_path",
    "param_ops_bool",
    "path_get",
    "path_mount",
    "path_put",
    "path_umount",
    "policydb_context_isvalid",
    "policydb_destroy",
    "policydb_filenametr_search",
    "policydb_load_isids",
    "policydb_read",
    "policydb_write",
    "prepare_creds",
    "prepare_to_wait_event",
    "put_unused_fd",
    "queue_work_on",
    "refcount_warn_saturate",
    "register_kprobe",
    "register_kretprobe",
    "schedule",
    "scnprintf",
    "seccomp_filter_release",
    "security_bounded_transition",
    "security_release_secctx",
    "security_secctx_to_secid",
    "security_secid_to_secctx",
    "selinux_blob_sizes",
    "selinux_state",
    "selinux_status_update_policyload",
    "selnl_notify_policyload",
    "set_cred_ucounts",
    "set_fs_pwd",
    "set_groups",
    "shmem_file_setup",
    "sidtab_context_to_sid",
    "sidtab_destroy",
    "sidtab_search_entry",
    "sidtab_sid2str_get",
    "sidtab_sid2str_put",
    "sized_strscpy",
    "snprintf",
    "sprintf",
    "sscanf",
    "static_key_count",
    "static_key_disable",
    "static_key_enable",
    "stop_machine",
    "strchr",
    "strchrnul",
    "strcmp",
    "strlen",
    "strncmp",
    "strncpy_from_user",
    "strncpy_from_user_nofault",
    "strnlen",
    "strrchr",
    "strsep",
    "strstr",
    "symtab_insert",
    "symtab_search",
    "synchronize_rcu",
    "synchronize_rcu_tasks_trace",
    "system_percpu_wq",
    "task_work_add",
    "tasklist_lock",
    "tracepoint_probe_register_prio",
    "tracepoint_probe_unregister",
    "try_module_get",
    "unregister_kprobe",
    "unregister_kretprobe",
    "up_read",
    "up_write",
    "validate_usercopy_range",
    "vmalloc_noprof",
})

# Exact Linux 6.18 verified preferred files (prevents arch/subsystem ambiguity).
PREFERRED_FILES = {
    "__set_fixmap": "arch/arm64/mm/fixmap.c",
    "arm64_use_ng_mappings": "arch/arm64/mm/mmu.c",
    "alt_cb_patch_nops": "arch/arm64/kernel/alternative.c",
    "init_mm": "mm/init-mm.c",
    "copy_from_kernel_nofault": "mm/maccess.c",
    "copy_to_kernel_nofault": "mm/maccess.c",
    "copy_from_user_nofault": "mm/maccess.c",
    "copy_to_user_nofault": "mm/maccess.c",
    "strncpy_from_user_nofault": "mm/maccess.c",
    "mntns_operations": "fs/namespace.c",
    "path_mount": "fs/namespace.c",
    "path_umount": "fs/namespace.c",
    "ns_get_path": "fs/nsfs.c",
    "set_fs_pwd": "fs/fs_struct.c",
    "ext4_unregister_sysfs": "fs/ext4/sysfs.c",
    "fsnotify_destroy_group": "fs/notify/group.c",
    "anon_inode_create_getfile": "fs/anon_inodes.c",
    "alloc_uid": "kernel/user.c",
    "free_uid": "kernel/user.c",
    "set_cred_ucounts": "kernel/cred.c",
    "change_pid": "kernel/pid.c",
    "free_pids": "kernel/pid.c",
    "find_pid_ns": "kernel/pid.c",
    "find_task_by_vpid": "kernel/pid.c",
    "current_is_single_threaded": "lib/is_single_threaded.c",
    "seccomp_filter_release": "kernel/seccomp.c",
    "task_work_add": "kernel/task_work.c",
    "kallsyms_lookup": "kernel/kallsyms.c",
    "kallsyms_lookup_name": "kernel/kallsyms.c",
    "kallsyms_lookup_size_offset": "kernel/kallsyms.c",
    "kallsyms_on_each_symbol": "kernel/kallsyms.c",
    "bpf_get_btf_vmlinux": "kernel/bpf/verifier.c",
    "btf_find_by_name_kind": "kernel/bpf/btf.c",
    "btf_name_by_offset": "kernel/bpf/btf.c",
    "btf_type_by_id": "kernel/bpf/btf.c",
    "btf_type_skip_modifiers": "kernel/bpf/btf.c",
    "avc_has_perm": "security/selinux/avc.c",
    "avc_ss_reset": "security/selinux/avc.c",
    "avtab_alloc": "security/selinux/ss/avtab.c",
    "avtab_destroy": "security/selinux/ss/avtab.c",
    "avtab_insert_nonunique": "security/selinux/ss/avtab.c",
    "avtab_search_node": "security/selinux/ss/avtab.c",
    "avtab_search_node_next": "security/selinux/ss/avtab.c",
    "cond_compute_av": "security/selinux/ss/conditional.c",
    "ebitmap_contains": "security/selinux/ss/ebitmap.c",
    "ebitmap_destroy": "security/selinux/ss/ebitmap.c",
    "ebitmap_equal": "security/selinux/ss/ebitmap.c",
    "ebitmap_get_bit": "security/selinux/ss/ebitmap.c",
    "ebitmap_set_bit": "security/selinux/ss/ebitmap.c",
    "__hashtab_insert": "security/selinux/ss/hashtab.c",
    "mls_compute_context_len": "security/selinux/ss/mls.c",
    "mls_context_to_sid": "security/selinux/ss/mls.c",
    "mls_sid_to_context": "security/selinux/ss/mls.c",
    "policydb_context_isvalid": "security/selinux/ss/policydb.c",
    "policydb_destroy": "security/selinux/ss/policydb.c",
    "policydb_filenametr_search": "security/selinux/ss/policydb.c",
    "policydb_load_isids": "security/selinux/ss/policydb.c",
    "policydb_read": "security/selinux/ss/policydb.c",
    "policydb_write": "security/selinux/ss/policydb.c",
    "security_bounded_transition": "security/selinux/ss/services.c",
    "selinux_blob_sizes": "security/selinux/hooks.c",
    "selinux_state": "security/selinux/hooks.c",
    "selinux_status_update_policyload": "security/selinux/status.c",
    "selnl_notify_policyload": "security/selinux/netlink.c",
    "sidtab_context_to_sid": "security/selinux/ss/sidtab.c",
    "sidtab_destroy": "security/selinux/ss/sidtab.c",
    "sidtab_search_entry": "security/selinux/ss/sidtab.c",
    "sidtab_sid2str_get": "security/selinux/ss/sidtab.c",
    "sidtab_sid2str_put": "security/selinux/ss/sidtab.c",
    "symtab_insert": "security/selinux/ss/symtab.c",
    "symtab_search": "security/selinux/ss/symtab.c",
}

SEARCH_SUBDIRS = [
    "security/selinux",
    "security",
    "kernel",
    "fs",
    "mm",
    "arch/arm64",
    "lib",
    "init",
    "crypto",
    "ipc",
    "block",
    "net",
]

EXPORT_RE = re.compile(
    r"\bEXPORT_(?:SYMBOL(?:_GPL|_NS|_NS_GPL|_NOKASAN)?|TRACEPOINT_SYMBOL(?:_GPL)?)\s*\(\s*([A-Za-z0-9_]+)"
)


def strip_if_zero_blocks(text: str) -> str:
    """Strip `#if 0 ... #endif` and dead `#if 1 ... #else ... #endif` blocks."""
    out: list[str] = []
    # Stack frames: ("zero", active_skip) | ("one", active_skip) | ("other", False)
    stack: list[tuple[str, bool]] = []
    for line in text.splitlines(keepends=True):
        s = line.strip()
        if re.match(r"^#\s*if(?:def|ndef)?\b", s):
            if re.match(r"^#\s*if\s+0\b", s):
                stack.append(("zero", True))
            elif re.match(r"^#\s*if\s+1\b", s):
                stack.append(("one", False))
            else:
                stack.append(("other", False))
            if not any(sk for _, sk in stack):
                out.append(line)
            continue
        if re.match(r"^#\s*else\b", s) and stack:
            kind, _ = stack[-1]
            if kind == "zero":
                stack[-1] = ("zero", False)
            elif kind == "one":
                stack[-1] = ("one", True)
            continue
        if re.match(r"^#\s*elif\b", s) and stack:
            kind, _ = stack[-1]
            if kind == "zero":
                stack[-1] = ("other", False)
            elif kind == "one":
                stack[-1] = ("one", True)
            continue
        if re.match(r"^#\s*endif\b", s) and stack:
            stack.pop()
            continue
        if not any(sk for _, sk in stack):
            out.append(line)
    return "".join(out)


def ensure_export_include(text: str) -> str:
    if "<linux/export.h>" in text or "<linux/module.h>" in text:
        return text
    lines = text.splitlines(keepends=True)
    for i, line in enumerate(lines):
        if line.startswith("#include <linux/"):
            lines.insert(i, "#include <linux/export.h>\n")
            return "".join(lines)
    return "#include <linux/export.h>\n" + text


def apply_special_exports(common_dir: Path) -> list[tuple[str, str]]:
    special_added: list[tuple[str, str]] = []

    # 1. __tracepoint_sys_enter -> EXPORT_TRACEPOINT_SYMBOL_GPL(sys_enter)
    ptrace = common_dir / "arch/arm64/kernel/ptrace.c"
    txt = ptrace.read_text(encoding="utf-8")
    if "EXPORT_TRACEPOINT_SYMBOL_GPL(sys_enter);" not in txt:
        anchor = "EXPORT_TRACEPOINT_SYMBOL_GPL(sys_exit);"
        if anchor not in txt:
            raise SystemExit("ERROR: Anchor EXPORT_TRACEPOINT_SYMBOL_GPL(sys_exit) not found in ptrace.c")
        txt = txt.replace(anchor, anchor + "\nEXPORT_TRACEPOINT_SYMBOL_GPL(sys_enter);", 1)
        ptrace.write_text(txt, encoding="utf-8")
        print("  [SPECIAL] __tracepoint_sys_enter -> arch/arm64/kernel/ptrace.c")
        special_added.append(("__tracepoint_sys_enter", "arch/arm64/kernel/ptrace.c"))

    # 2. dcache_clean_inval_poc -> arch/arm64/mm/flush.c
    flush_c = common_dir / "arch/arm64/mm/flush.c"
    txt = flush_c.read_text(encoding="utf-8")
    if "EXPORT_SYMBOL_GPL(dcache_clean_inval_poc);" not in txt:
        anchor = "EXPORT_SYMBOL(caches_clean_inval_pou);"
        if anchor not in txt:
            raise SystemExit("ERROR: Anchor EXPORT_SYMBOL(caches_clean_inval_pou) not found in flush.c")
        txt = txt.replace(anchor, anchor + "\nEXPORT_SYMBOL_GPL(dcache_clean_inval_poc);", 1)
        flush_c.write_text(txt, encoding="utf-8")
        print("  [SPECIAL] dcache_clean_inval_poc -> arch/arm64/mm/flush.c")
        special_added.append(("dcache_clean_inval_poc", "arch/arm64/mm/flush.c"))

    # 3. __arm64_sys_close -> fs/open.c, __arm64_sys_setns -> kernel/nsproxy.c,
    #    __arm64_sys_unshare -> kernel/fork.c
    syscall_specs = [
        ("fs/open.c", "SYSCALL_DEFINE1(close,", "__arm64_sys_close"),
        ("kernel/nsproxy.c", "SYSCALL_DEFINE2(setns,", "__arm64_sys_setns"),
        ("kernel/fork.c", "SYSCALL_DEFINE1(unshare,", "__arm64_sys_unshare"),
    ]
    for rel, macro_anchor, sym in syscall_specs:
        p = common_dir / rel
        txt = p.read_text(encoding="utf-8")
        export_stmt = f"EXPORT_SYMBOL_GPL({sym});"
        if export_stmt in txt:
            continue
        lines = txt.splitlines(keepends=True)
        inserted = False
        for i, line in enumerate(lines):
            if line.startswith(macro_anchor):
                for j in range(i + 1, len(lines)):
                    if lines[j].startswith("}"):
                        lines.insert(
                            j + 1,
                            f"#ifdef CONFIG_ARM64\n{export_stmt}\n#endif\n",
                        )
                        inserted = True
                        break
                break
        if not inserted:
            raise SystemExit(f"ERROR: Could not locate {macro_anchor} in {rel}")
        p.write_text(ensure_export_include("".join(lines)), encoding="utf-8")
        print(f"  [SPECIAL] {sym} -> {rel}")
        special_added.append((sym, rel))

    return special_added


def collect_existing_exports(common_dir: Path) -> set[str]:
    exported: set[str] = set()
    for subdir in SEARCH_SUBDIRS:
        base = common_dir / subdir
        if not base.is_dir():
            continue
        for root, dirs, files in os.walk(base):
            dirs.sort()
            rel_root = os.path.relpath(root, common_dir)
            if "kernelsu" in rel_root or "kunit" in rel_root or "selftest" in rel_root:
                dirs[:] = []
                continue
            for fn in files:
                if not fn.endswith((".c", ".S", ".h")):
                    continue
                if fn.endswith(("_test.c", "-test.c")):
                    continue
                fp = os.path.join(root, fn)
                try:
                    content = open(fp, "r", encoding="utf-8", errors="ignore").read()
                except OSError:
                    continue
                content = strip_if_zero_blocks(content)
                for m in EXPORT_RE.finditer(content):
                    exported.add(m.group(1))
    return exported


def insert_export_in_c_file(filepath: Path, sym: str) -> bool:
    """Find top-level (col 0) non-static definition of `sym` and insert EXPORT_SYMBOL_GPL."""
    txt = filepath.read_text(encoding="utf-8", errors="ignore")
    active_txt = strip_if_zero_blocks(txt)
    if re.search(rf"\bEXPORT_SYMBOL(?:_GPL|_NS|_NS_GPL|_NOKASAN)?\s*\(\s*{re.escape(sym)}\b", active_txt):
        return True

    lines = txt.splitlines(keepends=True)
    n = len(lines)
    sym_func_re = re.compile(rf"(?:^|[\s\*]){re.escape(sym)}\s*\(")
    sym_var_re = re.compile(
        rf"^(?!static\b|extern\b|typedef\b|#|//|/\*|\s).*?(?:[\s\*]){re.escape(sym)}\s*(?:__[a-zA-Z0-9_]+(?:\([^)]*\))?\s*)*(?:=|;)"
    )

    # Pass 1: top-level function definition
    for i in range(n):
        line = lines[i]
        if not line or line[0].isspace() or line.startswith(("#", "//", "/*", "static ", "extern ", "typedef ")):
            continue
        if not sym_func_re.search(line):
            continue
        if i > 0 and re.match(r"^(?:static|extern|typedef)\b", lines[i - 1]):
            continue
        if "=" in line.split(sym, 1)[0]:
            continue

        paren_depth = 0
        seen_open = False
        body_open_line = None
        is_prototype = False
        for j in range(i, min(i + 25, n)):
            s = lines[j]
            k = s.find(sym) if j == i else 0
            for ch in s[k:]:
                if ch == "(":
                    paren_depth += 1
                    seen_open = True
                elif ch == ")":
                    paren_depth -= 1
                elif seen_open and paren_depth == 0:
                    if ch == ";":
                        is_prototype = True
                        break
                    if ch == "{":
                        body_open_line = j
                        break
            if is_prototype or body_open_line is not None:
                break

        if is_prototype or body_open_line is None:
            continue

        body_tail = lines[body_open_line].split("{", 1)[1].split("//", 1)[0].strip()
        if body_tail.endswith("}"):
            lines.insert(body_open_line + 1, f"EXPORT_SYMBOL_GPL({sym});\n")
            filepath.write_text(ensure_export_include("".join(lines)), encoding="utf-8")
            return True

        for end in range(body_open_line + 1, n):
            if lines[end].startswith("}"):
                lines.insert(end + 1, f"EXPORT_SYMBOL_GPL({sym});\n")
                filepath.write_text(ensure_export_include("".join(lines)), encoding="utf-8")
                return True

    # Pass 2: top-level global variable definition
    for i in range(n):
        line = lines[i]
        if not sym_var_re.match(line):
            continue
        if "(" in line.split("=", 1)[0]:
            continue
        stripped = line.split("//", 1)[0].strip()
        if stripped.endswith(";"):
            lines.insert(i + 1, f"EXPORT_SYMBOL_GPL({sym});\n")
            filepath.write_text(ensure_export_include("".join(lines)), encoding="utf-8")
            return True
        if "{" in line:
            for end in range(i + 1, n):
                if lines[end].startswith("};"):
                    lines.insert(end + 1, f"EXPORT_SYMBOL_GPL({sym});\n")
                    filepath.write_text(ensure_export_include("".join(lines)), encoding="utf-8")
                    return True

    return False


def main() -> None:
    if len(sys.argv) not in (2, 3):
        raise SystemExit(f"Usage: {sys.argv[0]} <common_dir> [added_exports_out]")
    common_dir = Path(sys.argv[1]).resolve()
    out_file = sys.argv[2] if len(sys.argv) == 3 else os.environ.get("KSU_ADDED_EXPORTS_FILE", "").strip()

    if not (common_dir / "Makefile").is_file():
        raise SystemExit(f"ERROR: Not a Linux kernel tree: {common_dir}")

    print("=== Exporting required internal kernel symbols for CONFIG_KSU=m ===")
    special_added = apply_special_exports(common_dir)

    exported = collect_existing_exports(common_dir)
    print(f"Found {len(exported)} already-exported symbols in common/")

    all_c_files: list[Path] = []
    for subdir in SEARCH_SUBDIRS:
        base = common_dir / subdir
        if not base.is_dir():
            continue
        for root, dirs, files in os.walk(base):
            dirs.sort()
            rel_root = os.path.relpath(root, common_dir)
            if "kernelsu" in rel_root or "kunit" in rel_root or "selftest" in rel_root:
                dirs[:] = []
                continue
            for fn in sorted(files):
                if fn.endswith(".c") and not fn.endswith(("_test.c", "-test.c")):
                    all_c_files.append(Path(root) / fn)

    added: list[tuple[str, str]] = []
    already_present = 0
    missing: list[str] = []

    for sym in REQUIRED_SYMBOLS:
        if sym in exported:
            already_present += 1
            continue

        # Try exact Linux 6.18 preferred file first
        pref = PREFERRED_FILES.get(sym)
        if pref:
            fp = common_dir / pref
            if fp.is_file() and insert_export_in_c_file(fp, sym):
                added.append((sym, pref))
                exported.add(sym)
                continue

        # Deterministic fallback scan in case upstream 6.18.x moves a definition
        found = False
        for fp in all_c_files:
            try:
                raw = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if sym not in raw:
                continue
            if insert_export_in_c_file(fp, sym):
                rel = str(fp.relative_to(common_dir))
                added.append((sym, rel))
                exported.add(sym)
                found = True
                break
        if not found:
            missing.append(sym)

    print(
        f"=== Symbol export summary: already_exported={already_present}, "
        f"newly_exported={len(added)}, special={len(special_added)}, missing={len(missing)} ==="
    )
    for sym, rel in added:
        print(f"  [EXPORTED] {sym} -> {rel}")

    if missing:
        print("ERROR: Required kernel symbol(s) neither already exported nor found in common/:", file=sys.stderr)
        for sym in missing:
            print(f"  [MISSING] {sym}", file=sys.stderr)
        raise SystemExit(1)

    all_newly_added = sorted({sym for sym, _ in special_added} | {sym for sym, _ in added})
    if out_file:
        out_path = Path(out_file)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text("\n".join(all_newly_added) + "\n", encoding="utf-8")
        print(f"Wrote {len(all_newly_added)} newly exported symbol names to {out_path}")

    # Emit compact diff of common/ edits for CI log auditing
    if (common_dir / ".git").exists():
        print("=== git diff -U2 in common/ (symbol exports) ===")
        subprocess.run(
            ["git", "-C", str(common_dir), "diff", "-U2", "--", ":!drivers/kernelsu"],
            check=False,
        )


if __name__ == "__main__":
    main()
