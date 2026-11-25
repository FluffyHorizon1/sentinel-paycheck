#!/usr/bin/env bash
# Verify exploit-mitigation properties of ELF artefacts (a small, dependency-free subset of checksec).
#
#   scripts/check-elf-hardening.sh FILE...
#
# FAIL (exit 1):  not PIC/PIE (ET_DYN) · no PT_GNU_RELRO · lazy binding (no BIND_NOW) · executable stack ·
#                 text relocations · a LOAD segment that is both writable and executable · RPATH/RUNPATH
#                 (CWE-426 untrusted search path: libraries would be searched in build-tree directories).
# WARN:           no stack-protector or FORTIFY imports (legitimate for code without arrays or libc string
#                 calls) · no x86 CET (IBT/SHSTK) property note.
# Requires readelf (binutils), present in the native build stage and on CI runners.
set -Eeuo pipefail

command -v readelf >/dev/null 2>&1 || { echo "error: readelf not found (install binutils)" >&2; exit 2; }
[[ $# -gt 0 ]] || { echo "usage: $0 FILE..." >&2; exit 2; }

status=0
for file in "$@"; do
  echo "== $file"
  fail() { echo "  FAIL  $1"; status=1; }
  pass() { echo "  ok    $1"; }
  warn() { echo "  warn  $1"; }

  header="$(readelf -h -W "$file")" || { fail "not an ELF file"; continue; }
  phdrs="$(readelf -l -W "$file")"
  dyn="$(readelf -d -W "$file" 2>/dev/null || true)"
  syms="$(readelf --dyn-syms -W "$file" 2>/dev/null || true)"
  notes="$(readelf -n -W "$file" 2>/dev/null || true)"

  if grep -Eq 'Type:[[:space:]]+DYN' <<<"$header"; then pass "position independent (ET_DYN)"; else fail "not position independent"; fi
  if grep -q 'GNU_RELRO' <<<"$phdrs"; then pass "RELRO segment"; else fail "no PT_GNU_RELRO (link with -z relro)"; fi
  if grep -Eq '\(BIND_NOW\)|\(FLAGS\).*NOW|\(FLAGS_1\).*NOW' <<<"$dyn"; then
    pass "full RELRO (BIND_NOW)"
  else
    fail "lazy binding: GOT stays writable (link with -z now)"
  fi
  stack_line="$(grep 'GNU_STACK' <<<"$phdrs" || true)"
  if [[ -z "$stack_line" ]]; then
    fail "no PT_GNU_STACK header (stack defaults to executable)"
  elif grep -Eq 'RWE' <<<"$stack_line"; then
    fail "executable stack"
  else
    pass "non-executable stack"
  fi
  if grep -q 'TEXTREL' <<<"$dyn"; then fail "text relocations present"; else pass "no text relocations"; fi
  if awk '$1=="LOAD" { flags=$(NF-1); if (flags ~ /W/ && flags ~ /E/) bad=1 } END { exit bad ? 0 : 1 }' <<<"$phdrs"; then
    fail "a LOAD segment is writable and executable"
  else
    pass "W^X LOAD segments"
  fi
  if grep -Eq '\((RPATH|RUNPATH)\)' <<<"$dyn"; then fail "RPATH/RUNPATH set: $(grep -E '\((RPATH|RUNPATH)\)' <<<"$dyn" | sed 's/.*: //')"; else pass "no RPATH/RUNPATH"; fi
  if grep -q '__stack_chk_fail' <<<"$syms"; then pass "stack protector"; else warn "no __stack_chk_fail import (no protected frames?)"; fi
  if grep -Eq '__[a-z0-9_]+_chk(@|[[:space:]]|$)' <<<"$syms"; then pass "FORTIFY_SOURCE checked calls"; else warn "no __*_chk imports (no fortifiable libc calls?)"; fi
  if grep -q 'Machine:.*X86-64' <<<"$header"; then
    if grep -Eq 'x86 feature:.*IBT' <<<"$notes" && grep -Eq 'x86 feature:.*SHSTK' <<<"$notes"; then
      pass "Intel CET (IBT + SHSTK) property"
    else
      warn "no CET property note (all objects, including crt files, must be built with -fcf-protection)"
    fi
  fi
done
exit "$status"
