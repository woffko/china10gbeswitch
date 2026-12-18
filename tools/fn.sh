#!/bin/sh
# usage: fn.sh DUMP.c NAME [MAXLINES] - print one function by name from a resolved dump, without blank lines and plain declarations
awk -v n="$2" '$0 ~ "^// ==== " {p = ($3 == n)} p' "$1" | grep -v '^[[:space:]]*$' | grep -v -E "^[[:space:]]+(undefined|int|char|code|uint|byte|bool|short|ushort|size_t|long|ulong)[0-9]* \*?[a-zA-Z_0-9]+( \[[0-9]+\])*;$" | head -n "${3:-200}"
