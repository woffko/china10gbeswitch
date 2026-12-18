#!/bin/sh
# usage: showfn.sh DUMP.c ADDRESS_HEX  - print one function from a resolved dump
awk -v a="$2" 'BEGIN{p=0} /^\/\/ ==== /{p=($0 ~ ("@ " a "$"))} p' "$1" | grep -v '^[[:space:]]*$'
