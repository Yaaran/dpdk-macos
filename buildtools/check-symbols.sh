#!/bin/sh

# SPDX-License-Identifier: BSD-3-Clause

set -e
LIST_SYMBOL=$(dirname "$0")/map-list-symbol.sh
DUMPFILE=$(mktemp -t "dpdk.${0##*/}.objdump.XXXXXX")
trap 'rm -f "$DUMPFILE"' EXIT
objdump -t "$2" >"$DUMPFILE"

# Use stdin so the file field is always "-" even if the path contains spaces.
# Check both commands before comparing their output, including empty maps.
exports=$("$LIST_SYMBOL" - <"$1")
printf '%s\n' "$exports" | awk '
FILENAME == "-" {
	if ($2 == "EXPERIMENTAL" || $2 == "INTERNAL")
		exported[$3] = $2;
	next;
}
$1 ~ /^[[:xdigit:]]+$/ && $2 != "l" {
	sym = $NF;
	section = $3 ~ /^(\.text|__TEXT,__text)/ ? $3 : $4;
	if (section ~ /^__TEXT,__text/) {
		# Mach-O prefixes C names with one underscore.
		sub(/^_/, "", sym);
	} else if (section !~ /^\.text/) {
		next;
	}
	group = "";
	if (section == ".text.experimental" || section == "__TEXT,__text_exp")
		group = "EXPERIMENTAL";
	if (section == ".text.internal" || section == "__TEXT,__text_int")
		group = "INTERNAL";
	if (group == exported[sym])
		next;
	if (group != "")
		print sym " is flagged as " tolower(group) \
			" but lacks RTE_EXPORT_" group "_SYMBOL";
	if (exported[sym] != "")
		print sym " is exported as " tolower(exported[sym]) \
			" but lacks __rte_" tolower(exported[sym]);
	ret = 1;
}
END { exit ret; }
' - "$DUMPFILE" >&2
