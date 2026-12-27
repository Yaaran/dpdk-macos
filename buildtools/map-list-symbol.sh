#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Copyright(c) 2018 David Marchand <david.marchand@redhat.com>

section=all
symbol=all
quiet=
version=

while getopts 'S:s:qV:' name; do
	case $name in
	S)
		[ "$section" = 'all' ] || {
			echo 'Cannot list in multiple sections'
			exit 1
		}
		section=$OPTARG
	;;
	s)
		[ "$symbol" = 'all' ] || {
			echo 'Cannot list multiple symbols'
			exit 1
		}
		symbol=$OPTARG
	;;
	q)
		quiet='y'
	;;
	V)
		version=$OPTARG
	;;
	?)
		echo "usage: $0 [-S section] [-s symbol] [-V [version|unset]] [-q] map..."
		exit 1
	;;
	esac
done

shift $((OPTIND - 1))

for file do
	awk -v section="$section" -v symbol="$symbol" -v version="$version" -v quiet="$quiet" '
	BEGIN {
		current_section = "";
		if (section == "all" && symbol == "all" && version == "") {
			ret = 0;
		} else {
			ret = 1;
		}
	}
	# Normalize Darwin export lists to the corresponding version map entries.
	/^# (DPDK_[0-9]+|EXPERIMENTAL|INTERNAL)$/ {
		darwin = 1;
		$0 = $2 " {";
	}
	darwin && /^_/ {
		$1 = substr($1, 2) ";";
	}
	/\{/ {
		current_section = (section == "all" || $1 == section) ? $1 : "";
	}
	/.*}/ { current_section = ""; }
	/^[[:space:]]*[^}[:space:]:*;]+;/ {
		if (current_section == "") {
			next;
		}
		symbol_version = /; # added in / ? $5 : "";
		# Compare as strings so e.g. 26.1 and 26.10 remain distinct.
		if (version == "unset" && symbol_version != "")
			next;
		if (version != "" && version != "unset" && (version "") != (symbol_version ""))
			next;
		gsub(";","");
		if (symbol == "all" || $1 == symbol) {
			ret = 0;
			if (quiet == "") {
				print FILENAME, current_section, $1, symbol_version;
			}
			if (symbol != "all") {
				exit 0;
			}
		}
	}
	END {
		exit ret;
	}' "$file"
done
