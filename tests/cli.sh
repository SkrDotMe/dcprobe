#!/bin/sh
# Checks the command line with made-up traffic. Needs no root rights.
bin=$1 dir=$(mktemp -d) fail=0
trap 'rm -rf "$dir"' EXIT
export ASAN_OPTIONS=detect_leaks=0
check() { if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: got '$2', wanted '$3'"; fail=1; fi; }
has() { if grep -q -- "$2" "$3"; then echo "ok    $1"; else echo "FAIL  $1: no '$2'"; fail=1; fi; }

"$bin" --demo -c 1500 -q -w "$dir/a.pcapng" 2>/dev/null
"$bin" -r "$dir/a.pcapng" -p > "$dir/a.txt"; check "read a written file" $? 0
check "every packet is printed" "$(wc -l < "$dir/a.txt" | tr -d ' ')" 1500
"$bin" -r "$dir/a.pcapng" -w "$dir/b.pcapng" -q 2>/dev/null
"$bin" -r - -p < "$dir/b.pcapng" > "$dir/b.txt"
cmp -s "$dir/a.txt" "$dir/b.txt"; check "a copy is the same, also from a pipe" $? 0
"$bin" "$dir/a.pcapng" -j > "$dir/a.json"; check "json" $? 0
has "names from TLS" '"to_name":"www.example.com"\|"to_name":"cdn.example.net"\|"to_name":"news.example.org"' "$dir/a.json"
has "programs survive in the file" '"program":"firefox"' "$dir/a.json"
"$bin" "$dir/a.pcapng" -p dns > "$dir/dns.txt"
check "filter" "$(grep -vc ' DNS ' "$dir/dns.txt")" 0
"$bin" "$dir/a.pcapng" -q -w "$dir/b.pcapng" 2>/dev/null; check "does not overwrite" $? 1
head -c 5000 "$dir/a.pcapng" > "$dir/cut"; "$bin" "$dir/cut" -p >/dev/null 2>&1; check "a cut file is an error" $? 1
echo "this is only text, and long enough" > "$dir/x"; "$bin" "$dir/x" -p >/dev/null 2>&1; check "not a capture" $? 1
"$bin" "$dir/missing.pcap" >/dev/null 2>&1; check "missing file" $? 1
"$bin" -p --demo port:x >/dev/null 2>&1; check "bad filter" $? 1
exit $fail
