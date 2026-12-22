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

# The report
"$bin" "$dir/a.pcapng" --report > "$dir/r.json"; check "report" $? 0
has "the report counts every packet" '"totals":{.*"packets":1500,' "$dir/r.json"
has "programs in the report" '{"name":"firefox","conversations":' "$dir/r.json"
has "findings in the report" '"kind":"refused".*"program":"firefox"' "$dir/r.json"
"$bin" "$dir/a.pcapng" --report app:firefox > "$dir/f.json"
check "a filter limits the report" "$(sed -n '/^"programs"/,/^]/p' "$dir/f.json" | grep -c '^{')" 1
"$bin" "$dir/a.pcapng" --report nosuchthing > "$dir/n.json"; check "an empty report" $? 0
if command -v python3 >/dev/null; then
    for f in r f n; do python3 -m json.tool "$dir/$f.json" >/dev/null; check "$f.json is JSON" $? 0; done
fi

# What is usual: learn from a file, forget one server, and see it told as new
k="$dir/known"
"$bin" "$dir/a.pcapng" --known "$k" -j > "$dir/k.json"; check "learning" $? 0
check "nothing is new while learning" "$(grep -c 'first time' "$dir/k.json")" 0
has "a server is remembered" "^out	git	example.dev	20" "$k"
check "only for the user" "$(stat -c %a "$k")" 600
sed -i 's/^watched.*/watched	3600/; /	git	/s/example.dev/example.org/' "$k"
"$bin" "$dir/a.pcapng" --known "$k" -j > "$dir/k.json"
has "a new server is told" 'git connected to git.example.dev for the first time' "$dir/k.json"
check "the others are usual" "$(grep -c 'first time' "$dir/k.json")" 1
"$bin" "$dir/a.pcapng" --known "$k" -j > "$dir/k.json"
check "and only once" "$(grep -c 'first time' "$dir/k.json")" 0
sed -i '/	git	/d' "$k"
"$bin" "$dir/a.pcapng" --known "$k" -j is:new > "$dir/k.json"
has "a new program is told" 'git uses the network for the first time' "$dir/k.json"
check "is:new" "$(grep '"conversation"' "$dir/k.json" | grep -vc '"program":"git"')" 0
{ head -1 "$k"; echo "watched	3600"; i=0; while [ $i -lt 40 ]; do echo "out	git	s$i.test	$(date +%F)"; i=$((i + 1)); done; echo "out	apt	old.test	2020-01-01"; echo "bad	line"; } > "$k.2"
"$bin" "$dir/a.pcapng" --known "$k.2" -j > "$dir/k.json"
check "no list for a program with many servers" "$(grep -c '^out	git	' "$k.2")" 1
has "marked as many" '^out	git	\*	' "$k.2"
check "old ones are forgotten" "$(grep -c 'old.test' "$k.2")" 0
echo precious > "$dir/mine"; "$bin" "$dir/a.pcapng" --known "$dir/mine" -p >/dev/null 2>&1; check "not a file of ours" $? 1
check "and it is left alone" "$(cat "$dir/mine")" precious
HOME="$dir" XDG_STATE_HOME= "$bin" "$dir/a.pcapng" -p >/dev/null; [ ! -e "$dir/.local" ]; check "a capture file is not learned unasked" $? 0
exit $fail
