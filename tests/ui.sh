#!/bin/sh
# Presses keys in tmux and looks at the screen. Needs tmux; every scene has a
# server of its own, so they run side by side.
bin=$(readlink -f "$1") dir=$(mktemp -d)
export ASAN_OPTIONS=detect_leaks=0 HOME="$dir"
"$bin" --demo -q -c 3000 -w "$dir/f.pcapng" 2>/dev/null

scene() ( # name, program arguments; the steps come from standard input
    n=$1 args=$2 s="dcprobe-$$-$1" fail=0
    cd "$dir" || exit 1
    tmux -L "$s" new-session -d -x 130 -y 40 "env LANG=C.UTF-8 $bin $args 2>$n.err; echo rc=\$? >$n.rc"
    sleep 1.5
    while read -r what arg; do
        case $what in
        key) tmux -L "$s" send-keys "$arg"; sleep 0.5 ;;
        type) tmux -L "$s" send-keys -l "$arg"; sleep 0.5 ;;
        size) tmux -L "$s" resize-window -x "${arg% *}" -y "${arg#* }"; sleep 0.6 ;;
        see|not)
            i=0
            while :; do
                tmux -L "$s" capture-pane -p > "$n.txt"
                if grep -q -- "$arg" "$n.txt"; then got=see; else got=not; fi
                [ $got = "$what" ] || [ $i -ge 20 ] && break
                i=$((i + 1)); sleep 0.2
            done
            [ $got = "$what" ] || { echo "FAIL  $n: $what '$arg'"; cat "$n.txt"; fail=1; } ;;
        esac
    done
    tmux -L "$s" send-keys Escape; sleep 0.2; tmux -L "$s" send-keys q; sleep 1
    [ "$(cat "$n.rc" 2>/dev/null)" = rc=0 ] || { echo "FAIL  $n: did not end well"; head -20 "$n.err"; fail=1; }
    tmux -L "$s" kill-server 2>/dev/null
    [ $fail = 0 ] && echo "ok    $n"
    exit $fail
)

p=""
scene filter "f.pcapng" <<'X' & p="$p $!"
see Conversations
key /
type firefox !dns
key Enter
see filter: firefox !dns
see Conversations [0-9]* of
key /
key C-u
type nosuchthing
see Nothing matches the filter
key Escape
not Nothing matches
X
scene packets "f.pcapng" <<'X' & p="$p $!"
key 2
see Fields
key f
type openssh
key Enter
see Found
key s
see SSH with
key x
see 53 53 48
key Escape
key w
key C-u
type out.pcapng
key Enter
see Saved 3000 packets
key w
key C-u
type out.pcapng
key Enter
see exists already
key R
key C-u
type out.json
key Enter
see Report about
X
scene views "f.pcapng" <<'X' & p="$p $!"
key 3
see Talked with
key Tab
key Enter
see filter: host:
key Escape
key 4
see What does it mean
key e
see findings only
key Enter
see Story of the conversation
key ?
see Moving around
key Escape
key z
not Findings
key Escape
key o
see name first
X
scene mouse "f.pcapng" <<'X' & p="$p $!"
type [<0;20;8M
type [<32;50;8M
type [<0;50;8m
see [0-9]-[0-9][0-9]:
key Escape
not / filter: x
type [<0;30;1M
see Fields
X
scene resize "--demo" <<'X' & p="$p $!"
size 60 16
see Conversations
size 30 8
see too small
size 200 60
see Facts
key 2
size 80 24
see Bytes
key Space
see PAUSED
key Space
see DEMO
key x
see Packets
X
scene explain "f.pcapng" <<'X' & p="$p $!"
key h
see In short
see State:
key Escape
key 4
key e
key a
see Marked as fine
key h
see What does it mean
key Escape
key 2
key Enter
key h
see outermost layer
key Escape
key 3
key h
see owns the connection
X
scene known "--demo --known k" <<'X' & p="$p $!"
key 4
key End
see Learning what is usual
X
scene themes "f.pcapng --ascii" <<'X' & p="$p $!"
key t
see shared (default)
key Down
key Down
key Down
key Enter
see Theme nord, saved for this program
key t
key Down
key Escape
see nord
X
rc=0
[ ! -e "$dir/.config/dc" ] || { echo "FAIL  shared settings were made"; rc=1; }
for i in $p; do wait "$i" || rc=1; done
[ "$(cat "$dir/.config/dcprobe/config")" = "theme = nord" ] || { echo "FAIL  theme was not saved"; rc=1; }
"$bin" "$dir/out.pcapng" -p | wc -l | grep -q '^ *3000$' || { echo "FAIL  saved file"; rc=1; }
grep -q '"packets":3000,' "$dir/out.json" || { echo "FAIL  report"; rc=1; }
grep -q '^watched' "$dir/k" || { echo "FAIL  what is usual was not saved"; rc=1; }
mkdir -p "$dir/.config/dc"; rm "$dir/.config/dcprobe/config"
echo "theme = paper" > "$dir/.config/dc/config"
scene shared "f.pcapng --ascii" <<'X' || rc=1
see paper
key t
key Down
key Down
key s
see Theme shared (midnight), saved for all dc programs
X
[ "$(cat "$dir/.config/dc/config")" = "theme = midnight" ] || { echo "FAIL  theme was not saved for all"; rc=1; }
rm -rf "$dir"
exit $rc
