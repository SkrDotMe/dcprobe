# dcprobe

See what your computer talks about on the network. A packet analyzer for the
Linux terminal that starts from conversations, not from packets. Written in
plain C with nothing but libc.

![Traffic over time, findings, the conversations and the story of one of them](screenshots/main.png)

Wireshark and tcpdump show packets, and you work out what they mean. dcprobe
begins at the other end:

* **Conversations** are the main list: which program talks with whom, by name,
  about what, how much and when.
* **The story** draws the selected conversation as arrows between the two
  sides, in plain words. A thousand data packets are one arrow, and pauses and
  packets that had to be sent again stand out.
* **Findings** tell about problems without being asked: refused and unanswered
  connections, failing or slow name lookups, passwords sent without
  encryption, old TLS, lost packets, port scans. The journal explains each one
  and what to do about it.
* **What is new.** dcprobe learns which programs talk with whom, and tells when
  a program uses the network for the first time, connects somewhere it never
  has, or gets a visitor that it has not had.
* **Names, not numbers.** They come from the traffic itself: DNS replies, TLS
  and QUIC hellos, HTTP. dcprobe never sends anything to the network.
* **Drag over the traffic** to see only what happened then.
* **Packets are still there**, with all fields and bytes, when you need them.

![The packets of a conversation with fields and bytes](screenshots/packets.png)

![The journal explains a finding](screenshots/journal.png)

The names and addresses in the screenshots are made up (`dcprobe --demo`).

## Build

You need Linux, a C compiler (GCC or Clang) and make. There are no other
dependencies: no libpcap, no ncurses, no kernel headers.

```sh
make
sudo make install     # optional, installs to /usr/local
```

Without make: `cc -O2 -o dcprobe src/*.c`. `make static` builds
`dcprobe-static`, one file that runs on any distribution with the same
processor architecture, if the static libc is installed.

### Optional: libraries for testing

**You can skip this.** Building with `make`, installing and using dcprobe do not need it.
Only `make test` and `make debug` use AddressSanitizer and
UndefinedBehaviorSanitizer, which look for memory errors. If the linker then says
`cannot find libasan.so`, install them:

| System | Command |
|---|---|
| Fedora, RHEL, Rocky, Alma | `sudo dnf install libasan libubsan` |
| Debian, Ubuntu | `sudo apt install build-essential`, which has them |

## Usage

```sh
dcprobe --demo                # try it, no root needed
sudo dcprobe                  # watch the network
sudo dcprobe -i any           # all interfaces
dcprobe capture.pcap          # open a file from tcpdump or Wireshark
sudo dcprobe -w day.pcapng    # watch and write to a file
sudo dcprobe -p dns           # one line per packet, like tcpdump
sudo dcprobe -j > log.json    # events and conversations as JSON, like Zeek
dcprobe day.pcapng --report > report.json   # one JSON report about everything
sudo timeout 60 dcprobe --report app:firefox   # what did Firefox do in a minute?
ssh host sudo tcpdump -Uw - 'not port 22' | dcprobe -r -
```

| Option | Meaning |
|---|---|
| `-i`, `--interface NAME` | interface to listen to, `any` is all; default is the one that leads to the internet |
| `-r`, `--read FILE` | read pcap or pcapng, `-` is standard input |
| `-w`, `--write FILE` | also write the packets to a pcapng file |
| `-p`, `--print` | one line per packet; default without a terminal |
| `-j`, `--json` | one JSON object per event and conversation |
| `--report` | one JSON report about everything, at the end |
| `-c`, `--count N` | stop after N packets, with `-p`, `-j`, `-q` or `--report` |
| `-q`, `--quiet` | only write, with `-w` |
| `-m`, `--memory MB` | memory for packets, the oldest are dropped (default 256) |
| `-t`, `--theme NAME`, `--themes` | color theme, list of themes |
| `--known FILE`, `--no-known` | where to remember what is usual, or do not remember |
| `-l`, `--list` | list the interfaces |
| `--demo` | made-up traffic |
| `--colors N` | `0`, `16`, `256` or `24bit`; normally detected |
| `--ascii`, `--no-mouse` | plain ASCII drawing, leave the mouse to the terminal |

| Key | Action |
|---|---|
| `1` `2` `3` `4` | Overview, Packets, Who, Journal |
| `Tab`, `z` | next window, one window on the whole screen |
| `Enter`, `Esc` | closer look, one step back |
| `/` | filter |
| `f`, `n` | find text in the bytes, next hit |
| `s` | content of the conversation, `x` there shows hex |
| `o`, `r` | order of the conversations, reversed |
| `+` `-` | longer or shorter time in the traffic window |
| `e` | journal: only findings |
| `w` | save the shown packets |
| `R` | write a JSON report about the shown conversations |
| `Space` | pause; packets during the pause are not kept |
| `i`, `t` | interface, theme |
| `x`, `?`, `q` | forget everything, help, quit |

The mouse works too: click windows, rows, column headings and tabs,
double-click for `Enter`, drag over the traffic. Hold `Shift` to select text
in most terminals.

### Filter

Words separated by spaces must all match. `!` means not, `|` means or.

| Filter | Shows |
|---|---|
| `github` | anything with this text: name, program, service, address |
| `firefox !https` | Firefox, except HTTPS |
| `dns\|quic` | either |
| `app:ssh` `host:example.com` `proto:udp` | only that column |
| `host:10.0.0.0/8` `port:443` `port<1024` | network, port |
| `bytes>1M` `time>10` | large, long (seconds) |
| `is:failed` | also `open`, `done`, `refused`, `cut`, `unanswered`, `in`, `out`, `slow`, `encrypted`, `plain`, `lossy`, `new` |

### Report

`--report` writes one JSON object when the file ends or you stop with `Ctrl-C`;
`R` does the same in the windows. It has the totals, the findings with
explanations, every program with the hosts it talked with most, the 100 largest
hosts, the services, and the 50 largest conversations. A filter limits all of it.
Use `-j` when you want every conversation.

```sh
dcprobe day.pcapng --report | jq -r '.programs[] | "\(.name) \(.bytes_received)"'
```

`bytes_sent` and `bytes_received` are as seen from this computer. A `name` that
is not known is `null`.

## What is new

For the first hour of watching, in one or many runs, dcprobe only learns. After
that the findings tell about things seen for the first time, and `is:new` shows
those conversations.

* Servers are remembered by the owner of the name, `example.com` for
  `www.example.com`, and those without a name by their network.
* A program that talks with more than 30 of them, such as a browser, is
  remembered only as one that talks with anybody. New servers of it are not told,
  and the list is thrown away.
* The servers that a new program contacts in its first ten minutes are in the
  journal, but not in the findings.
* What has not been seen in 180 days is forgotten.
* Only conversations whose program is found can be compared, so very short ones
  may be missed. What happened during the hour of learning counts as usual.

The memory is `~/.local/state/dcprobe/known`, a text file that only you can
read. **It tells which servers your programs use.** Delete it to begin again. To
turn this off, use `--no-known`, or put `known = off` in `~/.config/dcprobe/config`.

Capture files are compared only with `--known FILE`, because they are often from
another computer. That also learns from them.

## Themes

Press `t` and go through them with the arrow keys. `Enter` keeps the one on the
screen, `Esc` brings the old one back. It is saved in
`~/.config/dcprobe/config`.

![The same moment in twelve themes](screenshots/themes.jpg)

| Theme | |
|---|---|
| `default` | the original dcprobe colors, on dark blue |
| `midnight` | dark blue with clear colors |
| `nord`, `gruvbox`, `dracula`, `solarized`, `tokyo-night`, `catppuccin`, `rose-pine` | the well-known palettes |
| `ember` | glowing reds and yellows |
| `paper`, `snow` | light: warm and cool |
| `green`, `amber` | old monitors |
| `contrast` | strong colors on black, the easiest to read |
| `colorblind` | nothing depends on telling red from green |
| `mono` | grays only |
| `terminal` | the 16 colors and the background of your terminal |
| `aurora`, `forest`, `candy`, `lagoon`, `neon`, `fjord`, `harvest` | more colorful ones |
| `slate`, `teletext` | calm grays; bright colors on black, like on an old TV |

## Settings shared by the dc programs

This is optional. If you make the file `~/.config/dc/config`, all dc programs that
know it take their theme from there, and choosing one in any of them changes it for
all:

```ini
theme = nord
background = theme   # or terminal: leave the background alone
color = auto         # or none, 16, 256, true
mouse = yes
ascii = no
```

A theme on the command line or in the configuration file of dcprobe goes before
it. Your own themes can be in `~/.config/dc/themes/NAME.theme`, with lines such as
`background = #101418`; the names of the colors are in `dckit.h`.

## Root rights

Linux lets only root listen to the network. dcprobe starts with `sudo`, opens
the capture in a small helper process, and gives up its own rights before it
looks at the first packet. The code that reads packets runs as your own user,
so files it saves belong to you. The helper keeps the rights to change the
interface and to find out which program owns a connection, and never handles
packets.

Everything in a capture can be private. Only listen to networks where you are
allowed to.

## Good to know

* The names of programs are known for live traffic of this computer, not for
  containers or other machines. Very short connections can end before the
  program is found. Files that dcprobe writes remember the programs, and other
  tools can read the files as usual.
* Encrypted content stays encrypted; only the name of the server is readable,
  and not even that with Encrypted Client Hello.
* Fragmented IP packets are shown one by one and not put together. Tunnels
  (GRE, VXLAN) are not opened.
* `-i any` can show a packet several times when it passes several interfaces,
  for example with containers.
* A long run keeps the newest packets, 256 MB by default.

## Tests

```sh
make -j4 test
```

runs known answers for the parsers and the crypto, damaged packets, the
command line and the windows (needs tmux), all with address and undefined
behavior sanitizers.

## License

MIT
