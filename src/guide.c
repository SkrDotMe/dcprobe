/* What things mean in practice: the texts behind the h key and --explain. */
#define _GNU_SOURCE
#include "dcprobe.h"
#include <ctype.h>
#include <strings.h>

enum { G_STATE, G_SERVICE, G_MEASURE, G_PACKET, G_FIELD, G_WORD, NGROUP };
static const char *group_name[NGROUP] = { "State of a conversation", "Services", "Numbers", "What packets say", "Fields of a packet", "Other words" };

/* what: what it is. care: is it normal, when does it matter. todo: what to try. */
typedef struct { u8 group; const char *names, *what, *care, *todo; } Guide;

static const Guide guide[] = {
    /* ---- states ---- */
    { G_STATE, "open", "Both sides have agreed to talk, and the connection is still up.",
      "Normal. Many programs keep connections open for hours without sending anything, so that the next request is quick.", NULL },
    { G_STATE, "opening", "The first packet has been sent, and the answer has not come yet.",
      "Normal for a moment. If it stays like this for more than a second or two, it usually ends as \"no answer\".", NULL },
    { G_STATE, "finished|done", "Both sides said that they are ready, and the connection was closed properly.", "Normal. This is how most connections end.", NULL },
    { G_STATE, "cut|reset", "One side ended the connection at once, without waiting for the other.",
      "Often harmless: browsers and phones do this to save time. It matters if a program complains at the same moment, or if it happens again and again to the same server.",
      "Look at who cut it. If it was the server, look at its log. If long, quiet connections are cut after the same time, a firewall or a router between is probably forgetting them." },
    { G_STATE, "refused", "The other computer is there and answered at once: nothing is listening on that port.",
      "The network is fine. The service is stopped, listens to another port, or listens only to its own computer (127.0.0.1).",
      "On the other computer, check that the service is running and which port and address it listens to." },
    { G_STATE, "no answer|unanswered", "The opening packet was sent several times, and nothing came back.",
      "Different from refused: here even a \"no\" is missing. The computer is off, the address is wrong, or a firewall throws the packets away without telling.",
      "Try whether anything else on the same computer answers. If something does, suspect a firewall. If nothing does, suspect the address or the computer." },
    { G_STATE, "active", "This protocol does not open or close connections, so dcprobe groups the packets by their addresses.",
      "Normal for name lookups, video, games and ping. A hollow circle means that it has been quiet for half a minute.", NULL },

    /* ---- services ---- */
    { G_SERVICE, "HTTPS", "Web traffic with encryption: pages, and also most apps and updates.",
      "The usual and safe way. Others on the way see which server you talk with and how much, but not what.", NULL },
    { G_SERVICE, "HTTP", "Web traffic without encryption.",
      "Anyone on the way can read and change it. Common and usually fine inside a home network, for example with a printer. On the internet, never type a password into such a page.",
      "Try the same address with https:// in front." },
    { G_SERVICE, "QUIC", "A newer way to carry encrypted web traffic. Large sites and video services use it.", "Normal and as safe as HTTPS.", NULL },
    { G_SERVICE, "TLS", "An encrypted connection on a port that dcprobe does not know by name.", "The content is safe. The name of the server tells what it is about.", NULL },
    { G_SERVICE, "DNS", "Asks a name server which address belongs to a name such as example.com.",
      "Happens before almost everything else, so if this is slow, everything feels slow. The lookups are not encrypted: your network and the name server see the names.", NULL },
    { G_SERVICE, "DNS-TLS", "Name lookups with encryption.", "Normal if you have turned it on. Only the name server sees the names.", NULL },
    { G_SERVICE, "mDNS|LLMNR", "Devices in the same network look for each other by name: printers, televisions, speakers, other computers.",
      "Normal, and stays inside your own network. Every device hears it.", NULL },
    { G_SERVICE, "NetBIOS", "An old way for Windows computers to find each other.", "Harmless in a home network, and rarely needed any more.", NULL },
    { G_SERVICE, "SSDP|WSD", "Devices announce themselves, or look for televisions, printers and media players.", "Normal, and stays inside your own network.", NULL },
    { G_SERVICE, "DHCP|DHCPv6", "The computer asks the router for an address, and renews it from time to time.",
      "Normal when joining a network. If the question repeats without an answer, the computer gets no address and nothing else works.", NULL },
    { G_SERVICE, "NTP", "Sets the clock from the network.", "Normal, a small packet now and then. A wrong clock makes encrypted connections fail.", NULL },
    { G_SERVICE, "ARP", "Asks which network card has an address in the local network.",
      "Normal. Nothing can be sent in the local network before this. The same question again and again means that the device is not there.", NULL },
    { G_SERVICE, "ICMP|ICMPv6", "Messages of the network itself: ping, and notes such as \"cannot be delivered\".", "Normal. IPv6 uses it all the time to find neighbors and routers.", NULL },
    { G_SERVICE, "IGMP", "Tells the router which group broadcasts this computer wants to hear.", "Normal, and stays inside your own network.", NULL },
    { G_SERVICE, "SSH", "A secure command line to another computer. Also carries file copies and git.",
      "Safe. If it comes in from the internet, expect strangers to try passwords all day.", "Allow only keys, not passwords, for logins from the internet." },
    { G_SERVICE, "Telnet", "A command line to another computer without encryption.", "Everything can be read on the way, also the password.", "Use SSH instead." },
    { G_SERVICE, "RDP|VNC", "Shows and controls the screen of another computer.",
      "Fine when you use it yourself. If it comes in from the internet and you did not expect it, find out at once who it is.", "Do not let these in from the internet directly; use a VPN." },
    { G_SERVICE, "WireGuard|OpenVPN|IPsec|ESP|AH", "A VPN: other traffic travels inside, encrypted.",
      "Normal if you use a VPN. dcprobe sees only the tunnel here. Listen to the interface of the VPN to see what is inside.", NULL },
    { G_SERVICE, "GRE|IPv6-in-IPv4", "A tunnel: other packets travel inside, without encryption of its own.", "Used between routers and data centers, rare at home. dcprobe does not open it.", NULL },
    { G_SERVICE, "FTP|TFTP", "An old way to copy files, without encryption.", "The files and the password can be read on the way.", "Use SFTP, which comes with SSH." },
    { G_SERVICE, "SMB", "Shared folders and printers of Windows, NAS devices and Samba.", "Normal inside your own network. It should never go to the internet.", NULL },
    { G_SERVICE, "NFS", "Shared folders between Linux and Unix computers.", "Normal inside your own network, usually without encryption.", NULL },
    { G_SERVICE, "rsync|Git", "Copies files or source code, without encryption on this port.", "Fine for public things.", "For private things use the same tool over SSH or HTTPS." },
    { G_SERVICE, "BitTorrent", "Shares files directly between many computers.", "Talks with a great number of strangers, that is how it works. Fine if you started it.", NULL },
    { G_SERVICE, "Printing", "Sends pages to a printer, or asks how it is doing.", "Normal inside your own network.", NULL },
    { G_SERVICE, "SMTP|SMTPS", "Sends mail.", "Normal for a mail program or a server. Another program that sends mail by itself is worth a look.", NULL },
    { G_SERVICE, "POP3|IMAP", "Reads mail, and may begin without encryption.", "Fine if the connection switches to encryption at the start.", "Set the mail program to use SSL/TLS (ports 995 and 993)." },
    { G_SERVICE, "POP3S|IMAPS", "Reads mail with encryption.", "Normal. Mail programs keep it open to hear about new mail at once.", NULL },
    { G_SERVICE, "MySQL|Postgres|Redis|MongoDB|Memcached", "A database or a cache.",
      "Normal between a program and its own server. It should not be reachable from the internet.", "Let the database listen only to 127.0.0.1 or your own network." },
    { G_SERVICE, "MQTT|MQTTS|AMQP|Kafka", "Passes messages between programs and devices, for example in home automation.", "Normal. MQTT without the S can be read on the way.", NULL },
    { G_SERVICE, "IRC|XMPP", "Chat.", "Normal if you use it. Some malware also takes its orders over IRC, so an unknown program here is worth a look.", NULL },
    { G_SERVICE, "LDAP|LDAPS|Kerberos", "Logins and address books of an organization.", "Normal at work, rare at home.", NULL },
    { G_SERVICE, "SNMP|Syslog", "Network devices are measured, or send their logs.", "Normal where somebody looks after the network. Usually not encrypted.", NULL },
    { G_SERVICE, "STUN", "Finds out how two computers can talk directly, for calls and games.", "Normal when a call begins.", NULL },
    { G_SERVICE, "Proxy", "Web traffic through a middleman.", "Normal if your workplace or you have set it up. If not, find out who has.", NULL },
    { G_SERVICE, "OSPF|VRRP|Link|LLDP", "Routers and switches talk with each other.", "Normal, especially at work. Your computer only happens to hear it.", NULL },
    { G_SERVICE, "TCP|UDP|SCTP", "A connection on a port that dcprobe does not know by name.",
      "Normal, programs may choose any port. The program and the other side tell more than the number.", "Press s in the windows to see what is inside, if it is not encrypted." },

    /* ---- numbers ---- */
    { G_MEASURE, "round trip|delay|rtt|last answer", "The time from a question to the answer. dcprobe measures it from the packets that open the connection.",
      "Under 20 ms is excellent, under 60 ms good. Over 150 ms is noticeable in calls and games. The distance alone takes about 100 ms across an ocean.",
      "If everything has a long delay, compare with your own router: if that is slow too, the problem is in your Wi-Fi." },
    { G_MEASURE, "sent again|resent|retransmission|lossy", "Packets that had to be sent twice, because the first ones did not arrive in time.",
      "Under 1 % is not noticeable. Over 3 % slows transfers clearly, and calls stutter.",
      "Try with a cable instead of Wi-Fi. If the problem goes away, move closer to the router or change the Wi-Fi channel." },
    { G_MEASURE, "sent|received", "All bytes of the conversation, with the headers of the packets. In the list, SENT is from the side that opened the conversation.",
      "Reading web pages receives much more than it sends. A program that sends a lot by itself is making a backup, sharing something, or worth a look.", NULL },
    { G_MEASURE, "usual|new", "Whether this program has talked with this server before, while dcprobe was watching.",
      "New things are normal after updates and installations. A program that you do not know is worth a look.", NULL },
    { G_MEASURE, "content|encrypted|plain", "Whether others on the way can read what is said.",
      "Encrypted content is safe, but the name of the server and the amount of traffic can still be seen.", NULL },
    { G_MEASURE, "lost|packets lost", "Packets that dcprobe itself missed, because the computer was too busy.",
      "The connections did not suffer, but some of what is shown is missing.", "Listen to one interface instead of \"any\", or write to a file with -q -w and look at it afterwards." },

    /* ---- what packets say ---- */
    { G_PACKET, "SYN|open connection", "\"Can we talk?\" The first packet of every TCP connection.", "Normal. Many without an answer: the other side is not there. Many to different ports: somebody is looking for open services.", NULL },
    { G_PACKET, "SYN, ACK|SYN-ACK|accepted", "\"Yes, go ahead.\" The other side accepts the connection.", "Normal. The time between the question and this answer is the round trip.", NULL },
    { G_PACKET, "ACK|received (ACK)", "\"I have received everything up to here.\"", "Normal, and about every third packet is one of these. The story leaves them out.", NULL },
    { G_PACKET, "FIN", "\"I have nothing more to send.\"", "Normal. When both sides have said it, the connection is finished.", NULL },
    { G_PACKET, "RST|connection cut", "\"Stop, this connection is over\", or as an answer to SYN: \"nobody listens here\".",
      "One now and then is normal. As an answer to every SYN it means that the service is not running.", NULL },
    { G_PACKET, "zero window|full", "\"Wait, I cannot take more.\" The program that receives does not read fast enough.",
      "The network is not the problem. The program or its disk is busy.", "Look at what the receiving program is doing, for example with top." },
    { G_PACKET, "TLS hello|hello", "The two sides agree on encryption. The client tells here, in plain text, which server it wants.",
      "Normal. This is where dcprobe reads the names from. If the conversation stops here, the encryption could not be agreed on.", NULL },
    { G_PACKET, "TLS alert|alert", "One side tells about a problem in the encryption, or only that it is closing.", "At the end of a conversation it is a normal goodbye. At the start it means that the connection failed, often because of the certificate.",
      "Check the clock of the computer first. A wrong date makes every certificate fail." },
    { G_PACKET, "TLS handshake|TLS switches to encryption", "The last steps before the encryption begins.", "Normal. After this, only the amount of data can be seen.", NULL },
    { G_PACKET, "QUIC hello|QUIC handshake|QUIC early data|QUIC retry", "Begins an encrypted QUIC connection.", "Normal.", NULL },
    { G_PACKET, "ping request|ping reply|ping", "\"Are you there?\" and \"I am.\"", "Normal. No reply does not prove that a computer is off, because many firewalls block ping.", NULL },
    { G_PACKET, "unreachable|port unreachable|host unreachable|network unreachable|destination unreachable", "A computer or a router on the way could not deliver a packet.",
      "Port unreachable: the computer is there, but nothing listens. Host or network unreachable: the way there is missing.", NULL },
    { G_PACKET, "blocked by a firewall", "A firewall on the way says no, and is polite enough to tell.", "The rule is deliberate. Ask the one who looks after the firewall.", NULL },
    { G_PACKET, "packet too big|packet too big, fragmentation needed", "A packet does not fit through some part of the way, and must be sent in smaller pieces.",
      "Normal with a VPN. If big transfers hang while small ones work, these messages are probably being blocked.", "Try a smaller MTU, for example 1400, on the interface." },
    { G_PACKET, "time to live ran out on the way|hop limit ran out on the way", "The packet passed too many routers and was thrown away.", "Normal when you run traceroute. Otherwise two routers are sending it back and forth.", NULL },
    { G_PACKET, "who has|is at|I have|I am", "Devices in the local network ask and tell which network card has an address.", "Normal.", NULL },

    /* ---- fields ---- */
    { G_FIELD, "Ethernet", "The outermost layer. Carries the packet to the next device in the local network, usually your router.", "The addresses here are those of network cards. They change at every router.", NULL },
    { G_FIELD, "IPv4|IPv6", "Carries the packet across the internet, from one computer to another.", "The addresses here stay the same all the way, except that a home router replaces your own address with its own.", NULL },
    { G_FIELD, "TCP layer", "Makes sure that everything arrives, in the right order.", "What is lost is sent again.", NULL },
    { G_FIELD, "UDP layer", "Sends single packets without checking that they arrive.", "Good when a late packet is useless, as in calls, and for short questions, as in name lookups.", NULL },
    { G_FIELD, "Hops left|TTL", "How many more routers the packet may pass. Each one subtracts one.",
      "Computers begin with 64, 128 or 255, so 57 usually means that the sender is 7 routers away.", NULL },
    { G_FIELD, "Priority|DSCP", "A wish for faster treatment, used for example by calls.", "Most networks ignore it.", NULL },
    { G_FIELD, "Fragments", "Whether the packet is a piece of a larger one.", "\"Don't fragment\" is normal. Real pieces are rare, and some firewalls drop them.", NULL },
    { G_FIELD, "Window", "How much the sender of this packet can still take before the other side has to wait.",
      "0 means \"wait\". The number may have to be multiplied by the window scale that was agreed on in the first packets.", NULL },
    { G_FIELD, "Sequence", "The place of this data in the stream, counted in bytes.", "The same number twice means that the data was sent again. It begins from a random number.", NULL },
    { G_FIELD, "Acknowledges", "Everything before this byte has arrived.", "The same number many times in a row means that a packet is missing.", NULL },
    { G_FIELD, "Flags", "What the packet is for: SYN opens, ACK confirms, PSH says \"give this to the program now\", FIN ends, RST cuts.", "Almost every packet has ACK. Look up a single one with --explain, for example: dcprobe --explain RST", NULL },
    { G_FIELD, "Checksum|Header checksum", "A sum that reveals data that changed on the way.",
      "For packets that this computer sends it is often wrong here, because the network card fills it in only after dcprobe has seen the packet.", NULL },
    { G_FIELD, "From port|To port|port", "Tells which program on the computer the packet belongs to.",
      "Small and well-known numbers are services: 443 is encrypted web, 53 name lookups, 22 SSH. Numbers over 32768 are usually picked at random by the side that connects.", NULL },
    { G_FIELD, "Option|Damaged options", "Extras that both sides agree on when the connection opens: the largest packet, window scale, and ways to recover from losses.", "Normal, and seldom interesting.", NULL },
    { G_FIELD, "Identification|Header length|Total length|Payload length|Flow label|Length|Protocol|Type|Code|Record version|Id|Extension headers",
      "Bookkeeping that the computers need to take the packet apart.", "Seldom interesting when you are looking for a problem.", NULL },
    { G_FIELD, "From|To", "Where the packet comes from and where it goes.", "In the Ethernet layer these are network cards in your own network, in the IP layer computers anywhere.", NULL },
    { G_FIELD, "VLAN", "The number of a virtual network. One cable can carry several networks that do not see each other.", "Normal at work. At home, some internet connections use one.", NULL },
    { G_FIELD, "Question|Answer", "The name that was asked, and the kind of the answer: A is an IPv4 address, AAAA an IPv6 address, CNAME another name, MX a mail server, PTR a name for an address.",
      "Programs ask for A and AAAA at the same time, so an empty answer to one of them is normal.", NULL },
    { G_FIELD, "Asks for", "The name of the server that the client wants, in plain text before the encryption begins.", "Everybody on the way can read it, even though the content is encrypted.", NULL },
    { G_FIELD, "Application protocol", "What will be spoken inside the encryption: h2 is HTTP/2, h3 is HTTP/3.", "Normal.", NULL },
    { G_FIELD, "Cipher suite", "The way of encryption that the server chose.", "Whatever TLS 1.3 offers is good.", NULL },
    { G_FIELD, "Sender device|Sender address|Target device|Target address", "Who asks, and who is being looked for in the local network.", "The device is a network card, the address is its IP address.", NULL },
    { G_FIELD, "Lease time|Offered address|Client device", "The router lends an address to a device for this time.", "The device asks for more time when half of it has gone.", NULL },
    { G_FIELD, "Distance from a reference clock", "How many computers there are between this clock and an exact one.", "1 to 4 is normal, 16 means that the clock has not been set.", NULL },
    { G_FIELD, "Encrypted message", "The content is encrypted, and dcprobe cannot open it.", "That is the point of the encryption.", NULL },
    { G_FIELD, "Data|Body", "The content that the programs sent to each other.", "If it is not encrypted, you can read it in the Bytes window, or press s for the whole conversation.", NULL },
    { G_FIELD, "Packet cut", "Only the beginning of the packet was saved in the file.", "The tool that captured it was told to save less (a snap length). The numbers are still right.", NULL },

    /* ---- words ---- */
    { G_WORD, "conversation", "Everything that two programs say to each other over one connection. The rows of the main list.", "One web page easily makes twenty of them.", NULL },
    { G_WORD, "program", "The program on this computer that owns the connection. A minus sign or \"not known\" means that it could not be found.",
      "The connection was too short, belongs to a container or to the system itself, or the traffic is from a file.", NULL },
    { G_WORD, "story", "The conversation as arrows, the opener on the left. Double arrows are data, thin ones are messages. The number on the left is the time since the previous one.",
      "Look for long times and red arrows. A long time before an answer from the server: the server was thinking.", NULL },
    { G_WORD, "categories|web|names|remote|files|data|local|other", "The colors of the traffic: web is pages and most apps, names are name lookups, remote is SSH, screens and VPN, files is copying and sharing, data is mail and databases, local is the housekeeping of your own network.",
      "They are chosen by port and content. \"other\" is what dcprobe does not recognize.", NULL },
    { G_WORD, "address|IP address", "The number of a computer in the network. Those that begin with 10., 192.168. or 172.16.-172.31. are inside a private network, such as your home.",
      "Large services have thousands of addresses, and one address can serve many names.", NULL },
    { G_WORD, "group|everyone|multicast|broadcast", "Sent to many devices of the local network at once.", "Normal. Devices use it to find each other.", NULL },
    { G_WORD, "a new device", "A device that has no address yet, and asks for one.", "Normal when something joins the network.", NULL },
    { G_WORD, "finding|level", "Something that dcprobe thinks you should know. A square is serious, a triangle a problem, a dot worth knowing.", "Press a on a finding that is fine for you, and it is not shown again.", NULL },
    { G_WORD, "certificate", "Proves that the server is who it says it is.", "It has an expiry date, so a wrong clock or a forgotten renewal breaks the connection.", NULL },
    { G_WORD, "bytes", "The packet exactly as it travelled, two characters for each byte, and the same as text on the right.", "The selected field is highlighted here.", NULL },
};

/* ---- a page of text ------------------------------------------------------ */

void doc_clear(Doc *d)
{
    for (int i = 0; i < d->n; i++) free(d->l[i].s);
    d->n = 0;
}

void doc_add(Doc *d, DocKind kind, const char *fmt, ...)
{
    char b[900];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    if (!b[0]) return;
    if (d->n == d->cap) d->l = xrealloc(d->l, (size_t)(d->cap = d->cap ? d->cap * 2 : 32) * sizeof *d->l);
    d->l[d->n].kind = kind;
    d->l[d->n++].s = xstrdup(b);
}

/* ---- finding an explanation ---------------------------------------------- */

static const Guide *find(int group, const char *word)
{
    size_t l = strlen(word);
    for (int i = 0; l && i < LEN(guide); i++) {
        if (group >= 0 && guide[i].group != group) continue;
        for (const char *p = guide[i].names; p; p = strchr(p, '|') ? strchr(p, '|') + 1 : NULL)
            if (strcspn(p, "|") == l && !strncasecmp(p, word, l)) return &guide[i];
    }
    return NULL;
}

/* The entry with the longest name that the text contains as a word. */
static const Guide *find_in(int group, const char *text)
{
    const Guide *best = NULL;
    size_t bl = 0;
    for (int i = 0; i < LEN(guide); i++) {
        if (guide[i].group != group) continue;
        for (const char *p = guide[i].names; p; p = strchr(p, '|') ? strchr(p, '|') + 1 : NULL) {
            char w[80];
            size_t l = strcspn(p, "|");
            if (l <= bl || l >= sizeof w) continue;
            memcpy(w, p, l);
            w[l] = 0;
            const char *at = stristr(text, w);
            if (!at || (at > text && isalnum((u8)at[-1])) || isalnum((u8)at[l])) continue;
            best = &guide[i];
            bl = l;
        }
    }
    return best;
}

static void put_guide(Doc *d, const Guide *g)
{
    doc_add(d, D_TEXT, "%s", g->what);
    if (g->care) doc_add(d, D_TEXT, "%s", g->care);
    if (g->todo) doc_add(d, D_TODO, "What to do: %s", g->todo);
}

/* For --explain. */
bool guide_word(Doc *d, const char *word)
{
    int seen = 0;
    for (int g = 0; g < NGROUP; g++) {
        const Guide *x = find(g, word);
        if (!x) continue;
        doc_add(d, D_HEAD, "%s (%s)", word, group_name[g]);
        put_guide(d, x);
        seen++;
    }
    const Guide *x = NULL;
    for (int g = 0; !seen && !x && g < NGROUP; g++) x = find_in(g, word);
    if (x) { doc_add(d, D_HEAD, "%.*s", (int)strcspn(x->names, "|"), x->names); put_guide(d, x); }
    return seen || x;
}

void guide_list(Doc *d)
{
    for (int g = 0; g < NGROUP; g++) {
        char b[800] = "";
        size_t l = 0;
        doc_add(d, D_HEAD, "%s", group_name[g]);
        for (int i = 0; i < LEN(guide); i++) {
            if (guide[i].group != g) continue;
            for (const char *p = guide[i].names; p; p = strchr(p, '|') ? strchr(p, '|') + 1 : NULL) {
                int n = (int)strcspn(p, "|");
                if (l + (size_t)n + 4 > sizeof b) { doc_add(d, D_TEXT, "%s,", b); l = 0; }
                l += (size_t)snprintf(b + l, sizeof b - l, "%s%.*s", l ? ", " : "", n, p);
            }
        }
        doc_add(d, D_TEXT, "%s", b);
    }
}

/* ---- commands ------------------------------------------------------------ */

/* Names come from the network. Only harmless characters may end up in a command
   that somebody copies to a shell. */
static bool harmless(const char *s)
{
    if (!*s || *s == '-') return false;
    for (; *s; s++) if (!isalnum((u8)*s) && !strchr(".-_:", *s)) return false;
    return true;
}

/* %h host, %u the same for a URL or host:port, %p port, %a program, %d its process,
   %n the name in the finding. "L:" only if the service is on this computer, "R:" if not. */
bool command_for(const char *tmpl, const Flow *f, const char *text, char *out, size_t size)
{
    char addr[64] = "", host[96] = "", name[128] = "", v[140];
    size_t l = 0;
    bool local = f && S.live && f->lb;
    if (!strncmp(tmpl, "L:", 2)) { if (!local) return false; tmpl += 2; }
    else if (!strncmp(tmpl, "R:", 2)) { if (!f || local) return false; tmpl += 2; }
    if (f) {
        addr_str(&f->b, addr, sizeof addr);
        snprintf(host, sizeof host, "%s", f->name[0] ? f->name : f->hb && f->hb->name[0] ? f->hb->name : addr);
        if (!harmless(host)) snprintf(host, sizeof host, "%s", addr);
    }
    const char *c = text ? strstr(text, ": ") : NULL;
    if (c) snprintf(name, sizeof name, "%.*s", (int)MIN(strcspn(c + 2, " "), sizeof name - 1), c + 2);
    for (; *tmpl; tmpl++) {
        v[0] = *tmpl;
        v[1] = 0;
        if (*tmpl == '%') {
            v[0] = 0;
            tmpl++;
            if (*tmpl == 'h') snprintf(v, sizeof v, "%s", host);
            else if (*tmpl == 'u') snprintf(v, sizeof v, strchr(host, ':') ? "[%s]" : "%s", host);
            else if (*tmpl == 'p' && f && f->bp) snprintf(v, sizeof v, "%d", f->bp);
            else if (*tmpl == 'a' && f) snprintf(v, sizeof v, "%s", f->app);
            else if (*tmpl == 'd' && f && f->pid > 0) snprintf(v, sizeof v, "%d", f->pid);
            else if (*tmpl == 'n') snprintf(v, sizeof v, "%s", name);
            if (*tmpl == 'u' ? !host[0] : !harmless(v)) return false;
        }
        size_t n = strlen(v);
        if (l + n + 1 > size) return false;
        memcpy(out + l, v, n);
        l += n;
    }
    out[l] = 0;
    return l > 0;
}

static void put_commands(Doc *d, const Advice *a, const Flow *f, const char *text)
{
    char c[300];
    for (int i = 0; i < LEN(a->cmd) && a->cmd[i]; i++) {
        if (!command_for(a->cmd[i], f, text, c, sizeof c)) continue;
        bool have = false;
        for (int k = 0; k < d->n; k++) have |= d->l[k].kind == D_CMD && !strcmp(d->l[k].s, c);
        if (!have) doc_add(d, D_CMD, "%s", c);
    }
}

/* ---- pages about what is on the screen ------------------------------------ */

static const char *level(int sev) { return sev == SV_BAD ? "Serious" : sev == SV_WARN ? "A problem" : sev == SV_NOTE ? "Worth knowing" : "Normal"; }

void guide_event(Doc *d, const Event *e, bool title)
{
    if (title) {
        doc_add(d, D_HEAD, "%s", e->text);
        doc_add(d, D_NOTE, "%s%s", e->accepted ? "Marked as fine by you. Otherwise: " : "", level(e->orig));
    }
    doc_add(d, D_TEXT, "%s", e->why->why);
    if (e->why->care) doc_add(d, D_TEXT, "%s", e->why->care);
    if (e->why->todo) doc_add(d, D_TODO, "What to do: %s", e->why->todo);
    put_commands(d, e->why, e->flow, e->text);
}

static void put_delay(Doc *d, const Flow *f)
{
    char b[32];
    double ms = (double)f->rtt / 1e6;
    doc_add(d, D_HEAD, "%s: %s", f->bp == 53 ? "Last answer" : "Round trip", fmt_dur(f->rtt, b, sizeof b));
    doc_add(d, D_TEXT, "%s", ms < 20 ? "Excellent. The other side is near, or in your own network."
            : ms < 60 ? "Good. You will not notice it."
            : ms < 150 ? "Fine for web pages and downloads. A fast game may feel it."
            : ms < 300 ? "Long. Pages open a little slowly, and in calls people begin to talk over each other. Normal if the server is on another continent."
            : "Very long. Everything with this server feels slow. Normal over a satellite; otherwise the network or the server is overloaded.");
}

static void put_loss(Doc *d, const Flow *f)
{
    u64 all = MAX(f->pkts[0] + f->pkts[1], 1);
    double p = 100.0 * f->retr / (double)all;
    doc_add(d, D_HEAD, "Sent again: %u of %llu packets (%.1f %%)", f->retr, (unsigned long long)all, p);
    doc_add(d, D_TEXT, "%s", p < 1 ? "Some loss is normal, and this little is not noticeable." : p < 3 ? "A little more than usual. Large transfers slow down somewhat."
            : "Clearly too many. Transfers are slow, and calls would stutter.");
    if (p >= 3) doc_add(d, D_TODO, "What to do: %s", find(G_MEASURE, "sent again")->todo);
}

static void put_service(Doc *d, const char *svc)
{
    const Guide *g = find(G_SERVICE, svc);
    doc_add(d, D_HEAD, "Service: %s", svc);
    if (!g) g = find(G_SERVICE, "TCP");
    put_guide(d, g);
}

static bool risky(const char *svc) { return !strcmp(svc, "FTP") || !strcmp(svc, "Telnet") || !strcmp(svc, "TFTP"); }

/* shown: a finding that is on the page already. */
void guide_flow(Doc *d, const Flow *f, const Event *shown)
{
    char a[96], b[96], t[32], u[32], v[32];
    flow_label(f, 0, a, sizeof a);
    flow_label(f, 1, b, sizeof b);
    int in = flow_dir(f) < 0;
    doc_add(d, D_HEAD, "In short");
    if (in) doc_add(d, D_TEXT, "%s contacted %s%s%s (%s). It lasted %s, sent %s and received %s.", a, f->app[0] ? f->app : b, f->app[0] ? " on " : "", f->app[0] ? b : "", f->svc,
                    fmt_dur(f->t1 - f->t0, t, sizeof t), fmt_bytes(f->bytes[0], u, sizeof u), fmt_bytes(f->bytes[1], v, sizeof v));
    else doc_add(d, D_TEXT, "%s contacted %s (%s). It lasted %s, sent %s and received %s.", f->app[0] ? f->app : a, b, f->svc,
                 fmt_dur(f->t1 - f->t0, t, sizeof t), fmt_bytes(f->bytes[0], u, sizeof u), fmt_bytes(f->bytes[1], v, sizeof v));
    int n = 0;
    for (int i = S.nev - 1, k = 0; i >= 0 && k < 5000 && n < 4; i--, k++) n += S.ev[i].flow == f && S.ev[i].sev >= SV_NOTE && &S.ev[i] != shown;
    bool failed = f->state == ST_REFUSED || f->state == ST_NOANSWER;
    if (n) doc_add(d, D_NOTE, shown ? "There is more to know about it, see below." : n == 1 ? "There is a finding about it, see below." : "There are findings about it, see below.");
    else if (shown) { }
    else if (!failed && !f->encrypted && f->pay[0] + f->pay[1] && !addr_private(&f->b) && !addr_multi(&f->b) && f->cat != C_DNS && f->cat != C_LAN)
        doc_add(d, D_NOTE, "It works, but it is not encrypted, and it leaves your own network.");
    else if (!failed && risky(f->svc)) doc_add(d, D_NOTE, "It works, but this service is not encrypted. See below.");
    else if (!failed && f->retr * 33 > f->pkts[0] + f->pkts[1]) doc_add(d, D_NOTE, "It works, but many packets get lost. See below.");
    else if (!failed) doc_add(d, D_GOOD, "Nothing here needs your attention.");

    for (int i = S.nev - 1, k = 0, m = 0; i >= 0 && k < 5000 && m < 4; i--, k++) {
        const Event *e = &S.ev[i];
        if (e->flow != f || e->sev < SV_NOTE || e == shown) continue;
        m++;
        guide_event(d, e, true);
    }
    const Guide *g = find(G_STATE, state_name[f->state]);
    if (g) { doc_add(d, D_HEAD, "State: %s", state_name[f->state]); put_guide(d, g); }
    put_service(d, f->svc);
    if (f->pay[0] + f->pay[1]) {
        doc_add(d, D_HEAD, "Can others read it?");
        if (f->tlsver) doc_add(d, D_TEXT, "No, it is encrypted (%s). %s", tls_ver(f->tlsver), f->tlsver == 0x0304 ? "This is the newest version." : f->tlsver == 0x0303 ? "This version is still good." : "But this version is old and has known weaknesses.");
        else if (f->encrypted) doc_add(d, D_TEXT, "No, it is encrypted.");
        else doc_add(d, D_TEXT, "Yes, it is not encrypted. %s", addr_private(&f->b) || addr_multi(&f->b) ? "It stays inside your own network, so usually this is fine." : "Everybody on the way can read it.");
    }
    if (f->rtt) put_delay(d, f);
    if (f->retr) put_loss(d, f);
    if (S.live && !f->app[0]) { doc_add(d, D_HEAD, "Program: not known"); doc_add(d, D_TEXT, "%s", find(G_WORD, "program")->care); }
}

/* A line of the story, or what a packet says. */
void guide_packet(Doc *d, const char *text, const Flow *f)
{
    const Guide *g = find_in(G_PACKET, text);
    doc_add(d, D_HEAD, "%s", text);
    if (g) put_guide(d, g);
    else if (!strncmp(text, "sent again", 10)) put_guide(d, find(G_MEASURE, "sent again"));
    else if (!strcmp(text, "encrypted") || !strncmp(text, "Encrypted data", 14)) doc_add(d, D_TEXT, "Content that only the two programs can read. dcprobe sees the amount and the time.");
    else if (f && !strcmp(f->svc, "DNS")) doc_add(d, D_TEXT, "%s", !strncmp(text, "Where is", 8) ? "The question. A program wants to connect to this name and needs its address first."
                                                    : "The answer. The program can now connect to that address. dcprobe uses these to show names instead of numbers.");
    else doc_add(d, D_TEXT, "Content that the two programs send to each other. Press s to read the whole conversation%s.", f && f->encrypted ? "; most of it is encrypted" : "");
}

/* layer: the heading above the field, or the field itself. */
void guide_field(Doc *d, const char *text, const char *layer)
{
    char k[140];
    bool top = text == layer;
    const Guide *g = NULL;
    snprintf(k, sizeof k, "%.*s", (int)strcspn(text, top ? ",:" : ":,("), text);
    size_t l = strlen(k);
    while (l && k[l - 1] == ' ') k[--l] = 0;
    doc_add(d, D_HEAD, "%s", text);
    if (top) {
        char w[160];
        snprintf(w, sizeof w, "%s layer", k);
        g = find(G_FIELD, w);
        if (!g) g = find(G_FIELD, k);
        if (!g) g = find(G_SERVICE, k);
    } else {
        g = find(G_FIELD, k);
        if (!g && !strncmp(k, "Option", 6)) g = find(G_FIELD, "Option");
        if (!g) g = find_in(G_PACKET, text);
    }
    if (g) put_guide(d, g);
    else doc_add(d, D_TEXT, "A detail of this layer:");
    if (!top && layer) {
        snprintf(k, sizeof k, "%.*s", (int)strcspn(layer, ",:"), layer);
        const Guide *p = find(G_SERVICE, k);
        if (!g && p) doc_add(d, D_TEXT, "%s", p->what);
        doc_add(d, D_NOTE, "In the layer: %s", layer);
    }
}

void guide_service(Doc *d, const char *svc) { put_service(d, svc); }

void guide_topic(Doc *d, const char *title, const char *word)
{
    const Guide *g = find(G_WORD, word);
    if (!g) g = find(-1, word);
    doc_add(d, D_HEAD, "%s", title);
    if (g) put_guide(d, g);
}
