/* Findings that the user has marked as fine. They stay in the journal, but are
   not told again. */
#define _GNU_SOURCE
#include "dcprobe.h"
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#define HEADER "# dcprobe: findings that are fine here. Remove a line to hear about it again."
#define MAX_ITEMS 5000

static char **items;
static int nitems, capitems;
static char path[400];

/* The kind and the text without the number in the end that changes every time:
   "Slow name lookup: example.com (640 ms)", "... again and again (every 60 s)". */
void event_ident(const char *kind, const char *text, char *out, size_t size)
{
    int l = (int)strlen(text);
    const char *p = strrchr(text, '(');
    if (p > text && text[l - 1] == ')' && ((p[1] >= '0' && p[1] <= '9') || !strncmp(p + 1, "every ", 6))) l = (int)(p - text) - 1;
    snprintf(out, size, "%s\t%.*s", kind, l, text);
}

static int item_find(const char *id)
{
    for (int i = 0; i < nitems; i++) if (!strcmp(items[i], id)) return i;
    return -1;
}

static void item_add(const char *id)
{
    if (nitems >= MAX_ITEMS || item_find(id) >= 0) return;
    if (nitems == capitems) items = xrealloc(items, (size_t)(capitems = capitems ? capitems * 2 : 32) * sizeof *items);
    items[nitems++] = xstrdup(id);
}

static void item_drop(const char *id)
{
    int i = item_find(id);
    if (i < 0) return;
    free(items[i]);
    memmove(items + i, items + i + 1, (size_t)(--nitems - i) * sizeof *items);
}

static bool load(void)
{
    char line[500];
    FILE *f = fopen(path, "re");
    if (!f) return errno == ENOENT;
    bool ok = true, first = true;
    while (ok && fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        if (first) ok = !strcmp(line, HEADER);
        else if (line[0] && line[0] != '#') item_add(line);
        first = false;
    }
    ok = ok && !ferror(f);
    fclose(f);
    return ok;
}

/* False: the file is something else, or cannot be read. */
bool accept_open(const char *file)
{
    if ((size_t)snprintf(path, sizeof path, "%s", file) < sizeof path && load()) return true;
    path[0] = 0;
    return false;
}

bool accept_kept(void) { return path[0] != 0; }

bool accepted(const char *kind, const char *text)
{
    char id[400];
    if (!nitems) return false;
    event_ident(kind, text, id, sizeof id);
    return item_find(id) >= 0;
}

static bool save(void)
{
    char tmp[440];
    snprintf(tmp, sizeof tmp, "%s.%d", path, (int)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    FILE *f = fd < 0 ? NULL : fdopen(fd, "w");
    if (!f) { if (fd >= 0) close(fd); return false; }
    fputs(HEADER "\n", f);
    for (int i = 0; i < nitems; i++) fprintf(f, "%s\n", items[i]);
    bool ok = !ferror(f);
    if (fclose(f)) ok = false;
    if (ok && !rename(tmp, path)) return true;
    unlink(tmp);
    return false;
}

/* Marks the finding and all like it, or takes the mark away. False: not saved. */
bool accept_set(const Event *e, bool fine)
{
    char id[400], x[400];
    event_ident(e->kind, e->text, id, sizeof id);
    bool ok = !path[0] || load();                           /* another dcprobe may have added something */
    if (fine) item_add(id); else item_drop(id);
    for (int i = 0; i < S.nev; i++) {
        Event *q = &S.ev[i];
        if (q->orig < SV_NOTE || q->accepted == fine) continue;
        event_ident(q->kind, q->text, x, sizeof x);
        if (strcmp(x, id)) continue;
        q->accepted = fine;
        q->sev = fine ? SV_INFO : q->orig;
        if (fine) S.findings--; else S.findings++;
    }
    return ok && (!path[0] || save());
}
