/*
 *      File DIARYDB.C
 *      A small database of diary entries in one file
 *
 *      Layout (all numbers are 32-bit little endian):
 *
 *        file header   "DGDB", version (1), 8 reserved bytes
 *        record        "DREC", date (YYYYMMDD), length, flags, data...
 *        record        ...
 *
 *      Records are only appended.  Storing a day again appends a new
 *      record and then marks the old one deleted (flag bit 0); removing a
 *      day only marks it.  So the file is never left without the data of
 *      a day: if the program stops between the two steps, the database
 *      holds two records of that day and the later one counts.  A record
 *      cut short at the end of the file is dropped when it is opened.
 *
 *      The index (date -> place in the file) is built by reading the
 *      record headers when the database is opened.  The space of deleted
 *      records is given back by db_compact, which writes a new file and
 *      puts it in the place of the old one.
 */


#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "diarydb.h"

#define HEADERSIZE 16
#define RECHEADER  16
#define VERSION    1
#define F_DELETED  0x0001UL

typedef unsigned long u32;

typedef struct {
    long date;
    long offset;    /* Of the record header */
    long length;    /* Of the data          */
} entry_t;

static FILE *dbfp;
static char dbpath[128];
static entry_t *idx;
static long nidx, maxidx;
static long endpos;     /* End of the records       */
static long deadbytes;  /* Space of deleted records */


/** Helpers ****************************************************************/

static void put32(unsigned char *p, u32 v)
{
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16);
    p[3] = (unsigned char)(v >> 24);
}

static u32 get32(const unsigned char *p)
{
    return p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static void makeheader(unsigned char *h, long date, long length, u32 flags)
{
    memcpy(h, "DREC", 4);
    put32(h + 4, (u32)date);
    put32(h + 8, (u32)length);
    put32(h + 12, flags);
}

/* Write to the disk, not only to the buffers of the C library and DOS */

static int flushfile(FILE *fp)
{
    if (fflush(fp) != 0) return -1;
    fsync(fileno(fp));
    return 0;
}

/* Binary search: the index of date, or -(place to insert) - 1 */

static long search(long date)
{
    long lo = 0, hi = nidx - 1;

    while (lo <= hi) {
        long mid = (lo + hi) / 2;

        if (idx[mid].date == date) return mid;
        if (idx[mid].date < date) lo = mid + 1;
        else hi = mid - 1;
    }
    return -lo - 1;
}

/* Enter a record in the index; an older record of the date becomes dead */

static int setindex(long date, long offset, long length)
{
    long i = search(date);

    if (i >= 0) {
        deadbytes += RECHEADER + idx[i].length;
        idx[i].offset = offset;
        idx[i].length = length;
        return 0;
    }
    i = -i - 1;
    if (nidx >= maxidx) {
        long newmax = maxidx ? maxidx * 2 : 256;
        entry_t *p = (entry_t *)realloc(idx, newmax * sizeof(entry_t));

        if (p == NULL) return -1;
        idx = p;
        maxidx = newmax;
    }
    memmove(idx + i + 1, idx + i, (nidx - i) * sizeof(entry_t));
    idx[i].date = date;
    idx[i].offset = offset;
    idx[i].length = length;
    nidx++;
    return 0;
}

static int markdeleted(long offset)
{
    unsigned char flags[4];

    put32(flags, F_DELETED);
    if (fseek(dbfp, offset + 12, SEEK_SET) != 0) return -1;
    if (fwrite(flags, 1, 4, dbfp) != 4) return -1;
    return flushfile(dbfp);
}


/** Open and close *********************************************************/

int db_open(const char *path)
{
    unsigned char h[RECHEADER];
    long size, pos;

    db_close();
    strncpy(dbpath, path, sizeof(dbpath) - 1);
    nidx = 0;
    deadbytes = 0;

    dbfp = fopen(dbpath, "r+b");
    if (dbfp == NULL) {                 /* A new database */
        dbfp = fopen(dbpath, "w+b");
        if (dbfp == NULL) return -1;
        memset(h, 0, sizeof(h));
        memcpy(h, "DGDB", 4);
        put32(h + 4, VERSION);
        if (fwrite(h, 1, HEADERSIZE, dbfp) != HEADERSIZE ||
            flushfile(dbfp) != 0) {
            fclose(dbfp);
            dbfp = NULL;
            return -1;
        }
        endpos = HEADERSIZE;
        return 0;
    }

    if (fread(h, 1, HEADERSIZE, dbfp) != HEADERSIZE ||
        memcmp(h, "DGDB", 4) != 0 || get32(h + 4) != VERSION) {
        fclose(dbfp);                   /* Not a diary database */
        dbfp = NULL;
        return -1;
    }
    fseek(dbfp, 0, SEEK_END);
    size = ftell(dbfp);

    /* Read the record headers; the last valid record ends the file */

    for (pos = HEADERSIZE; pos + RECHEADER <= size; ) {
        long date, length;
        u32 flags;

        if (fseek(dbfp, pos, SEEK_SET) != 0 ||
            fread(h, 1, RECHEADER, dbfp) != RECHEADER) break;
        date = (long)get32(h + 4);
        length = (long)get32(h + 8);
        flags = get32(h + 12);
        if (memcmp(h, "DREC", 4) != 0 || length < 0 ||
            length > DB_MAXRECORD || pos + RECHEADER + length > size) break;
        if (flags & F_DELETED) deadbytes += RECHEADER + length;
        else if (setindex(date, pos, length) != 0) {
            fclose(dbfp);
            dbfp = NULL;
            return -1;
        }
        pos += RECHEADER + length;
    }
    endpos = pos;

    /* A record cut short by a crash would confuse the next append */

    if (endpos < size) {
        fflush(dbfp);
        ftruncate(fileno(dbfp), endpos);
    }
    return 0;
}

void db_close(void)
{
    if (dbfp == NULL) return;
    if (deadbytes > 32768L && deadbytes > endpos - deadbytes) db_compact();
    if (dbfp != NULL) fclose(dbfp);
    dbfp = NULL;
    free(idx);
    idx = NULL;
    nidx = maxidx = 0;
}


/** Queries ****************************************************************/

long db_count(void)
{
    return nidx;
}

long db_date(long i)
{
    return (i >= 0 && i < nidx) ? idx[i].date : 0;
}

long db_neighbour(long date, int direction)
{
    long i = search(date);

    if (direction < 0) {
        i = (i >= 0) ? i - 1 : -i - 2;
        return (i >= 0) ? idx[i].date : 0;
    }
    i = (i >= 0) ? i + 1 : -i - 1;
    return (i < nidx) ? idx[i].date : 0;
}

int db_get(long date, unsigned char **data, long *len)
{
    long i = search(date);
    unsigned char *p;

    if (i < 0) return 0;
    if (dbfp == NULL) return -1;
    p = (unsigned char *)malloc(idx[i].length + 1);
    if (p == NULL) return -1;
    if (fseek(dbfp, idx[i].offset + RECHEADER, SEEK_SET) != 0 ||
        (long)fread(p, 1, idx[i].length, dbfp) != idx[i].length) {
        free(p);
        return -1;
    }
    p[idx[i].length] = '\0';
    *data = p;
    *len = idx[i].length;
    return 1;
}


/** Changes ****************************************************************/

int db_put(long date, const unsigned char *data, long len)
{
    unsigned char h[RECHEADER];
    long i, old = -1;

    if (dbfp == NULL || len < 0 || len > DB_MAXRECORD) return -1;

    /* First the new record ... */

    makeheader(h, date, len, 0);
    if (fseek(dbfp, endpos, SEEK_SET) != 0 ||
        fwrite(h, 1, RECHEADER, dbfp) != RECHEADER ||
        (long)fwrite(data, 1, len, dbfp) != len || flushfile(dbfp) != 0) {
        fflush(dbfp);
        ftruncate(fileno(dbfp), endpos);    /* Take the piece away */
        return -1;
    }

    /* ... then the old one is marked deleted */

    i = search(date);
    if (i >= 0) old = idx[i].offset;
    if (setindex(date, endpos, len) != 0) return -1;
    endpos += RECHEADER + len;
    if (old >= 0) markdeleted(old);     /* If it fails, the new one wins */
    return 0;
}

int db_delete(long date)
{
    long i = search(date);

    if (i < 0) return 0;
    if (dbfp == NULL || markdeleted(idx[i].offset) != 0) return -1;
    deadbytes += RECHEADER + idx[i].length;
    memmove(idx + i, idx + i + 1, (nidx - i - 1) * sizeof(entry_t));
    nidx--;
    return 0;
}

/* Write the live records to a new file, then swap the files:     */
/* DIARY.DB -> DIARY.BAK, DIARY.TMP -> DIARY.DB, remove DIARY.BAK */

int db_compact(void)
{
    char tmppath[sizeof(dbpath)], bakpath[sizeof(dbpath)], *dot;
    unsigned char h[RECHEADER], *buf;
    long *offsets, pos = HEADERSIZE, i;
    FILE *tmp;

    if (dbfp == NULL) return -1;
    strcpy(tmppath, dbpath);
    dot = strrchr(tmppath, '.');
    if (dot == NULL || strchr(dot, '/') || strchr(dot, '\\'))
        dot = tmppath + strlen(tmppath);
    strcpy(bakpath, tmppath);
    strcpy(dot, ".TMP");
    strcpy(bakpath + (dot - tmppath), ".BAK");

    offsets = (long *)malloc((nidx + 1) * sizeof(long));
    buf = (unsigned char *)malloc(DB_MAXRECORD);
    tmp = fopen(tmppath, "wb");
    if (offsets == NULL || buf == NULL || tmp == NULL) goto fail;

    memset(h, 0, sizeof(h));
    memcpy(h, "DGDB", 4);
    put32(h + 4, VERSION);
    if (fwrite(h, 1, HEADERSIZE, tmp) != HEADERSIZE) goto fail;
    for (i = 0; i < nidx; i++) {
        if (fseek(dbfp, idx[i].offset + RECHEADER, SEEK_SET) != 0 ||
            (long)fread(buf, 1, idx[i].length, dbfp) != idx[i].length)
            goto fail;
        makeheader(h, idx[i].date, idx[i].length, 0);
        if (fwrite(h, 1, RECHEADER, tmp) != RECHEADER ||
            (long)fwrite(buf, 1, idx[i].length, tmp) != idx[i].length)
            goto fail;
        offsets[i] = pos;
        pos += RECHEADER + idx[i].length;
    }
    if (flushfile(tmp) != 0 || fclose(tmp) != 0) {
        tmp = NULL;
        goto fail;
    }
    tmp = NULL;

    fclose(dbfp);
    dbfp = NULL;
    remove(bakpath);
    if (rename(dbpath, bakpath) != 0) goto reopen;
    if (rename(tmppath, dbpath) != 0) {
        rename(bakpath, dbpath);        /* Put the old file back */
        goto reopen;
    }
    remove(bakpath);
    dbfp = fopen(dbpath, "r+b");
    if (dbfp == NULL) goto fail;
    for (i = 0; i < nidx; i++) idx[i].offset = offsets[i];
    endpos = pos;
    deadbytes = 0;
    free(offsets);
    free(buf);
    return 0;

reopen:
    dbfp = fopen(dbpath, "r+b");
fail:
    if (tmp != NULL) fclose(tmp);
    remove(tmppath);
    free(offsets);
    free(buf);
    return -1;
}
