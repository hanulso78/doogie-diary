/* File DIARY.C: A diary in the style of Doogie Howser's journal
 *
 * The look follows https://github.com/craigburke/doogie-journal: an indigo
 * screen, white text, a teal title box with a black shadow on two white
 * rules, and an entry that begins with the date followed by "... ".
 *
 * The entries, one per day, are kept in one file DIARY.DB in the current
 * directory (see DIARYDB.C); the text is in Johab, the code of the
 * library.  Entries of the first versions of this program, one file per
 * day in DIARY\YYYYMMDD.TXT, are taken into DIARY.DB when it starts, and
 * the files are renamed to *.OLD.  An entry can be
 * longer than the screen; the text scrolls.  The title, the colors and the
 * font are set in the settings window (F9) and kept in DIARY.CFG.
 *
 * The entries are stored encrypted: XTEA in counter mode.  With a password
 * (also set in the settings window) the key is made from the password and
 * a random salt; without one a key built into the program is used, which
 * only keeps the text from being read with a file viewer.  Entries found
 * stored as plain text are encrypted when the program starts.  This is
 * home-made use of a small cipher and no substitute for audited
 * encryption software.  There is no way back in if the password is lost.
 *
 * This file is generated from DIARY.U8 (UTF-8) by src/tools/u2johab.py.
 * Edit DIARY.U8, not DIARY.C.
 */

#include <dir.h>
#include <dos.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include "ascii.h"
#include "extkey.h"
#include "hanin.h"
#include "haninp.h"
#include "hanlib.h"
#include "diarydb.h"

/* The writing area in text cells (80 x 30 on the 640x480 screen) */

#define PADX 11
#define PADY 5
#define PADW 60
#define PADH 22

/* The settings window, also in text cells */

#define SETX 15
#define SETY 6
#define SETW 50
#define SETH 19

#define MAXLINES 500
#define STATUSY  30
#define DIARYDIR "DIARY"         /* Of the first versions */
#define DBFILE   "DIARY.DB"
#define CFGFILE  "DIARY.CFG"
#define MAXTITLE 30

/* Color numbers; what they look like is set by applycolors */

#define PAPER  BLUE         /* Background             */
#define INK    WHITE        /* Text                   */
#define BOX    LIGHTCYAN    /* Title box              */
#define BOXINK DARKGRAY     /* Text in the title box  */
#define HINT   LIGHTGRAY    /* Hints                  */
#define BAR    CYAN         /* Status line            */
#define BARINK MAGENTA      /* Text on the status line */
#define KEYINK RED          /* Names of keys on it     */
#define SEPINK BROWN        /* Separators on it        */

static byte doc[MAXLINES][PADW + 1];    /* The entry on the screen   */
static int nlines;                      /* Lines in use, at least 1  */
static int top;                         /* First line on the screen  */
static struct tm day;                   /* The day on the screen     */
static bool written;                    /* It has an entry           */
static bool windowopen;                 /* A window is up over the text */
static int winx, winy, winw, winh;      /* Its place, in text cells     */
static bool unreadable;                 /* The entry cannot be decrypted */

static char *weekday[] = {"·©", "¶©", "ÑÁ", "®", "¡¢", "‹q", "É¡"};


/** Encryption *************************************************************/

typedef unsigned long u32;      /* 32 bits in DJGPP */

#define MAGIC    "DGE1"         /* An encrypted entry begins with this */
#define MAXENTRY (DB_MAXRECORD - 16)  /* Bytes of text in an entry    */
#define KDFROUNDS 4096

static bool haskey;             /* A password is set                   */
static u32 key[4];              /* The key made from it                */

/* Without a password the entries are encrypted with this key, which is */
/* the same for everyone: it only keeps the text out of file viewers    */

static const u32 defkey[4] = {
    0x9a3c71e5UL, 0x5d0b82f4UL, 0xc6e1a937UL, 0x2f48d06bUL
};

#define CURKEY (haskey ? key : defkey)
static char cfgsalt[17];        /* 16 hexadecimal digits, or empty     */
static char cfgcheck[17];

/* XTEA: encrypt a block of 64 bits with a key of 128 bits */

static void xtea(const u32 k[4], u32 v[2])
{
    u32 v0 = v[0], v1 = v[1], sum = 0;
    int i;

    for (i = 0; i < 32; i++) {
        v0 += (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + k[sum & 3]);
        sum += 0x9e3779b9UL;
        v1 += (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + k[(sum >> 11) & 3]);
    }
    v[0] = v0;
    v[1] = v1;
}

/* Mix 16 bytes into h: the cipher keyed with the data (Davies-Meyer) */

static void mix(u32 h[2], const byte *block)
{
    u32 k[4], v[2];
    int i;

    for (i = 0; i < 4; i++)
        k[i] = block[i * 4] | ((u32)block[i * 4 + 1] << 8) |
               ((u32)block[i * 4 + 2] << 16) | ((u32)block[i * 4 + 3] << 24);
    v[0] = h[0], v[1] = h[1];
    xtea(k, v);
    h[0] ^= v[0];
    h[1] ^= v[1];
}

/* Make the key from the password and the salt.  The many rounds make */
/* guessing passwords slow.                                           */

static void makekey(u32 k[4], const char *password, const char *salt)
{
    byte block[16];
    u32 h[2];
    int half, i, n, len = strlen(password);

    for (half = 0; half < 2; half++) {
        h[0] = 0x243f6a88UL ^ half;
        h[1] = 0x85a308d3UL ^ len;
        for (i = 0; i < len || i == 0; i += 16) {
            memset(block, 0, sizeof(block));
            n = (len - i > 16) ? 16 : len - i;
            memcpy(block, password + i, n);
            if (n < 16) block[n] = 0x80;
            mix(h, block);
        }
        memset(block, 0, sizeof(block));
        strncpy((char *)block, salt, 16);
        for (i = 0; i < KDFROUNDS; i++) {
            block[15] = (byte)i;
            mix(h, block);
        }
        k[half * 2] = h[0];
        k[half * 2 + 1] = h[1];
    }
}

/* What the key makes of a fixed block: tells a right password from a */
/* wrong one without storing either                                   */

static void keycheck(const u32 k[4], char *check)
{
    u32 v[2];

    v[0] = 0x444f4f47UL;
    v[1] = 0x49452121UL;
    xtea(k, v);
    sprintf(check, "%08lx%08lx", v[0], v[1]);
}

/* Counter mode: the same function encrypts and decrypts */

static void xcrypt(const u32 k[4], const byte nonce[8], byte *data, long len)
{
    u32 n0 = nonce[0] | ((u32)nonce[1] << 8) | ((u32)nonce[2] << 16) |
             ((u32)nonce[3] << 24);
    u32 n1 = nonce[4] | ((u32)nonce[5] << 8) | ((u32)nonce[6] << 16) |
             ((u32)nonce[7] << 24);
    u32 v[2], counter = 0;
    long i;
    int j;

    for (i = 0; i < len; i += 8, counter++) {
        v[0] = n0 + counter;
        v[1] = n1;
        xtea(k, v);
        for (j = 0; j < 8 && i + j < len; j++)
            data[i + j] ^= (byte)(v[j / 4] >> ((j % 4) * 8));
    }
}

/* A checksum of the text, stored encrypted behind it (FNV-1a) */

static u32 checksum(const byte *data, long len)
{
    u32 h = 0x811c9dc5UL;

    while (len-- > 0) h = (h ^ *data++) * 0x01000193UL;
    return h;
}

/*
 * Make the text of an entry out of what is stored: data comes from
 * malloc with a NUL byte after its size bytes, and is decrypted in place.
 * k is the key, or NULL if there is no password.
 *   1: the text is in data, *len bytes     -1: not readable with k
 */

static int decodeentry(byte *data, long size, long *len, const u32 *k)
{
    u32 sum;

    if (size >= 16 && memcmp(data, MAGIC, 4) == 0) {
        long n = size - 16;

        if (k == NULL) return -1;
        xcrypt(k, data + 4, data + 12, size - 12);
        sum = data[12 + n] | ((u32)data[13 + n] << 8) |
              ((u32)data[14 + n] << 16) | ((u32)data[15 + n] << 24);
        if (sum != checksum(data + 12, n)) return -1;
        memmove(data, data + 12, n);
        data[n] = '\0';
        size = n;
    }
    *len = size;
    return 1;
}

/* What is stored for a text: the text itself, or with a key MAGIC, the */
/* nonce, the encrypted text and its encrypted checksum.  In memory     */
/* from malloc; NULL if there is not enough.                            */

static byte *encodeentry(const byte *text, long len, const u32 *k,
                         long *size)
{
    static u32 serial;
    byte *data;
    u32 sum, r;
    int i;

    data = (byte *)malloc(len + 16);
    if (data == NULL) return NULL;
    if (k == NULL) {
        memcpy(data, text, len);
        *size = len;
        return data;
    }
    memcpy(data, MAGIC, 4);
    /* The nonce must differ for every entry stored with a key */
    r = (u32)time(NULL) ^ ((u32)hl_clock() << 16) ^ (serial++ * 0x9e3779b9UL);
    for (i = 0; i < 4; i++) data[4 + i] = (byte)(r >> (i * 8));
    for (i = 0; i < 4; i++) data[8 + i] = (byte)(rand() >> 3);
    memcpy(data + 12, text, len);
    sum = checksum(text, len);
    for (i = 0; i < 4; i++) data[12 + len + i] = (byte)(sum >> (i * 8));
    xcrypt(k, data + 4, data + 12, len + 4);
    *size = len + 16;
    return data;
}

/* Read the entry of a day: 1 read, 0 none, -1 not readable */

static int readentry(long date, byte **text, long *len, const u32 *k)
{
    byte *data;
    long size;
    int result = db_get(date, &data, &size);

    if (result <= 0) return result;
    if (decodeentry(data, size, len, k) < 0) {
        free(data);
        return -1;
    }
    *text = data;
    return 1;
}

/* Store the entry of a day, encrypted if k is not NULL */

static bool storeentry(long date, const byte *text, long len, const u32 *k)
{
    byte *data;
    long size;
    bool ok;

    if (len > MAXENTRY) return false;
    data = encodeentry(text, len, k, &size);
    if (data == NULL) return false;
    ok = (db_put(date, data, size) == 0);
    free(data);
    return ok;
}

/** Settings ***************************************************************/

typedef struct {
    char *name;
    rgbpalette_t rgb;
} color_t;

static color_t colors[] = {
    {"q¬‚",   {0x43, 0x43, 0xad}},     /* The paper of the original */
    {"»¥q¬‚", {0x20, 0x20, 0x52}},
    {"Ìaœw",   {0x00, 0x00, 0xaa}},
    {"Ða“i¬‚", {0x55, 0x99, 0xff}},
    {"À÷¢",   {0x2f, 0xde, 0xc1}},     /* The box of the original   */
    {"Á¡¢",   {0x00, 0xaa, 0x55}},
    {"µe–",   {0x99, 0xdd, 0x55}},
    {"‘¡œw",   {0xff, 0xee, 0x55}},
    {"ºÑ×",   {0xff, 0x99, 0x33}},
    {"¨iˆw",   {0xdd, 0x33, 0x33}},
    {"¦…Ñ·",   {0xff, 0x88, 0xbb}},
    {"¥¡œa",   {0x88, 0x44, 0xcc}},
    {"ˆi¬‚",   {0x88, 0x55, 0x22}},
    {"ˆñ¸÷",   {0x00, 0x00, 0x00}},
    {"ÒA¬‚",   {0xaa, 0xaa, 0xaa}},
    {"Ó…¬‚",   {0xff, 0xff, 0xff}},
};

#define NCOLORS ((int)(sizeof(colors) / sizeof(colors[0])))

typedef struct {
    char *name;
    hanfont_t han;
    engfont_t eng;
} font_t;

static font_t fonts[] = {
    {"¡w¹¡ (HAN10MD1)",         FNT16_HAN10MD1,  FNT16_ENGMD1},
    {"¡w¹¡ 2 (HAN8MD1)",        FNT16_HAN8MD1,   FNT16_ENGMD2},
    {"¡w¹¡ 3 (HAN8MD2)",        FNT16_HAN8MD2,   FNT16_ENGMD4},
    {"‰¡—¢ (HAN8GD1)",          FNT16_HAN8GD1,   FNT16_ENGGD5},
    {"‰¡—¢ 2 (HAN8GD2)",        FNT16_HAN8GD2,   FNT16_ENGGD5},
    {"‰¡—¢ 3 (HAN8GD3)",        FNT16_HAN8GD3,   FNT16_ENGGD5},
    {"ŠŠ·e ‰¡—¢ (HAN8GS1)",     FNT16_HAN8GS1,   FNT16_ENGGS6},
    {"¨iœ© ‰¡—¢ (HAN212GD1)", FNT16_HAN212GD1, FNT16_ENGMD3},
    {"¨iœ© ¡w¹¡ (HAN212MD1)", FNT16_HAN212MD1, FNT16_ENGMD3},
};

#define NFONTS ((int)(sizeof(fonts) / sizeof(fonts[0])))

/* The Hangul keyboards the library knows */

static char *keyboards[] = {"–¤é¯¢", "­A¤é¯¢ 390", "­A¤é¯¢ 389"};

#define NKEYBOARDS ((int)(sizeof(keyboards) / sizeof(keyboards[0])))

/* Where a line of the text may break */

static char *wraps[] = {"”e´á ”e¶á", "‹i¸a ”e¶á"};

#define NWRAPS ((int)(sizeof(wraps) / sizeof(wraps[0])))

static struct {
    char title[MAXTITLE + 1];
    int paper, ink, box, bar, font;
    int barink, keyink, sepink;         /* -1: chosen to go with the bar */
    int keyboard;                       /* Index into keyboards          */
    int wrap;                           /* Index into wraps              */
} cfg = {"a· ·©‹¡", 0, 15, 4, -1, 0, -1, -1, -1, 0, 0};  /* bar -1: as box */

static void loadcfg(void)
{
    FILE *fp = fopen(CFGFILE, "rb");
    char line[128], *value;

    if (fp == NULL) {
        cfg.bar = cfg.box;
        return;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        line[strcspn(line, "\r\n")] = '\0';
        value = strchr(line, '=');
        if (value == NULL) continue;
        *value++ = '\0';
        if (strcmp(line, "title") == 0) {
            strncpy(cfg.title, value, MAXTITLE);
            cfg.title[MAXTITLE] = '\0';
        } else if (strcmp(line, "paper") == 0) cfg.paper = atoi(value);
        else if (strcmp(line, "ink") == 0) cfg.ink = atoi(value);
        else if (strcmp(line, "box") == 0) cfg.box = atoi(value);
        else if (strcmp(line, "bar") == 0) cfg.bar = atoi(value);
        else if (strcmp(line, "barink") == 0) cfg.barink = atoi(value);
        else if (strcmp(line, "keyink") == 0) cfg.keyink = atoi(value);
        else if (strcmp(line, "sepink") == 0) cfg.sepink = atoi(value);
        else if (strcmp(line, "keyboard") == 0) cfg.keyboard = atoi(value);
        else if (strcmp(line, "wrap") == 0) cfg.wrap = atoi(value);
        else if (strcmp(line, "font") == 0) cfg.font = atoi(value);
        else if (strcmp(line, "salt") == 0) {
            strncpy(cfgsalt, value, 16);
        } else if (strcmp(line, "check") == 0) {
            strncpy(cfgcheck, value, 16);
        }
    }
    fclose(fp);
    if (cfg.paper < 0 || cfg.paper >= NCOLORS) cfg.paper = 0;
    if (cfg.ink < 0 || cfg.ink >= NCOLORS) cfg.ink = 15;
    if (cfg.box < 0 || cfg.box >= NCOLORS) cfg.box = 4;
    if (cfg.bar < 0 || cfg.bar >= NCOLORS) cfg.bar = cfg.box;
    if (cfg.barink < -1 || cfg.barink >= NCOLORS) cfg.barink = -1;
    if (cfg.keyink < -1 || cfg.keyink >= NCOLORS) cfg.keyink = -1;
    if (cfg.sepink < -1 || cfg.sepink >= NCOLORS) cfg.sepink = -1;
    if (cfg.keyboard < 0 || cfg.keyboard >= NKEYBOARDS) cfg.keyboard = 0;
    if (cfg.wrap < 0 || cfg.wrap >= NWRAPS) cfg.wrap = 0;
    if (cfg.font < 0 || cfg.font >= NFONTS) cfg.font = 0;
    if (cfg.ink == cfg.paper) cfg.ink = (cfg.paper == 15) ? 13 : 15;
}

static void savecfg(void)
{
    FILE *fp = fopen(CFGFILE, "wb");

    if (fp == NULL) return;
    fprintf(fp, "title=%s\r\npaper=%d\r\nink=%d\r\nbox=%d\r\nbar=%d\r\n"
            "font=%d\r\n", cfg.title, cfg.paper, cfg.ink, cfg.box, cfg.bar,
            cfg.font);
    fprintf(fp, "barink=%d\r\nkeyink=%d\r\nsepink=%d\r\n", cfg.barink,
            cfg.keyink, cfg.sepink);
    fprintf(fp, "keyboard=%d\r\nwrap=%d\r\n", cfg.keyboard, cfg.wrap);
    if (cfgcheck[0] != '\0')
        fprintf(fp, "salt=%s\r\ncheck=%s\r\n", cfgsalt, cfgcheck);
    fclose(fp);
}

static int brightness(rgbpalette_t rgb)
{
    return (rgb[RGB_RED] * 3 + rgb[RGB_GREEN] * 6 + rgb[RGB_BLUE]) / 10;
}

static void setcolor(int colornum, rgbpalette_t rgb)
{
    hsetrgbpalette(hgetpalette(colornum), rgb);
}

/* Give the color numbers their looks: only the palette changes, so the */
/* whole screen follows at once                                         */

static void applycolors(void)
{
    static rgbpalette_t black = {0x00, 0x00, 0x00};
    static rgbpalette_t white = {0xff, 0xff, 0xff};
    static rgbpalette_t darkred = {0xb0, 0x00, 0x00};
    static rgbpalette_t yellow = {0xff, 0xee, 0x55};
    rgbpalette_t hint;
    bool light;
    int i;

    setcolor(PAPER, colors[cfg.paper].rgb);
    setcolor(INK, colors[cfg.ink].rgb);
    setcolor(BOX, colors[cfg.box].rgb);
    setcolor(BOXINK, brightness(colors[cfg.box].rgb) > 110 ? black : white);
    setcolor(BAR, colors[cfg.bar].rgb);
    light = brightness(colors[cfg.bar].rgb) > 110;
    setcolor(BARINK, cfg.barink >= 0 ? colors[cfg.barink].rgb
                                     : light ? black : white);
    setcolor(KEYINK, cfg.keyink >= 0 ? colors[cfg.keyink].rgb
                                     : light ? darkred : yellow);
    setcolor(SEPINK, cfg.sepink >= 0 ? colors[cfg.sepink].rgb
                     : cfg.barink >= 0 ? colors[cfg.barink].rgb
                     : light ? black : white);
    for (i = 0; i < 3; i++)     /* Hints: between the paper and the ink */
        hint[i] = (colors[cfg.paper].rgb[i] + colors[cfg.ink].rgb[i] * 2) / 3;
    setcolor(HINT, hint);
}

static void applyfont(void)
{
    registerhanfont(fonts[cfg.font].han);
    registerengfont(fonts[cfg.font].eng);
}

/* Use the Hangul keyboard of the settings for all input */

static void applykeyboard(void)
{
    switch (cfg.keyboard) {
    case 1:  hsethan390board(true); break;
    case 2:  hsethan389board(true); break;
    default: hsethan2board(true);   break;
    }
}


/** Screen *****************************************************************/

/* The title box on the two rules at the top */

static void drawheader(void)
{
    int width = strlen(cfg.title) * 8 + 32;
    int left = (hgetmaxpx() + 1 - width) / 2;

    hsolidbarpxy(0, 0, hgetmaxpx(), 39, PAPER);
    hhline(0, 17, hgetmaxpx() + 1, INK);
    hhline(0, 23, hgetmaxpx() + 1, INK);
    hsolidbarpxy(left - 8, 12, left + width - 9, 35, BLACK);    /* Shadow */
    hsolidbarpxy(left, 8, left + width - 1, 31, BOX);
    hsetbkcolor(BOX);
    hsetcolor(BOXINK);
    hputspxy(left + 16, 12, cfg.title);
    hsetbkcolor(PAPER);
    hsetcolor(INK);
}

static int fit(const byte *text, int max);

/*
 * The status line: a band of its own color across the bottom row.  The
 * names of keys are put between '~' in the text and are drawn in a color
 * of their own, dark red on a light band, yellow on a dark one.  A '|'
 * parts two items: an upright line across the band, as thick as that of
 * the font, with some room on both sides.  The text is centered and stays
 * out of the last cell, and every pixel of the band is written once, so
 * that it does not flicker.
 */

#define SEPW 12         /* Pixels of a separator, with its room */

static void status(char *text)
{
    char part[160];
    int fore = hgetcolor(), back = hgetbkcolor();
    int py = (STATUSY - 1) * 16, px = 0, maxpx = hgetmaxpx() + 1 - 8;
    int n, size, width = 0;
    bool iskey = false;
    char *p;

    /* The line is centered: its width without the spaces in front */

    while (*text == ' ') text++;
    for (p = text; *p != '\0'; p++)
        if (*p == '|') width += SEPW;
        else if (*p != '~') width += 8;
    if (width < maxpx) {
        px = (maxpx + 8 - width) / 2;
        hsolidbarpxy(0, py, px - 1, py + 15, BAR);
    }

    hsetbkcolor(BAR);
    while (*text != '\0' && px < maxpx) {
        if (*text == '~') {
            text++;
            iskey = !iskey;
            continue;
        }
        if (*text == '|') {
            if (px + SEPW > maxpx) break;
            hsolidbarpxy(px, py, px + SEPW - 1, py + 15, BAR);
            hsolidbarpxy(px + SEPW / 2 - 1, py, px + SEPW / 2, py + 15, SEPINK);
            px += SEPW;
            text++;
            continue;
        }
        n = strcspn(text, "~|");
        memcpy(part, text, n);
        part[n] = '\0';
        size = fit((byte *)part, (maxpx - px) / 8);
        part[size] = '\0';
        hsetcolor(iskey ? KEYINK : BARINK);
        hputspxy(px, py, part);
        px += size * 8;
        if (size < n) break;
        text += n;
    }
    hsolidbarpxy(px, py, hgetmaxpx(), py + 15, BAR);
    hsetbkcolor(back);
    hsetcolor(fore);
}

static void viewstatus(void)
{
    status(" ~F1~ •¡¶‘ i|~Enter~ ¸b¬÷|~F3~ ”ib|~F5~ ¸¬—|~F9~ ¬é¸÷|~Del~ »¡¶‘"
           "|~¹Á/¶~ i¼a|~Esc~ ¹·ža");
}

/* The day of the week, above the right end of the writing area */

static void drawweekday(void)
{
    char text[16];

    sprintf(text, "%s¶a·©", weekday[day.tm_wday]);
    hsetcolor(HINT);
    hputsxy(PADX + PADW - 6, PADY - 1, text);
    hsetcolor(INK);
}

/* The scroll bar at the right of the writing area; it is drawn only */
/* when the entry is longer than the screen                          */

static int fit(const byte *text, int max);

static int barpos = -1, barthumb = -1;  /* What is on the screen now */

/* A piece of the track of the scroll bar: a thin line on the paper */

static void drawtrack(int px, int py, int height)
{
    if (height <= 0) return;
    hsolidbarpxy(px, py, px + 1, py + height - 1, PAPER);
    hvline(px + 2, py, height, HINT);
    hsolidbarpxy(px + 3, py, px + 4, py + height - 1, PAPER);
}

static void drawscrollbar(void)
{
    int px = (PADX + PADW) * 8 + 4;
    int py = (PADY - 1) * 16, height = PADH * 16;
    int thumb = 0, pos = 0;

    if (nlines > PADH) {
        thumb = height * PADH / nlines;
        if (thumb < 8) thumb = 8;
        pos = (height - thumb) * top / (nlines - PADH);
        if (pos > height - thumb) pos = height - thumb;
    }
    if (pos == barpos && thumb == barthumb) return;     /* No change */
    barpos = pos;
    barthumb = thumb;

    /* Every pixel is written once, so that the bar does not flicker */

    if (thumb == 0) {
        hsolidbarpxy(px, py, px + 4, py + height - 1, PAPER);
        return;
    }
    drawtrack(px, py, pos);
    hsolidbarpxy(px, py + pos, px + 4, py + pos + thumb - 1, INK);
    drawtrack(px, py + pos + thumb, height - pos - thumb);
}

static void drawline(int index)
{
    char text[PADW + 1], part[PADW + 1];
    int y = PADY + index - top;
    int n, cells;

    if (index < top || index >= top + PADH) return;
    sprintf(text, "%-*s", PADW, (index < nlines) ? (char *)doc[index] : "");
    if (!windowopen || y < winy || y >= winy + winh) {
        hputsxy(PADX, y, text);
        return;
    }

    /* A window lies on this line: draw what is beside it.          */
    /* A 2-byte character cut by an edge of the window is left out. */

    cells = winx - PADX;
    if (cells > 0) {
        n = fit((byte *)text, cells);
        sprintf(part, "%-*.*s", cells, n, text);
        hputsxy(PADX, y, part);
    }

    cells = winx + winw - PADX;
    if (cells < PADW) {
        n = fit((byte *)text, cells);
        if (n < cells) text[n = cells] = ' ';
        hputsxy(PADX + cells, y, text + n);
    }
}

/* Open a window over the text: a black box with a thin frame */

static void openwindow(int x, int y, int w, int h)
{
    int left = (x - 1) * 8, upper = (y - 1) * 16;
    int right = left + w * 8 - 1, lower = upper + h * 16 - 1;

    winx = x, winy = y, winw = w, winh = h;
    windowopen = true;
    hsolidbarpxy(left, upper, right, lower, BLACK);
    hrectangle(left + 3, upper + 3, right - 3, lower - 3, HINT);
}

/* Take the window away: only its place is drawn again */

static void closewindow(void)
{
    int i;

    windowopen = false;
    hsolidbarpxy((winx - 1) * 8, (winy - 1) * 16, (winx + winw - 1) * 8 - 1,
                 (winy + winh - 1) * 16 - 1, PAPER);
    for (i = top; i < top + PADH; i++)
        if (PADY + i - top >= winy && PADY + i - top < winy + winh)
            drawline(i);
}

static void drawtext(void)
{
    int i;

    for (i = top; i < top + PADH; i++) drawline(i);
    drawscrollbar();
}

static void settop(int newtop)
{
    if (newtop > nlines - PADH) newtop = nlines - PADH;
    if (newtop < 0) newtop = 0;
    top = newtop;
}

/* Show the entry from line newtop.  A step of one line moves the picture */
/* on the screen and draws only the line that comes into view.            */

static void scrollto(int newtop)
{
    int oldtop = top;

    settop(newtop);
    if (top == oldtop) return;
    if (top == oldtop + 1) {
        hscrollxy(PADX, PADY, PADX + PADW - 1, PADY + PADH - 1, 16);
        drawline(top + PADH - 1);
    } else if (top == oldtop - 1) {
        hbackscrollxy(PADX, PADY, PADX + PADW - 1, PADY + PADH - 1, 16);
        drawline(top);
    } else {
        int i;

        for (i = top; i < top + PADH; i++) drawline(i);
    }
    drawscrollbar();
}


/** Days *******************************************************************/

static long daynumber(struct tm *t)
{
    return (t->tm_year + 1900) * 10000L + (t->tm_mon + 1) * 100 + t->tm_mday;
}

static void setday(long number)
{
    memset(&day, 0, sizeof(day));
    day.tm_year = (int)(number / 10000) - 1900;
    day.tm_mon = (int)(number / 100 % 100) - 1;
    day.tm_mday = (int)(number % 100);
    day.tm_hour = 12;
    day.tm_isdst = -1;
    mktime(&day);       /* Normalizes the date and finds the weekday */
}

static void today(void)
{
    time_t now = time(NULL);

    day = *localtime(&now);
    setday(daynumber(&day));
}

static void moveday(int delta)
{
    day.tm_mday += delta;
    day.tm_hour = 12;
    day.tm_isdst = -1;
    mktime(&day);
}

/* The nearest day with an entry before (direction < 0) or after the */
/* day on the screen; 0 if there is none                             */

static long neighbour(int direction)
{
    return db_neighbour(daynumber(&day), direction);
}

/** The entry **************************************************************/

/* The entry begins with the date, as Doogie's did */

static void dateprefix(char *prefix)
{
    sprintf(prefix, "%d‘e %d¶© %d·©... ", day.tm_year + 1900,
            day.tm_mon + 1, day.tm_mday);
}

/* How many bytes of text fit into max cells; a 2-byte character */
/* is never cut in half                                          */

static int fit(const byte *text, int max)
{
    int n = 0;

    while (text[n] != '\0') {
        int size = ((text[n] & 0x80) && text[n + 1] != '\0') ? 2 : 1;

        if (n + size > max) break;
        n += size;
    }
    return n;
}

static void trim(byte *line)
{
    int n = strlen((char *)line);

    while (n > 0 && line[n - 1] == ' ') line[--n] = '\0';
}

/*
 * The entry is kept as one piece of text, body, its paragraphs separated
 * by '\n', and is laid out in lines of PADW cells.  A line breaks after
 * the last space that fits (spaces at its end may go past the edge), or,
 * in a word longer than a line, after the last character that fits; or,
 * when so set (cfg.wrap), simply after the last character that fits.
 * doc[] holds the lines as they are shown, nlines of them.
 */

#define MAXTEXT ((int)(MAXLINES * PADW))
#define HOLD1   0x84    /* Holds the place of a Hangul character being */
#define HOLD2   0x41    /* built (the fill character of Johab)         */

static byte body[MAXTEXT + 2];
static int bodylen;
static int lstart[MAXLINES + 1];    /* Where the lines begin in body   */
static bool overflowed;             /* The text needs more than MAXLINES */
static int pos;                     /* The cursor, in body             */
static bool holding;                /* A character is being built at pos */

static int charsize(int p)
{
    return ((body[p] & 0x80) && p + 1 < bodylen) ? 2 : 1;
}

static void layout(void)
{
    int p = 0, q, cells, brk;

    nlines = 0;
    overflowed = false;
    for (;;) {
        if (nlines >= MAXLINES) {
            overflowed = true;
            break;
        }
        lstart[nlines++] = p;
        cells = 0, brk = -1, q = p;
        while (q < bodylen && body[q] != '\n') {
            if (body[q] == ' ') {
                cells++, q++, brk = q;
                continue;
            }
            if (cells + charsize(q) > PADW) break;
            cells += charsize(q);
            q += charsize(q);
        }
        if (q >= bodylen) break;
        if (body[q] == '\n') p = q + 1;
        else p = (brk > p && cfg.wrap == 0) ? brk : q;
    }
    lstart[nlines] = bodylen + 1;
}

/* Where the text of line i ends: before its '\n', or where the next */
/* line begins when the line was broken by the layout                */

static bool softend(int i)
{
    return i + 1 < nlines && body[lstart[i + 1] - 1] != '\n';
}

static int lineend(int i)
{
    if (i + 1 >= nlines) return bodylen;
    return softend(i) ? lstart[i + 1] : lstart[i + 1] - 1;
}

/* Lay the text out again and put its lines into doc[] */

static void builddoc(void)
{
    int i, n, s;

    layout();
    for (i = 0; i < nlines; i++) {
        s = lstart[i];
        n = lineend(i) - s;
        if (n > PADW) n = PADW;     /* Only spaces go past the edge */
        memcpy(doc[i], body + s, n);
        doc[i][n] = '\0';
        if (holding && pos >= s && pos + 1 < s + n)
            doc[i][pos - s] = doc[i][pos - s + 1] = ' ';
    }
    for (; i < MAXLINES; i++) doc[i][0] = '\0';
}

static void cleardoc(void)
{
    memset(doc, 0, sizeof(doc));
    bodylen = 0;
    holding = false;
    nlines = 1;
    top = 0;
}

static void load(void)
{
    byte *text;
    long len, i;
    int result;

    cleardoc();
    unreadable = false;
    result = readentry(daynumber(&day), &text, &len, CURKEY);
    written = (result != 0);
    if (result == 0) return;
    if (result < 0) {
        unreadable = true;
        strcpy((char *)body, "(´qÑ¡ˆa  x»¡ ´g´a ·ª·i ® ´ô“e ·©‹¡·³“¡”a.)");
        bodylen = strlen((char *)body);
        builddoc();
        return;
    }

    /* A line of the stored text is a paragraph */

    for (i = 0; i < len && text[i] != '\0' && bodylen < MAXTEXT; i++) {
        if (text[i] == '\r') {
            if (i + 1 < len && text[i + 1] == '\n') continue;
            body[bodylen++] = '\n';
        } else body[bodylen++] = text[i];
    }
    free(text);
    while (bodylen > 0 && body[bodylen - 1] == '\n') bodylen--;
    builddoc();
}

/* Is there anything in the entry but the date? */

static bool docisblank(void)
{
    char prefix[40];
    int n = bodylen;

    dateprefix(prefix);
    trim((byte *)prefix);
    while (n > 0 && (body[n - 1] == ' ' || body[n - 1] == '\n')) n--;
    return n == 0 || (n == (int)strlen(prefix) &&
                      memcmp(body, prefix, n) == 0);
}

/* Store the entry: a line for each paragraph, without the spaces at its */
/* end, and without empty paragraphs at the end of the entry             */

static bool save(void)
{
    byte *text;
    long len = 0;
    int p, e, q, end = bodylen;

    if (docisblank()) {
        written = false;
        return (db_delete(daynumber(&day)) == 0);
    }
    text = (byte *)malloc(bodylen * 2 + 3);
    if (text == NULL) return false;
    while (end > 0 && (body[end - 1] == ' ' || body[end - 1] == '\n')) end--;
    for (p = 0; p < end; p = e + 1) {
        for (e = p; e < end && body[e] != '\n'; e++) ;
        for (q = e; q > p && body[q - 1] == ' '; q--) ;
        memcpy(text + len, body + p, q - p);
        len += q - p;
        text[len++] = '\r';
        text[len++] = '\n';
    }
    written = storeentry(daynumber(&day), text, len, CURKEY);
    free(text);
    return written;
}

/* Store every entry again with newkey (plain text are read as they are). */
/* Returns the number of entries that could not be converted.             */

static int reencrypt(const u32 *oldkey, const u32 *newkey)
{
    byte *text;
    long i, len;
    int failed = 0;

    /* Storing a day again does not change the order of the days */

    for (i = 0; i < db_count(); i++) {
        long date = db_date(i);

        if (readentry(date, &text, &len, oldkey) != 1) {
            failed++;
            continue;
        }
        if (!storeentry(date, text, len, newkey)) failed++;
        free(text);
    }
    db_compact();       /* The old copies are not wanted any more */
    return failed;
}

/* Encrypt the entries that are stored as plain text, such as old ones and */
/* those added with ADDENTRIES.PY.  The file is written again, so that no  */
/* plain copy is left in it.  Returns the number of entries encrypted.     */

static int sealplain(void)
{
    byte *data;
    long i, size;
    int count = 0;

    for (i = 0; i < db_count(); i++) {
        long date = db_date(i);

        if (db_get(date, &data, &size) != 1) continue;
        if (size < 16 || memcmp(data, MAGIC, 4) != 0) {
            if (count == 0) status(" ·©‹¡Ÿi ´qÑ¡ÑÁÐa“e º—...");
            if (storeentry(date, data, size, CURKEY)) count++;
        }
        free(data);
    }
    if (count > 0) db_compact();
    return count;
}

/* Take the entries of the first versions, DIARY\YYYYMMDD.TXT, into the */
/* database as they are (encrypted or not); the files become *.OLD      */

static int importold(void)
{
    struct ffblk ff;
    char name[40], newname[40];
    byte *data;
    long size, date;
    int done, count = 0;
    FILE *fp;

    for (done = findfirst(DIARYDIR "/*.TXT", &ff, 0); !done;
         done = findnext(&ff)) {
        date = atol(ff.ff_name);
        if (date < 10000101L) continue;
        sprintf(name, DIARYDIR "/%s", ff.ff_name);
        if (db_neighbour(date - 1, +1) != date) {   /* Not in the database */
            fp = fopen(name, "rb");
            if (fp == NULL) continue;
            fseek(fp, 0, SEEK_END);
            size = ftell(fp);
            fseek(fp, 0, SEEK_SET);
            if (size < 0 || size > DB_MAXRECORD) {
                fclose(fp);
                continue;
            }
            data = (byte *)malloc(size + 1);
            if (data == NULL) {
                fclose(fp);
                continue;
            }
            size = fread(data, 1, size, fp);
            fclose(fp);
            if (db_put(date, data, size) != 0) {
                free(data);
                continue;
            }
            free(data);
            count++;
        }
        strcpy(newname, name);
        strcpy(strrchr(newname, '.'), ".OLD");
        remove(newname);
        rename(name, newname);
    }
    return count;
}

/** Writing ****************************************************************/

/*
 * The keys that switch between Hangul and English.  The library switches
 * with the LEFT <Shift>-<Space> only; the right one is its Hanja key, which
 * does nothing visible without a Hanja font.  Here either <Shift> key works
 * with <Space>, and <F2> does the same for keyboards or emulators where an
 * input method of the host takes <Shift>-<Space> away.
 */

static void sethangulkeys(void)
{
    static xkey_t shiftspace = {' ', 0, SHIFT};
    static xkey_t hankey = {HANKEY, 0, NO_SHIFT};
    static xkey_t f2 = {F2, 0, NO_SHIFT};

    hsethankey(&shiftspace, HANKEY_NEW);
    hsethankey(&hankey, HANKEY_ADD);
    hsethankey(&f2, HANKEY_ADD);
    _enablehanjakey = false;
}

/* The status line while writing: Hangul or English, inserting or */
/* writing over the text (<Ins> switches)                          */

static void writestatus(bool hangulmode, bool insertmode)
{
    char line[160];

    sprintf(line, " [%s][%s]|~Alt-X~ ¸b¬÷  aÃ±|~Esc~ Âá­¡|"
            "~Shift-Space~/~F2~ Ðe/µw|~Ins~ ¬s·³/®¸÷",
            hangulmode ? "Ðe‹i" : "µw¢…", insertmode ? "¬s·³" : "®¸÷");
    status(line);
}

static void hookhangulmodetoggle(bool hangulmode)
{
    writestatus(hangulmode, _insertmode);
    if (hangulmode) hsetbufcursor(FRAMECURSOR, FRAMECURSOR, BOX);
    else hsetbufcursor(UNDERCURSOR, UNDERCURSOR, BOX);
}

static void hookinsertmodetoggle(bool insertmode)
{
    writestatus(_hangulmode, insertmode);
}

/*
 * The writing editor.  The text flows over the lines like in a word
 * processor: it is laid out again after every change.  Keys come through
 * the Hangul input of the library, which builds the characters and draws
 * the one being built at the cursor; a character being built has its
 * place held in the text (HOLD1, HOLD2) until it is complete.
 */

static input_t editinput;
static byte under[3];                   /* The character at the cursor */
static byte shown[PADH][PADW + 1];      /* The lines on the screen     */
static byte before[MAXTEXT + 2];        /* The text when writing began */
static int beforelen;

static int lineof(int p)
{
    int i = nlines - 1;

    while (i > 0 && lstart[i] > p) i--;
    return i;
}

/* The character before p, and the place in line i nearest to column col */

static int prevpos(int p)
{
    int q;

    if (p <= 0) return 0;
    if (body[p - 1] == '\n') return p - 1;
    for (q = lstart[lineof(p - 1)]; q + charsize(q) < p; q += charsize(q)) ;
    return q;
}

static int nextpos(int p)
{
    return (p < bodylen) ? p + charsize(p) : p;
}

static int colpos(int i, int col)
{
    int q = lstart[i], e = lineend(i);

    while (q < e && q - lstart[i] + charsize(q) <= col) q += charsize(q);
    if (softend(i) && q >= e) q = prevpos(e);
    return q;
}

/* Change the text at the cursor; false if it would be too long */

static bool insertbytes(const byte *s, int n)
{
    if (bodylen + n > MAXTEXT) return false;
    memmove(body + pos + n, body + pos, bodylen - pos);
    memcpy(body + pos, s, n);
    bodylen += n;
    layout();
    if (!overflowed) return true;
    memmove(body + pos, body + pos + n, bodylen - pos - n);
    bodylen -= n;
    layout();
    return false;
}

static void deletebytes(int p, int n)
{
    memmove(body + p, body + p + n, bodylen - p - n);
    bodylen -= n;
}

/* In overwrite mode a new character takes the place of the one at the */
/* cursor, but not of the end of a paragraph                           */

static void overwrite(void)
{
    if (!_insertmode && pos < bodylen && body[pos] != '\n')
        deletebytes(pos, charsize(pos));
}

/* Draw the lines that have changed, with the line of the cursor on the */
/* screen; a step of one line moves the picture                         */

static void refresh(int want)
{
    char line[PADW + 1];
    int row, i, old = top;

    builddoc();
    row = lineof(pos);
    if (row < want) want = row;
    if (row >= want + PADH) want = row - PADH + 1;
    if (want > nlines - PADH) want = nlines - PADH;
    if (want < 0) want = 0;
    if (want == old + 1) {
        hscrollxy(PADX, PADY, PADX + PADW - 1, PADY + PADH - 1, 16);
        memmove(shown[0], shown[1], (PADH - 1) * (PADW + 1));
        shown[PADH - 1][0] = '\0';
    } else if (want == old - 1) {
        hbackscrollxy(PADX, PADY, PADX + PADW - 1, PADY + PADH - 1, 16);
        memmove(shown[1], shown[0], (PADH - 1) * (PADW + 1));
        shown[0][0] = '\0';
    } else if (want != old)
        for (i = 0; i < PADH; i++) shown[i][0] = '\0';
    top = want;
    for (i = 0; i < PADH; i++) {
        sprintf(line, "%-*s", PADW, (top + i < nlines) ?
                (char *)doc[top + i] : "");
        if (strcmp(line, (char *)shown[i]) != 0) {
            hputsxy(PADX, PADY + i, line);
            strcpy((char *)shown[i], line);
        }
    }
    drawscrollbar();
}

/* Put the graphic cursor of the library where the cursor is */

static void placecursor(void)
{
    int row = lineof(pos), col = pos - lstart[row];

    if (col > PADW) col = PADW;
    hgotoxy(PADX + col, PADY + row - top);
    if (holding || pos >= bodylen || body[pos] == '\n')
        strcpy((char *)under, holding ? "  " : " ");
    else {
        under[0] = body[pos];
        under[1] = (charsize(pos) == 2) ? body[pos + 1] : '\0';
        under[2] = '\0';
    }
    csr_setbuf(&editinput, under);
}

enum { E_NONE, E_SAVE, E_CANCEL };

/* Do what a key, or a step of the Hangul input, asks for */

static int editkey(int kind, int k, int *wantcol, int *want)
{
    static const byte hold[2] = {HOLD1, HOLD2};
    byte c = (byte)k;
    int row = lineof(pos), p;
    bool keepcol = false;

    switch (kind) {
    case HANCOMBI1ST:   /* A character begins */
        overwrite();
        if (insertbytes(hold, 2)) holding = true;
        else inp_init(&editinput);
        return E_NONE;
    case HANCOMBI:      /* It grows */
        return E_NONE;
    case HANNULL:       /* It was taken back with <Backspace> */
        if (holding) deletebytes(pos, 2), holding = false;
        return E_NONE;
    case HANGUL1ST:     /* It is complete: its two bytes */
        if (!holding) {
            overwrite();
            if (!insertbytes(hold, 2)) return E_NONE;
            holding = true;
        }
        body[pos] = c;
        return E_NONE;
    case HANGUL2ND:
        if (holding) {
            body[pos + 1] = c;
            pos += 2;
            holding = false;
        }
        *wantcol = pos - lstart[lineof(pos)];
        return E_NONE;
    }

    if (k == ALT_X) return E_SAVE;
    if (k == ESC) return E_CANCEL;
    if (k == _key.enter) {
        if (insertbytes((const byte *)"\n", 1)) pos++;
    } else if (k == _key.delleft) {
        p = prevpos(pos);
        deletebytes(p, pos - p);
        pos = p;
    } else if (k == _key.delchar) {
        if (pos < bodylen) deletebytes(pos, charsize(pos));
    } else if (k == LEFTARROW) pos = prevpos(pos);
    else if (k == RIGHTARROW) pos = nextpos(pos);
    else if (k == UPARROW || k == DOWNARROW || k == PGUPKEY ||
             k == PGDNKEY) {
        int step = (k == UPARROW) ? -1 : (k == DOWNARROW) ? 1 :
                   (k == PGUPKEY) ? -(PADH - 1) : PADH - 1;

        if (k == PGUPKEY || k == PGDNKEY) *want = top + step;
        row += step;
        if (row < 0) row = 0;
        if (row > nlines - 1) row = nlines - 1;
        pos = colpos(row, *wantcol);
        keepcol = true;
    } else if (k == HOMEKEY) pos = lstart[row];
    else if (k == ENDKEY)
        pos = softend(row) ? prevpos(lineend(row)) : lineend(row);
    else if (k == CTRL_HOME || k == CTRL_PGUP) pos = 0;
    else if (k == CTRL_END || k == CTRL_PGDN) pos = bodylen;
    else if (k == INSKEY) {
        _insertmode = !_insertmode;
        hookinsertmodetoggle(_insertmode);
    } else if (k >= ' ' && k < 0x7f) {
        overwrite();
        if (insertbytes(&c, 1)) pos++;
    }
    if (!keepcol) {
        layout();
        *wantcol = pos - lstart[lineof(pos)];
    }
    return E_NONE;
}

static bool changed(void)
{
    return bodylen != beforelen || memcmp(body, before, bodylen) != 0;
}

static bool confirm(char *question);

static void writeentry(void)
{
    char prefix[40];
    xkey_t xkey;
    int wantcol, want, result = E_NONE, i;

    /* A new entry starts with the date; an old one goes on at its end */

    if (!written) {
        cleardoc();
        dateprefix(prefix);
        strcpy((char *)body, prefix);
        bodylen = strlen(prefix);
    }
    memcpy(before, body, bodylen);
    beforelen = bodylen;
    pos = bodylen;
    holding = false;
    inp_init(&editinput);

    _hangulmode = true;
    hookhangulmodetoggle(_hangulmode);
    hsetbkcolor(PAPER);
    hsetcolor(INK);

    for (i = 0; i < PADH; i++) shown[i][0] = '\0';
    refresh(top);
    layout();
    wantcol = pos - lstart[lineof(pos)];

    for (;;) {
        getxkey(&xkey);
        placecursor();
        inp_getxch_c(&editinput, &xkey);
        while (inp_isinput(&editinput)) {
            want = top;
            result = editkey(inp_getkind(&editinput),
                             inp_getkey(&editinput), &wantcol, &want);
            if (result != E_NONE) break;
            refresh(want);
            placecursor();
            inp_getxch_c(&editinput, NULL);
        }
        if (result == E_SAVE) {
            if (!save()) {
                status(" ¸á¸wÐa»¡ ¡µÐ–¯s“¡”a. ´a¢ ‹i®Aa ’Ÿa­A¶a.");
                getxch();
            }
            builddoc();
            settop(top);
            drawtext();
            return;
        }
        if (result == E_CANCEL) {   /* Ask first if anything would be lost */
            result = E_NONE;
            if (!changed() ||
                confirm(" ‰¡Ã¥ ¶w·i ¤áŸ¡‰¡ ¸b¬÷·i Âá­¡ÐiŒa¶a? (~Y~/~N~)")) {
                load();
                drawtext();
                return;
            }
            hsetbkcolor(PAPER);
            hsetcolor(INK);
        }
    }
}

/*
 * The steps in which a Hangul syllable in Johab grows while it is typed:
 * the initial consonant, then the vowel, then the final consonant, with
 * the first part of a complex vowel or final first (…¡ before …Á, œA before
 * „J).  Returns the number of steps put into step; the last is the
 * syllable itself.  A code that is not a Hangul syllable has one step.
 */

#define JFILL_INITIAL 1     /* Fill codes of Johab */
#define JFILL_MEDIAL  2
#define JFILL_FINAL   1

static int johabsteps(unsigned code, unsigned step[5])
{
    unsigned initial = (code >> 10) & 31, medial = (code >> 5) & 31;
    unsigned final = code & 31, first;
    int n = 0;

    if ((code >> 8) < 0x84 || (code >> 8) > 0xd3) {
        step[0] = code;
        return 1;
    }
    if (initial != JFILL_INITIAL)
        step[n++] = 0x8000 | (initial << 10) | (JFILL_MEDIAL << 5) |
                    JFILL_FINAL;
    if (medial != JFILL_MEDIAL) {
        switch (medial) {
        case 14: case 15: case 18: first = 13; break;   /* …Á …á †A: …¡ */
        case 21: case 22: case 23: first = 20; break;   /* †¡ †Á †á: † */
        case 28:                   first = 27; break;   /* ‡: ‡a        */
        default:                   first = 0;  break;
        }
        if (first != 0)
            step[n++] = 0x8000 | (initial << 10) | (first << 5) | JFILL_FINAL;
        step[n++] = 0x8000 | (initial << 10) | (medial << 5) | JFILL_FINAL;
    }
    if (final != JFILL_FINAL) {
        if (final == 4) first = 2;                      /* „D: ˆA        */
        else if (final == 6 || final == 7) first = 5;   /* „F „G: A     */
        else if (final >= 10 && final <= 16) first = 9; /* „J to „P: œA  */
        else if (final == 20) first = 19;               /* „T: ¤A        */
        else first = 0;
        if (first != 0)
            step[n++] = (code & ~31u) | first;
        step[n++] = code;
    }
    if (n == 0 || step[n - 1] != code) step[n++] = code;
    return n;
}

/*
 * The cursor of the replay, drawn as in writing: a frame around a Hangul
 * syllable that is being built, a line under the cell where the next
 * character goes.  It is taken away by drawing the framed cell again, or
 * by painting the line over (the cell is still empty then).
 */

static byte framed[3];          /* The character in the frame       */
static int framex, framey;      /* Its place; framex 0: no frame     */
static int underx, undery;      /* The cell underlined; 0: none      */

static void hidecursor(void)
{
    if (framex != 0) {
        hputsxy(framex, framey, framed);
        framex = 0;
    }
    if (underx != 0) {
        int px = (underx - 1) * 8, py = (undery - 1) * 16;

        hsolidbarpxy(px, py + 14, px + 7, py + 15, PAPER);
        underx = 0;
    }
}

static void showframe(int x, int y, const byte *cell)
{
    int px = (x - 1) * 8, py = (y - 1) * 16;

    strcpy((char *)framed, (const char *)cell);
    framex = x, framey = y;
    hrectangle(px, py, px + 15, py + 15, BOX);
}

static void showunder(int x, int y)
{
    int px = (x - 1) * 8, py = (y - 1) * 16;

    if (x >= PADX + PADW) return;       /* Past the end of the line */
    underx = x, undery = y;
    hsolidbarpxy(px, py + 14, px + 7, py + 15, BOX);
}

/* Wait as long as a key takes to be typed; true if a key was pressed */

static bool keystroke(void)
{
    if (keypressed()) return true;
    delay(120 + rand() % 80);
    return keypressed();
}

/* Type the entry out again, a key at a time, Hangul syllables growing */
/* as they do while being typed, with the cursor; a key ends it        */

static void replay(void)
{
    byte cell[3];
    unsigned step[5];
    int i, j, k, n, x, y;

    top = 0;
    framex = underx = 0;
    hclrscrxy(PADX, PADY, PADX + PADW - 1, PADY + PADH - 1);
    status(" ¸¬— º—...  ´a¢ ‹i®Aa ’Ÿa¡e  ñÂ““¡”a.");
    for (i = 0; i < nlines; i++) {
        hidecursor();
        if (i >= top + PADH) {      /* Make room for the next line */
            top = i - PADH + 1;
            for (k = top; k < i; k++) drawline(k);
            hclrscrxy(PADX, PADY + PADH - 1, PADX + PADW - 1,
                      PADY + PADH - 1);
        }
        y = PADY + i - top;
        showunder(PADX, y);         /* <Enter>: the cursor at the start */
        if (i > 0 && keystroke()) goto stop;

        for (j = 0; doc[i][j] != '\0'; ) {
            int size = ((doc[i][j] & 0x80) && doc[i][j + 1] != '\0') ? 2 : 1;

            if (size == 2)
                n = johabsteps((doc[i][j] << 8) | doc[i][j + 1], step);
            else {
                n = 1;
                step[0] = doc[i][j];
            }
            x = PADX + j;
            for (k = 0; k < n; k++) {
                if (size == 2) {
                    cell[0] = (byte)(step[k] >> 8);
                    cell[1] = (byte)step[k];
                } else cell[0] = (byte)step[k];
                cell[size] = '\0';
                hidecursor();
                hputsxy(x, y, cell);
                if (size == 2) showframe(x, y, cell);
                else showunder(x + 1, y);
                if (cell[0] != ' ' && keystroke()) goto stop;
            }
            j += size;
        }
    }
    if (keystroke()) goto stop;     /* The last character stays a moment */
    hidecursor();
    drawscrollbar();
    return;

stop:
    getxch();
    framex = underx = 0;            /* Drawing the text takes them away */
    settop(top);
    drawtext();
}

static bool confirm(char *question)
{
    int c;

    status(question);
    c = getxch();
    return (c == 'y' || c == 'Y');
}


/** Password ***************************************************************/

#define MAXPASSWORD 32

/* Ask for a password on the status line; the characters are not shown. */
/* Returns false if <Esc> was pressed.                                  */

static bool askpassword(char *prompt, char *password)
{
    char line[160];
    int n = 0, c;

    for (;;) {
        sprintf(line, " %s: %.*s_", prompt, n,
                "********************************");
        status(line);
        c = getxch();
        if (c == '\r') break;
        if (c == ESC) return false;
        if (c == '\b' && n > 0) n--;
        else if (c > ' ' && c < 0x7f && n < MAXPASSWORD) password[n++] = c;
    }
    password[n] = '\0';
    return true;
}

/* At the start: no way in without the password */

static bool openlock(void)
{
    char password[MAXPASSWORD + 1], check[17];
    int tries;

    if (cfgcheck[0] == '\0') return true;      /* No password is set */
    for (tries = 0; tries < 3; tries++) {
        if (!askpassword(tries == 0 ? "´qÑ¡" : "Ëiv¯s“¡”a. ´qÑ¡", password))
            return false;
        status(" ÑÂ·¥Ða“e º—...");
        makekey(key, password, cfgsalt);
        keycheck(key, check);
        if (strcmp(check, cfgcheck) == 0) {
            haskey = true;
            return true;
        }
    }
    return false;
}

/* Set, change or remove the password; every entry is stored again */

static void changepassword(void)
{
    char password[MAXPASSWORD + 1], again[MAXPASSWORD + 1], line[80];
    char salt[17];
    u32 newkey[4];
    int failed;

    if (!askpassword("¬ ´qÑ¡ (§¡¶‰¡ ~Enter~: ´qÑ¡ ´ô´‘)", password)) return;
    if (password[0] != '\0') {
        if (!askpassword("¬ ´qÑ¡Ÿi Ðe ¤å ”á", again)) return;
        if (strcmp(password, again) != 0) {
            status(" – ´qÑ¡ˆa ”aŸs“¡”a. ¤aŽ»¡ ´g´v¯s“¡”a. ´a¢ ‹i®Aa...");
            getxch();
            return;
        }
        status(" ·©‹¡Ÿi ´qÑ¡ÑÁÐa“e º—...");
        sprintf(salt, "%08lx%08lx", (u32)time(NULL) ^ ((u32)rand() << 16),
                (u32)hl_clock() ^ ((u32)rand() << 12));
        makekey(newkey, password, salt);
        failed = reencrypt(CURKEY, newkey);
        memcpy(key, newkey, sizeof(key));
        haskey = true;
        strcpy(cfgsalt, salt);
        keycheck(key, cfgcheck);
    } else {
        if (!haskey) return;
        status(" ·©‹¡· ´qÑ¡Ÿi Î“e º—...");
        failed = reencrypt(key, defkey);
        haskey = false;
        cfgsalt[0] = cfgcheck[0] = '\0';
    }
    savecfg();
    if (failed > 0) {
        sprintf(line, " ·©‹¡ %dÍe·e ¤aŽ»¡ ¡µÐ–¯s“¡”a. ´a¢ ‹i®Aa...", failed);
        status(line);
        getxch();
    }
}


/** Viewing ****************************************************************/

static void showday(void)
{
    load();
    drawweekday();
    drawtext();
    if (!written) {     /* An empty day shows where the entry will begin */
        char prefix[40];

        dateprefix(prefix);
        hsetcolor(HINT);
        hputsxy(PADX, PADY, prefix);
        hsetcolor(INK);
    }
}

static void redraw(void)
{
    hsetbkcolor(PAPER);
    hsetcolor(INK);
    hclrscr();
    barpos = barthumb = -1;     /* The scroll bar is gone too */
    drawheader();
    drawweekday();
    drawtext();
    if (!written) {
        char prefix[40];

        dateprefix(prefix);
        hsetcolor(HINT);
        hputsxy(PADX, PADY, prefix);
        hsetcolor(INK);
    }
}


/** The settings window ****************************************************/

#define NITEMS 12

/* The colors on the status line can also be left to the program */

static char *inkname(int color)
{
    return (color < 0) ? "¸a•·" : colors[color].name;
}

static int nextink(int value, int delta)
{
    return (value + 1 + delta + NCOLORS + 1) % (NCOLORS + 1) - 1;
}

/* The status line while the settings are open; it shows the colors */
/* of the status line as they are set                               */

#define SETSTATUS " ¥e‰wÐa¡e ¤a¡ ¸â¶w–S“¡”a|~¬w/Ða~ ‰¡Ÿa‹¡|~¹Á/¶~ ¤aŽ‹¡" \
                  "|~Enter~ ¥e‰w|~Esc~ ”h‹¡"

static void drawsetitem(int i, bool selected)
{
    static char *label[NITEMS] = {
        "¹A¡¢", "¤‰w¬‚", "‹i¸a¬‚", "¹A¡¢ ¬w¸a¬‚", "¬wÈº‰ ¬‚",
        "”eÂ‚Ç¡ ¬‚", "Š¦…¬å ¬‚", "¬é¡w ¬‚", "‹i©", "¸aÌe", "º‰ a’‘",
        "´qÑ¡"
    };
    char value[80], text[80];

    switch (i) {
    case 0:  sprintf(value, "%s", cfg.title);                    break;
    case 1:  sprintf(value, "< %s >", colors[cfg.paper].name);   break;
    case 2:  sprintf(value, "< %s >", colors[cfg.ink].name);     break;
    case 3:  sprintf(value, "< %s >", colors[cfg.box].name);     break;
    case 4:  sprintf(value, "< %s >", colors[cfg.bar].name);     break;
    case 5:  sprintf(value, "< %s >", inkname(cfg.keyink));      break;
    case 6:  sprintf(value, "< %s >", inkname(cfg.sepink));      break;
    case 7:  sprintf(value, "< %s >", inkname(cfg.barink));      break;
    case 8:  sprintf(value, "< %s >", fonts[cfg.font].name);     break;
    case 9:  sprintf(value, "< %s >", keyboards[cfg.keyboard]);  break;
    case 10: sprintf(value, "< %s >", wraps[cfg.wrap]);          break;
    default: sprintf(value, "%s", haskey ? "ˆéa ·¶·q" : "´ô·q");  break;
    }
    sprintf(text, " %-12s %-32s", label[i], value);
    hsetbkcolor(BLACK);
    hsetcolor(YELLOW);
    hsetreverse(selected);
    hputsxy(SETX + 2, SETY + 3 + i, text);
    hsetreverse(false);
    hsetbkcolor(PAPER);
    hsetcolor(INK);
}

/* A line in the middle of the settings window; a cell is a byte */

static void putcentered(int y, char *text)
{
    hputsxy(SETX + (SETW - (int)strlen(text)) / 2, y, text);
}

/* The text of the window; it covers itself, so it can be drawn again */
/* (in another font, for example) without clearing anything           */

static void drawsettext(int item)
{
    int i;

    hsetbkcolor(BLACK);
    hsetcolor(YELLOW);
    putcentered(SETY + 1, "¬é¸÷");
    hsetcolor(HINT);
    putcentered(SETY + SETH - 3, "¬w/Ða ‰¡Ÿa‹¡   ¹Á/¶ ¤aŽ‹¡");
    putcentered(SETY + SETH - 2, "Enter ¥e‰w   Esc ”h‹¡");
    hsetbkcolor(PAPER);
    hsetcolor(INK);
    for (i = 0; i < NITEMS; i++) drawsetitem(i, i == item);
}

static void drawsettings(int item)
{
    openwindow(SETX, SETY, SETW, SETH);
    drawsettext(item);
}

/* Draw everything again where it is, without clearing the screen: */
/* each piece of text covers what was there before                 */

static void repaint(int item)
{
    int i;

    drawheader();
    drawweekday();
    for (i = top; i < top + PADH; i++) drawline(i);
    if (!written) {
        char prefix[40];

        dateprefix(prefix);
        hsetcolor(HINT);
        hputsxy(PADX, PADY, prefix);
        hsetcolor(INK);
    }
    status(SETSTATUS);
    drawsettext(item);
}

/* The next color for a setting; the ink and the paper never get */
/* the same color                                                */

static int nextcolor(int value, int delta, int avoid)
{
    do value = (value + delta + NCOLORS) % NCOLORS;
    while (value == avoid);
    return value;
}

static void edittitle(void)
{
    char title[MAXTITLE + 1];

    strcpy(title, cfg.title);
    hsetbkcolor(BLACK);
    hsetcolor(WHITE);
    hgotoxy(SETX + 16, SETY + 3);
    _hangulmode = true;
    hsetbufcursor(FRAMECURSOR, FRAMECURSOR, BOX);
    if (hgetline((byte *)title, MAXTITLE) != ERROR && _lastkey != ESC) {
        trim((byte *)title);
        if (title[0] != '\0') strcpy(cfg.title, title);
    }
    hsetbkcolor(PAPER);
    hsetcolor(INK);
}

static void settings(void)
{
    int item = 0, c, delta;
    void (*hook)(bool) = _hookhangulmodetoggle;
    void (*inshook)(bool) = _hookinsertmodetoggle;

    _hookhangulmodetoggle = NULL;   /* The status line belongs to us */
    _hookinsertmodetoggle = NULL;
    status(SETSTATUS);
    drawsettings(item);
    for (;;) {
        c = getxch();
        if (c == ESC || c == F9) break;

        switch (c) {
        case UPARROW:
        case DOWNARROW:
            drawsetitem(item, false);
            item = (item + ((c == UPARROW) ? NITEMS - 1 : 1)) % NITEMS;
            drawsetitem(item, true);
            break;
        case '\r':
            if (item == 0) {
                edittitle();
                drawheader();           /* Only what the title touches */
                drawsetitem(item, true);
            } else if (item == 11) {
                changepassword();
                drawsetitem(item, true);
                status(SETSTATUS);
            }
            break;
        case LEFTARROW:
        case RIGHTARROW:
            delta = (c == LEFTARROW) ? -1 : +1;
            switch (item) {
            case 1:
                cfg.paper = nextcolor(cfg.paper, delta, cfg.ink);
                break;
            case 2:
                cfg.ink = nextcolor(cfg.ink, delta, cfg.paper);
                break;
            case 3:
                cfg.box = nextcolor(cfg.box, delta, -1);
                break;
            case 4:
                cfg.bar = nextcolor(cfg.bar, delta, -1);
                break;
            case 5:
                cfg.keyink = nextink(cfg.keyink, delta);
                break;
            case 6:
                cfg.sepink = nextink(cfg.sepink, delta);
                break;
            case 7:
                cfg.barink = nextink(cfg.barink, delta);
                break;
            case 8:
                cfg.font = (cfg.font + delta + NFONTS) % NFONTS;
                applyfont();
                repaint(item);
                break;
            case 9:
                cfg.keyboard = (cfg.keyboard + delta + NKEYBOARDS) %
                               NKEYBOARDS;
                applykeyboard();
                break;
            case 10:    /* The text on the screen is laid out again */
                cfg.wrap = (cfg.wrap + delta + NWRAPS) % NWRAPS;
                builddoc();
                settop(top);
                drawscrollbar();
                repaint(item);
                break;
            }
            applycolors();
            if (item != 0) drawsetitem(item, true);
            break;
        }
    }
    _hookhangulmodetoggle = hook;
    _hookinsertmodetoggle = inshook;
    savecfg();
    closewindow();
}


/** Help *****************************************************************/

/* The help window covers the writing area below its first line */

#define HELPX PADX
#define HELPY (PADY + 1)
#define HELPW PADW
#define HELPH 20

/* A line of the help: names of keys between '~'.  A line beginning */
/* with '@' is centered, and '#' (after it) makes it a heading.      */

static char *helptext[] = {
    "",
    "@–‹¡ ·©‹¡¸w 1.3",
    "@Ïa¡‹aœ£·: Ða“i­¡ (2026)",
    "",
    "@ÐeœaÏa¡ 3.0 Ðe‹i œa·¡§aœáŸ¡· DJGPP ·¡¯¢Ìe·a¡  e—k",
    "@ÑÁ¡e·e 'Àå¸­¡‘e –‹¡'· ÄñÏAÈá ·©‹¡Ÿi ¥¥˜ö¯s“¡”a.",
    "",
    "[¥¡‹¡]  ~Enter~ ¸b¬÷  ~F3~ ”ib  ~F5~ ¸¬—  ~F9~ ¬é¸÷  ~Del~ »¡¶‘",
    "        ~¹Á/¶~ Ðaž ´|–á  ~Ctrl+¹Á/¶~ ¸b¬÷i  ~Home~ µ¡“i",
    "        ~¬w/Ða~ ~PgUp~ ~PgDn~ ¯aÇa©  ~Esc~ ¹·ža",
    "",
    "[¸b¬÷]  ~Alt-X~ ¸b¬÷  aÃ±  ~Esc~ Âá­¡  ~Ins~ ¬s·³/®¸÷",
    "        ~Shift-Space~ ~F2~ Ðe/µw  ~Enter~ ¢…”e a’‹¡",
    "        ~Home~/~End~ º‰ Àá·q/{  ~Ctrl+Home~/~End~ ·©‹¡ Àá·q/{",
    "",
    "[”ib]  ~¤wÐ·Ç¡~ i¼a  ~PgUp~ ~PgDn~ ”i  ~Ctrl+PgUp~ ~PgDn~ Ð",
    "        ~Ctrl+¹Á/¶~ ¸b¬÷i  ~Home~ µ¡“i  ~Enter~ µi‹¡",
    "",
};

#define NHELP ((int)(sizeof(helptext) / sizeof(helptext[0])))

static void puthelpline(int x, int y, char *text)
{
    char part[100];
    bool iskey = false;
    int n, color = YELLOW;

    if (*text == '@') {         /* Centered: the '~' take no room */
        char *p;

        text++;
        for (n = 0, p = text; *p != '\0'; p++)
            if (*p != '~' && *p != '#') n++;
        x += (HELPW - 4 - n) / 2;
    }
    if (*text == '#') {
        text++;
        color = LIGHTRED;
    }
    hsetbkcolor(BLACK);
    while (*text != '\0') {
        if (*text == '~') {
            text++;
            iskey = !iskey;
            continue;
        }
        n = strcspn(text, "~");
        memcpy(part, text, n);
        part[n] = '\0';
        hsetcolor(iskey ? LIGHTGREEN : color);
        hputsxy(x, y, part);
        x += n;
        text += n;
    }
    hsetbkcolor(PAPER);
    hsetcolor(INK);
}

static void help(void)
{
    int i;

    openwindow(HELPX, HELPY, HELPW, HELPH);
    for (i = 0; i < NHELP; i++) puthelpline(HELPX + 2, HELPY + 1 + i, helptext[i]);
    status(" ´a¢ ‹i®Aa ’Ÿa¡e ”hÓ³“¡”a.");
    getxch();
    closewindow();
}


/** The calendar ***********************************************************/

#define CALW 39
#define CALH 14
#define CALX (PADX + (PADW - CALW) / 2)
#define CALY 7
#define CELLW 5

static bool isleap(int y)
{
    return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
}

static int monthdays(int y, int m)
{
    static const int days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};

    return (m == 2 && isleap(y)) ? 29 : days[m - 1];
}

/* 0 = Sunday (Zeller's congruence for the Gregorian calendar) */

static int weekdayof(int y, int m, int d)
{
    int k, j;

    if (m < 3) m += 12, y--;
    k = y % 100;
    j = y / 100;
    return ((d + 13 * (m + 1) / 5 + k + k / 4 + j / 4 + 5 * j) + 6) % 7;
}

static bool hasentry(long date)
{
    return db_neighbour(date - 1, +1) == date;
}

/* One day of the grid; cell is 0 to 41, the days of the month start */
/* in the column of its first weekday                                */

static void drawcalcell(int y, int m, int cell, long selected, long now)
{
    int first = weekdayof(y, m, 1);
    int d = cell - first + 1;
    int col = cell % 7, row = cell / 7;
    char text[CELLW + 1];
    long date = y * 10000L + m * 100 + d;
    bool mark;

    if (d < 1 || d > monthdays(y, m)) {
        sprintf(text, "%*s", CELLW, "");
        hsetbkcolor(BLACK);
        hputsxy(CALX + 2 + col * CELLW, CALY + 4 + row, text);
        hsetbkcolor(PAPER);
        return;
    }
    mark = hasentry(date);
    sprintf(text, " %2d%c ", d, mark ? '*' : ' ');
    hsetbkcolor(BLACK);
    hsetcolor(mark ? LIGHTGREEN : (col == 0) ? LIGHTRED : YELLOW);
    hsetreverse(date == selected);
    hsetunder(date == now);
    hputsxy(CALX + 2 + col * CELLW, CALY + 4 + row, text);
    hsetunder(false);
    hsetreverse(false);
    hsetbkcolor(PAPER);
    hsetcolor(INK);
}

/* The month: title and all 42 cells, each covering what was there */

static void drawcalmonth(int y, int m, long selected, long now)
{
    static char *names[] = {"·©", "¶©", "ÑÁ", "®", "¡¢", "‹q", "É¡"};
    char text[CALW + 1];
    int i;

    sprintf(text, "%d‘e %2d¶©", y, m);
    hsetbkcolor(BLACK);
    hsetcolor(YELLOW);
    hputsxy(CALX + (CALW - (int)strlen(text)) / 2, CALY + 1, text);
    for (i = 0; i < 7; i++) {
        hsetcolor((i == 0) ? LIGHTRED : YELLOW);
        hputsxy(CALX + 2 + i * CELLW + 1, CALY + 3, names[i]);
    }
    hsetbkcolor(PAPER);
    hsetcolor(INK);
    for (i = 0; i < 42; i++) drawcalcell(y, m, i, selected, now);
}

/* Show the calendar and let a day be chosen; true if one was chosen. */
/* *date is the day to start from and the day chosen.                 */

static bool calendar(long *date)
{
    struct tm t;
    time_t now = time(NULL);
    long todaydate, sel = *date, next;
    int y, m, d, oldy, oldm, olddays, c, cell;
    bool chosen = false;

    t = *localtime(&now);
    todaydate = daynumber(&t);

    openwindow(CALX, CALY, CALW, CALH);
    hsetbkcolor(BLACK);
    hsetcolor(HINT);
    hputsxy(CALX + 2, CALY + 11, "¤wÐ·Ç¡ i¼a  PgUp/PgDn ”i  * ¸b¬÷i");
    hputsxy(CALX + 2, CALY + 12, "Ctrl+¹Á/¶ ¸b¬÷i¡  Enter µi‹¡  Esc");
    hsetbkcolor(PAPER);
    hsetcolor(INK);
    status(" ”ib: i¼aŸi ‰¡Ÿa‰¡ ~Enter~Ÿi ’Ÿa­A¶a.");

    y = (int)(sel / 10000), m = (int)(sel / 100 % 100), d = (int)(sel % 100);
    drawcalmonth(y, m, sel, todaydate);

    for (;;) {
        c = getxch();
        if (c == ESC || c == F3) break;
        if (c == '\r') {
            chosen = true;
            break;
        }
        oldy = y, oldm = m;
        olddays = d;
        switch (c) {
        case LEFTARROW:  d -= 1; break;
        case RIGHTARROW: d += 1; break;
        case UPARROW:    d -= 7; break;
        case DOWNARROW:  d += 7; break;
        case PGUPKEY:    m -= 1; break;
        case PGDNKEY:    m += 1; break;
        case CTRL_PGUP:  y -= 1; break;
        case CTRL_PGDN:  y += 1; break;
        case HOMEKEY:
            y = (int)(todaydate / 10000);
            m = (int)(todaydate / 100 % 100);
            d = (int)(todaydate % 100);
            break;
        case CTRL_LEFT:
        case CTRL_RIGHT:
            next = db_neighbour(sel, (c == CTRL_LEFT) ? -1 : +1);
            if (next == 0) continue;
            y = (int)(next / 10000);
            m = (int)(next / 100 % 100);
            d = (int)(next % 100);
            break;
        default:
            continue;
        }

        /* Normalize: days run over into the next or the last month */

        while (m < 1) m += 12, y--;
        while (m > 12) m -= 12, y++;
        if (c == PGUPKEY || c == PGDNKEY || c == CTRL_PGUP || c == CTRL_PGDN)
            if (d > monthdays(y, m)) d = monthdays(y, m);
        while (d < 1) {
            if (--m < 1) m = 12, y--;
            d += monthdays(y, m);
        }
        while (d > monthdays(y, m)) {
            d -= monthdays(y, m);
            if (++m > 12) m = 1, y++;
        }
        if (y < 1900) y = 1900, m = 1, d = 1;
        if (y > 2099) y = 2099, m = 12, d = 31;

        sel = y * 10000L + m * 100 + d;
        if (y == oldy && m == oldm) {   /* Only two cells change */
            cell = weekdayof(y, m, 1) + olddays - 1;
            drawcalcell(y, m, cell, sel, todaydate);
            drawcalcell(y, m, weekdayof(y, m, 1) + d - 1, sel, todaydate);
        } else drawcalmonth(y, m, sel, todaydate);
    }
    closewindow();
    if (chosen) *date = sel;
    return chosen;
}


/** Main *******************************************************************/

void main(void)
{
    char text[80];
    long number;
    int c, imported;

    loadcfg();

    inithanlib(STDMODE, HANVGA, DEFHANFONT, DEFENGFONT);
    if (hgraphresult() < NOERROR)
        puterr("·¡ Ïa¡‹aœ‘·e VGAˆa ·¶´á´¡ Ðs“¡”a.\r\n", 1);

    /* The line input: keep the line as it is when it is opened */

    _allowfirstdelline = false;
    _allowcanceldelline = false;
    _restoreline = false;
    _endcursor = true;

    applyfont();
    applycolors();
    applykeyboard();
    _hookhangulmodetoggle = hookhangulmodetoggle;
    _hookinsertmodetoggle = hookinsertmodetoggle;
    sethangulkeys();

    srand((unsigned)time(NULL) ^ (unsigned)hl_clock());

    if (db_open(DBFILE) != 0)
        puterr("DIARY.DBŸi µi ® ´ô¯s“¡”a.\r\n", 1);
    imported = importold();

    /* With a password, nothing is shown before it has been given */

    hsetbkcolor(PAPER);
    hsetcolor(INK);
    hclrscr();
    drawheader();
    if (!openlock()) {
        db_close();
        closehan();
        exit(1);
    }
    sealplain();

    today();
    load();
    redraw();

    if (imported > 0) {
        sprintf(text, " µ¸å ·©‹¡ %dÍe·i DIARY.DB¡ µ«‰v¯s“¡”a. ´a¢ ‹i®Aa...",
                imported);
        status(text);
        getxch();
    }

    for (;;) {
        viewstatus();
        c = getxch();
        if (c == ESC) break;

        switch (c) {
        case '\r':
            if (unreadable) break;      /* It must not be overwritten */
            if (!written) hclrscrxy(PADX, PADY, PADX + PADW - 1, PADY);
            writeentry();
            if (!written) showday();
            break;
        case F1:
            help();
            break;
        case F5:
            if (written && !unreadable) replay();
            break;
        case F9:
            settings();
            break;
        case F3:
            number = daynumber(&day);
            if (calendar(&number)) {
                setday(number);
                showday();
            }
            break;
        case DELKEY:
            if (written && confirm(" ·¡ i· ·©‹¡Ÿi »¡¶‰Œa¶a? (~Y~/~N~)")) {
                db_delete(daynumber(&day));
                showday();
            }
            break;
        case UPARROW:
            scrollto(top - 1);
            break;
        case DOWNARROW:
            scrollto(top + 1);
            break;
        case PGUPKEY:
            scrollto(top - (PADH - 1));
            break;
        case PGDNKEY:
            scrollto(top + (PADH - 1));
            break;
        case LEFTARROW:
            moveday(-1);
            showday();
            break;
        case RIGHTARROW:
            moveday(+1);
            showday();
            break;
        case CTRL_LEFT:
        case CTRL_RIGHT:
            number = neighbour((c == CTRL_LEFT) ? -1 : +1);
            if (number != 0) {
                setday(number);
                showday();
            }
            break;
        case HOMEKEY:
            today();
            showday();
            break;
        }
    }
    db_close();
    closehan();
}
