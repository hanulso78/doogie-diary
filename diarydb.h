/*
 *      File DIARYDB.H
 *      A small database of diary entries in one file
 *
 *      Each record holds the entry of one day, keyed by the date as a
 *      number YYYYMMDD.  The data of a record are bytes the database does
 *      not look into (the diary stores its text, encrypted or not).
 */


#ifndef _DIARYDB_H_
#define _DIARYDB_H_

#define DB_MAXRECORD 70000L     /* Bytes of data in a record, at most */

#ifdef __cplusplus
extern "C" {
#endif

/* Open the database, creating it if there is none; 0 if done, -1 on error */

int  db_open(const char *path);

/* Close the database; it is compacted first if much space is unused */

void db_close(void);

/* The dates that have a record, in ascending order: db_date(0) to   */
/* db_date(db_count() - 1)                                           */

long db_count(void);
long db_date(long i);

/* The nearest date with a record before (direction < 0) or after date; */
/* 0 if there is none                                                   */

long db_neighbour(long date, int direction);

/* Read the record of date into memory from malloc, with a NUL byte  */
/* after the data.  1: read  0: no record  -1: error                 */

int  db_get(long date, unsigned char **data, long *len);

/* Store the record of date, replacing the old one; 0 if done, -1 on error */

int  db_put(long date, const unsigned char *data, long len);

/* Remove the record of date; 0 if done or if there was none, -1 on error */

int  db_delete(long date);

/* Write the file again without the space of replaced and removed records */

int  db_compact(void);

#ifdef __cplusplus
}
#endif

#endif
