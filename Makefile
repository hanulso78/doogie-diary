# Makefile of the diary (Hanla Pro 3.0, DJGPP port)
#
#   make            build diary.exe (stripped of its symbols)
#   make clean      remove diary.exe
#
# Build the library first (make in ../hlpro4djgpp/src).  DIARY.C is generated from
# DIARY.U8, which is the same text in UTF-8; after editing DIARY.U8 run
# "make source" (needs Python 3) and then make.

CROSS  = i586-pc-msdosdjgpp-
CC     = $(CROSS)gcc
STRIP  = $(CROSS)strip
PYTHON = python
HLDIR  = ../hlpro4djgpp/src

CFLAGS = -O2 -std=gnu89 -w -I$(HLDIR)/include
LIBS   = $(HLDIR)/lib/libhanla.a -lm

all: diary.exe

diary.exe: diary.c diarydb.c diarydb.h $(HLDIR)/lib/libhanla.a
	$(CC) $(CFLAGS) -o $@ diary.c diarydb.c $(LIBS)
	$(STRIP) $@

source:
	$(PYTHON) $(HLDIR)/tools/u2johab.py diary.u8 diary.c

clean:
	rm -f diary.exe

.PHONY: all source clean
