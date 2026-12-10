CC?=cc
CFLAGS?=-O
LIBS=`[ \`uname\` = "SunOS" ] && echo -lsocket -lnsl -lsendfile`

all: darkhttpd

darkhttpd: darkhttpd.c
	$(CC) $(CFLAGS) $(LDFLAGS) $(LIBS) darkhttpd.c -o $@

# Native Windows build (MinGW-w64, e.g. w64devkit).  Targets Windows XP+.
darkhttpd.exe: darkhttpd.c
	$(CC) $(CFLAGS) $(LDFLAGS) darkhttpd.c -o $@ -lws2_32 -lshell32

test:
	$(MAKE) -C devel

clean:
	rm -f darkhttpd core darkhttpd.core darkhttpd-static darkhttpd-static.core

.PHONY: all clean
