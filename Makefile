VER=	0.2

PREFIX?=	/usr/local
LOCALBASE?=	${PREFIX}
INSTALL?=	install
POD2MAN?=	pod2man
PROVE?=		prove

SCRIPT=	filter-mimedefang.pl
MAN8=	filter-mimedefang.8
BINDIR=	${LOCALBASE}/libexec/smtpd
MANDIR=	${LOCALBASE}/man/man8

all: build

build: ${MAN8}

${MAN8}: ${SCRIPT}
	${POD2MAN} --section=8 ${SCRIPT} > ${MAN8}

install: build
	${INSTALL} -d ${DESTDIR}${BINDIR}
	${INSTALL} -d ${DESTDIR}${MANDIR}
	${INSTALL} -m 0555 ${SCRIPT} ${DESTDIR}${BINDIR}
	${INSTALL} -m 0644 ${MAN8} ${DESTDIR}${MANDIR}

test:
	${PROVE} -I. t/

dist: build
	${INSTALL} -d filter-mimedefang-${VER}
	${INSTALL} -m 0555 ${SCRIPT} filter-mimedefang-${VER}
	${INSTALL} -m 0644 ${MAN8} filter-mimedefang-${VER}
	${INSTALL} -m 0644 Makefile README.MD LICENSE filter-mimedefang-${VER}
	tar zpcvf filter-mimedefang-${VER}.tar.gz filter-mimedefang-${VER}
	rm -rf filter-mimedefang-${VER}

clean:
	rm -f ${MAN8} filter-mimedefang-${VER}.tar.gz

.PHONY: all build install test dist clean
