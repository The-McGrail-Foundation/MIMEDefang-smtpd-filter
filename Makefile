VER=	1.0

PREFIX?=	/usr/local
LOCALBASE?=	${PREFIX}
INSTALL?=	install
POD2MAN?=	pod2man
PROVE?=		prove

SCRIPT=	filter-mimedefang.pl
MAN8=	filter-mimedefang.8
BINDIR=	${LOCALBASE}/libexec/smtpd
MANDIR=	${LOCALBASE}/man/man8
PERLLIBDIR?=	${LOCALBASE}/libdata/perl5/site_perl
LIB=	lib/Mail/MIMEDefang/OpenSMTPD.pm

all: build

build: ${MAN8}

${MAN8}: ${SCRIPT}
	${POD2MAN} --section=8 ${SCRIPT} > ${MAN8}

install: build
	${INSTALL} -d ${DESTDIR}${BINDIR}
	${INSTALL} -d ${DESTDIR}${MANDIR}
	${INSTALL} -m 0555 ${SCRIPT} ${DESTDIR}${BINDIR}
	${INSTALL} -m 0644 ${MAN8} ${DESTDIR}${MANDIR}
	${INSTALL} -d ${DESTDIR}${PERLLIBDIR}/Mail/MIMEDefang
	${INSTALL} -m 0444 ${LIB} ${DESTDIR}${PERLLIBDIR}/Mail/MIMEDefang

test:
	${PROVE} -Ilib t/

dist: build
	${INSTALL} -d filter-mimedefang-${VER}
	${INSTALL} -m 0555 ${SCRIPT} filter-mimedefang-${VER}
	${INSTALL} -m 0644 ${MAN8} filter-mimedefang-${VER}
	${INSTALL} -m 0644 Makefile README.MD LICENSE filter-mimedefang-${VER}
	${INSTALL} -d filter-mimedefang-${VER}/lib/Mail/MIMEDefang filter-mimedefang-${VER}/t
	${INSTALL} -m 0644 ${LIB} filter-mimedefang-${VER}/lib/Mail/MIMEDefang
	${INSTALL} -m 0644 t/*.t filter-mimedefang-${VER}/t
	tar zpcvf filter-mimedefang-${VER}.tar.gz filter-mimedefang-${VER}
	rm -rf filter-mimedefang-${VER}

clean:
	rm -f ${MAN8} filter-mimedefang-${VER}.tar.gz

.PHONY: all build install test dist clean
