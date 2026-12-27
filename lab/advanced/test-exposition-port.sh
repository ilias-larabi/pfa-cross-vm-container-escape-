#!/bin/bash
# Etape 29 : quand un port publie est-il vraiment joignable depuis l'hote ?
SRV='while true; do nc -l -p 5432 </dev/null >/dev/null; done'
test_hote(){ timeout 3 bash -c '</dev/tcp/127.0.0.1/15432' 2>/dev/null && echo JOIGNABLE || echo INJOIGNABLE; }
docker rm -f pfa_db >/dev/null 2>&1; docker network rm pfa_int pfa_pub >/dev/null 2>&1
docker network create --internal pfa_int >/dev/null; docker network create pfa_pub >/dev/null
docker run -d --name pfa_db --network pfa_int -p 15432:5432 alpine sh -c "$SRV" >/dev/null; sleep 2
echo "1. reseau internal seul + ports       : $(test_hote)"
docker rm -f pfa_db >/dev/null
docker create --name pfa_db --network pfa_int -p 15432:5432 alpine sh -c "$SRV" >/dev/null
docker network connect pfa_pub pfa_db; docker start pfa_db >/dev/null; sleep 2
echo "2. internal + reseau public + ports   : $(test_hote)"
docker rm -f pfa_db >/dev/null
docker run -d --name pfa_db --network pfa_int alpine sh -c "$SRV" >/dev/null; sleep 2
echo "3. correction (internal, sans ports)  : $(test_hote)"
echo "   acces legitime depuis pfa_int      : $(docker run --rm --network pfa_int alpine sh -c 'nc -w 2 pfa_db 5432 </dev/null && echo JOIGNABLE || echo INJOIGNABLE')"
docker rm -f pfa_db >/dev/null; docker network rm pfa_int pfa_pub >/dev/null
