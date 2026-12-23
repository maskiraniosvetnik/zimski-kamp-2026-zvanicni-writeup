# Dan 2 — Mreže

**HUB201 Winter Cyber Camp · 14–18. decembar 2026 · Beograd**  
Osnovni trek · zvanični writeup

Kako uređaji komuniciraju i šta se vidi u mrežnom saobraćaju. Dan obuhvata tri zadatka dana (M1–M3) i bonus mrežne izazove (BO2*).

---

## M1 · Otvoreni portovi
**100 poena** · Mreže

**Zadatak.** Server firme Primer d.o.o. je u tvojoj lab mreži pod imenom meta. Administratori kažu da na njemu rade samo veb i SSH. Proveri da li je to cela istina.

### Rešenje

- Pun skan portova (bez `-p-` se port ne vidi): `nmap -p- meta # otkriva port 47230 (pored 21/22/80/8080 iz podrazumevanog skana)`

- Pročitaj banner tog servisa:
```
nc meta 47230 # "Primer sync daemon 0.9 spreman. Kod za aktivaciju: WSK{e608d2387728}"
 # ili: nmap -sV -p 47230 meta
```

**Flag:** `WSK{e608d2387728}`

---

## M2 · Skriveni zapis
**200 poena** · Mreže

**Zadatak.** Firma Primer d.o.o. drži interni domen primer.internal na svom DNS serveru. Kolega tvrdi da u DNS-u nema ničeg tajnog, jer se tamo vide samo adrese servera.

### Rešenje

Namenski put (preko SPF include):

```
dig primer.internal TXT

dig _spf-d2j8.primer.internal TXT

```

Prečica (zona dozvoljava AXFR):

```
dig AXFR primer.internal @ns1.primer.internal # cela zona; flag u include TXT zapisu
```

**Flag:** `WSK{fe295ca09c57}`

---

## M3 · Lozinka u saobraćaju
**200 poena** · Mreže

**Zadatak.** U Wireshark-u nađi kredencijale poslate nešifrovano.

**Fajlovi:** `kancelarija.pcap` (38.3 MB)

### Rešenje

FTP ide u čistom tekstu: komande idu jednom TCP vezom, a sadržaj preuzetog fajla **drugom** vezom.

1. Wireshark: filter `ftp` → vide se `USER`/`PASS` i `RETR <fajl>`. U terminalu:

`tshark -r ftp_kredencijali.pcap -Y ftp`

2. Sadržaj preuzetog fajla ide `ftp-data` vezom — prati tu TCP vezu:

```
tshark -r ftp_kredencijali.pcap -q -z follow,tcp,ascii,0
 # (poslednji broj je redni broj TCP veze: 0, 1, ... — probaj dok ne vidiš sadržaj fajla)
```

 U Wireshark-u: filter `ftp-data` → desni klik → Follow → TCP Stream.

3. Flag je sadržaj preuzetog fajla: **WSK{FTP=FLAG:)}**.

**Flag:** `WSK{FTP=FLAG:)}`

---

## BO2C · Rečna Luka — mapiranje mreže (1/3)
**150 poena** · Mreže · težina: srednje · ATT&CK: T1046

**Zadatak.** Firma „Rečna Luka d.o.o.” (rečna logistika) dojavila je da im nešto tiho radi na mreži — servis koji niko iz IT-ja ne prepoznaje. Ti si mlađi mrežni analitičar; dobijaš terminal u njihovoj izolovanoj mreži. Javljaju se dve mašine: `stanica` i `ns` (DNS server firme).

### Rešenje

Jedan terminal, dve mašine: `stanica` (više servisa) i `ns` (DNS, resolver).

Networking recon lanac koji spaja tri veštine dana: skeniranje portova → DNS/AXFR → virtuelni host.

#### BO2C — Mapiranje mreže (150, srednje)

```
nmap -p- stanica # servis na visokom portu 51337 (nije u podrazumevanih ~1000)
nc stanica 51337 # banner: "Kod zadatka: WSK{...}" (flag) + "Pristupni token: <hex>"
```

#### BO2D — Skriveni zapis (250, srednje)

```
dig axfr recna-luka.internal # prenos zone (ns dozvoljava AXFR)

```

#### BO2E — Panel po meri (300, teško)

```
curl http://panel.recna-luka.internal/<token> # <token> sa bannera iz BO2C

```

**Flag:** `WSK{123b0f7b6cecd08c}`

---

## BO2F · Odjek skeniranja
**150 poena** · Mreže · težina: srednje · ATT&CK: T1046

**Zadatak.** Kurirska firma „Brzi Paket d.o.o.” primetila je da je nepoznat računar (`10.40.7.66`) noćas skenirao njihove servere. Ti si u SOC timu i dobio si snimak saobraćaja (`skeniranje.pcap`).

**Fajlovi:** `skeniranje.pcap` (419 KB)

### Rešenje

- Otvoren port = server odgovara **SYN/ACK**. Zatvoren = RST/ACK. Filtriran (25, 111 na .10) = bez odgovora (nmap ponovi SYN).

- Wireshark: `ip.src==10.40.1.10 && tcp.flags.syn==1 && tcp.flags.ack==1` → kolona Source Port.

- tshark: `tshark -r skeniranje.pcap -Y "ip.src==10.40.1.10 && tcp.flags.syn==1 && tcp.flags.ack==1" -T fields -e tcp.srcport | sort -n | uniq`

- Na kraju se skener poveže na visoki port (banner „BP-Sync 2.1“). Taj port je već na spisku.

**Odgovor:** `22,80,443,514,53906`

---

## BO2B · Tihi odliv
**200 poena** · Mreže · težina: srednje · ATT&CK: T1048.003

**Zadatak.** Snimili smo mrežni saobraćaj zaražene radne stanice. Ona ne šalje fajl napolje direktno — umesto toga pravi mnogo DNS upita ka poddomenima jednog istog domena. U imenima tih poddomena je sakriven podatak koji napadač iznosi (DNS exfiltration, T1048).

**Fajlovi:** `snimak.pcap` (1 KB)

### Rešenje

DNS exfiltration. U Wireshark-u filter `dns`. Jedan domen (sync-telemetry.net) se ponavlja desetine puta sa poddomenima oblika `<broj>.<heks>.exfil.sync-telemetry.net`; ostali upiti su obični (google, windowsupdate…). Izdvoji iz tih upita par (broj, heks), poređaj po broju (na mreži su ispremeštani), spoji heks delove i dekodiraj: `bytes.fromhex("…").decode()` → flag.

tshark varijanta: `tshark -r snimak.pcap -Y "dns && dns.qry.name contains exfil" -T fields -e dns.qry.name`, pa posortiraj i sastavi.

Uči da DNS često niko ne gleda, pa je omiljen kanal za tiho iznošenje podataka (T1048.003), i da ga otkriva neobičan obrazac: mnogo dugačkih, nasumičnih poddomena jednog domena. Vrednost je slučajna po kampu.

**Flag:** `WSK{dn5_3xf1l_4a7c}`

---

## BO2G · Tajno kucanje
**200 poena** · Mreže · težina: srednje · ATT&CK: T1205.001

**Zadatak.** Na serveru `10.40.1.20` firme „Brzi Paket” neko je ostavio skriveni ulaz. Port tog ulaza je zatvoren za sve. Otvara se tek kad mu klijent „pokuca” pravim redosledom: pošalje pokušaje povezivanja (SYN) na tri zatvorena porta, jedan za drugim (*port knocking*). Tek posle toga skriveni port prihvata vezu.

**Fajlovi:** `kucanje.pcap` (15 KB)

### Rešenje

Port knocking. Napadač 10.40.9.14 → server 10.40.1.20. Odgovor: `kuc1,kuc2,kuc3,port` (Flag iznad).

#### Tok u snimku (filter `ip.addr==10.40.9.14`)

- SYN na skriveni port → **RST/ACK** (zatvoren).

- Pogrešno kucanje: ista tri porta, ali drugim redom (kuc3, kuc1, kuc2), svaki RST → skriveni port opet RST.

- Tačno kucanje: kuc1, kuc2, kuc3 (svaki RST) → SYN na skriveni port → **SYN/ACK**, veza, banner „Pristup odobren. Dobrodošao nazad, operateru.“, `whoami` → `svc-paket`.

Filter za SYN-ove napadača: `ip.src==10.40.9.14 && tcp.flags.syn==1 && tcp.flags.ack==0`. Kucanje = tri SYN-a neposredno pre SYN-a koji je dobio SYN/ACK.

**Odgovor:** `41272,58017,48453,23089`

---

## BO2H · Jedan od mnogih
**200 poena** · Mreže · težina: srednje · ATT&CK: T1568.002

**Zadatak.** Neki zlonamerni programi ne nose u sebi adresu svog servera (C2). Umesto toga svaki dan izmisle gomilu nasumičnih imena domena i redom pitaju DNS za njih. Napadač je registrovao samo jedno od tih imena, i program se javlja na prvo koje postoji. To se zove DGA (*domain generation algorithm*).

**Fajlovi:** `dns_oluja.pcap` (16 KB)

### Rešenje

- `dns.flags.rcode==3` → skoro svi odgovori idu na 10.40.5.33 (Statistics → Endpoints → IPv4).

- `dns.flags.rcode==0 && ip.dst==10.40.5.33` → obična imena (portal, mail, ntp…) + **jedno nasumično**.

- Potvrda: `ip.src==10.40.5.33 && tcp.flags.syn==1` ide baš na IP iz tog odgovora.

tshark: `tshark -r dns_oluja.pcap -Y "dns.flags.rcode==0 && ip.dst==10.40.5.33" -T fields -e dns.qry.name -e dns.a`

#### Mamci

- `gooogle.com` (tipfeler) i `wpad.brzi-paket.internal`: NXDOMAIN kod drugih računara.

- `x9f3k2qd81.cdn-slike.net`: izgleda nasumično i ima odgovor, ali za 10.40.5.40, a ne za zaraženi računar.

**Odgovor:** `526g7r24tdg.com`

---

## BO2I · Prepisana zona
**200 poena** · Mreže · težina: srednje · ATT&CK: T1590.002

**Zadatak.** Na M2 si koristio prenos zone (AXFR) da vidiš sve DNS zapise jednog domena. Isto je uradio i napadač, ali na mreži firme „Brzi Paket”. Mi imamo snimak tog prenosa (`prenos_zone.pcap`).

**Fajlovi:** `prenos_zone.pcap` (5 KB)

### Rešenje

- Filter `dns.qry.type==252` → odgovor sa ns1 → Answers (ili Follow TCP Stream).

- `bekap.brzi-paket.internal CNAME arhiva-0N.brzi-paket.internal` → A zapis tog `arhiva-0N` = odgovor.

- tshark: `tshark -r prenos_zone.pcap -Y "dns.qry.type==252 && dns.flags.rcode==0" -V | grep -E "bekap|arhiva"`

#### Mamci

- `arhiva-01` ima TXT „uloga=bekap (STARI, ugasen 2026-06; novi server je pod imenom bekap)“. To NIJE odgovor, ali TXT upućuje na CNAME.

- arhiva-01…04 svi imaju A zapise u 10.40.2.x.

**Odgovor:** `10.40.2.118`

---

## BO2K · Slovo po slovo
**200 poena** · Mreže · težina: srednje · ATT&CK: T1040

**Zadatak.** Telnet je stariji brat SSH-a, ali bez šifrovanja: sve što ukucaš putuje mrežom kao običan tekst. Uz to, Telnet šalje svaki pritisnut taster u **posebnom paketu**. Server obično vraća svako slovo nazad (eho), pa se na ekranu vidi šta kucaš. Kod lozinke ga ne vraća.

**Fajlovi:** `telnet.pcap` (11 KB)

### Rešenje

- Follow → TCP Stream: posle drugog „Password:“ vidi se npr. `Kurir#f4X.78`. **`.` je 0x7f**, koji briše prethodni znak `X`. Tačno je `Kurir#f478`.

- Provera bajt po bajt: `tshark -r telnet.pcap -Y "tcp.dstport==23 && tcp.len>0" -T fields -e telnet.data` (Backspace se vidi kao prazan red ili `\x7f`), ili Follow u prikazu Hex Dump.

**Odgovor:** `Kurir#f478`

---

## BO2L · Pošta sa prilogom
**200 poena** · Mreže · težina: srednje · ATT&CK: T1040, T1114

**Zadatak.** Koleginica iz firme „Brzi Paket” preuzela je poštu starim protokolom POP3 (port 110), bez šifrovanja. U snimku `posta.pcap` se vidi kako se prijavila i kako je preuzela tri poruke, sa svim prilozima.

**Fajlovi:** `posta.pcap` (7 KB)

### Rešenje

- File → Export Objects → IMF → sačuvaj „Novi pristupni podaci za portal.eml“ → otvori u Thunderbirdu, ili kopiraj base64 blok i dekoduj (CyberChef „From Base64“, `base64 -d`).

- tshark: `tshark -r posta.pcap --export-objects imf,posta`, pa dekoduj base64 deo iz .eml fajla.

- Follow TCP Stream takođe pokazuje celu poruku.

**Flag:** `WSK{8b3009e47e8c5f9d}`

---

## BO2N · Ping sa prtljagom
**200 poena** · Mreže · težina: srednje · ATT&CK: T1048.003

**Zadatak.** `ping` šalje ICMP poruku „echo request”, a druga strana vraća „echo reply” sa **istim podacima**. Ti podaci su obično dosadni: Windows šalje abecedu, a Linux niz bajtova koji redom rastu. Ali niko ne brani programu da u ping upiše nešto drugo, pa neki napadači tako iznose podatke kroz mrežu koja propušta samo ping.

**Fajlovi:** `ping.pcap` (5 KB)

### Rešenje

```
tshark -r ping.pcap -Y "icmp.type==8 && ip.src==10.40.5.77" -T fields -e data.data | cut -c1-6 | tr -d '\n' | xxd -r -p
```

Wireshark: filter `icmp.type==8 && ip.src==10.40.5.77`, u svakom paketu prva 3 bajta polja Data. Ili dodaj Data kao kolonu, Export Packet Dissections → CSV, pa CyberChef „From Hex“.

**Flag:** `WSK{7f6d65bd35fcf60a}`

---

## BO2O · Ko se krije iza imena
**200 poena** · Mreže · težina: srednje · ATT&CK: T1595.003

**Zadatak.** U lancu „Rečna Luka” panel se pojavio tek kad si ga zatražio pod pravim imenom hosta (virtuelni host, zaglavlje `Host:`). Napadač na mreži firme „Brzi Paket” nije znao to ime, pa ga je pogađao: na isti web server (`10.40.1.80`) poslao je preko sto zahteva, svaki sa drugim imenom (*vhost fuzzing*, alat ffuf).

**Fajlovi:** `vhost.pcap` (128 KB)

### Rešenje

- Filter `http.response`, kolona Content-Length (ili `http.content_length_header`), sortiraj → izdvoje se odgovori druge veličine. U odgovoru sa „Administratorski panel“ → [Request in frame] → Host.

- tshark: `tshark -r vhost.pcap -Y 'http.response.code==200 && http.content_length_header!=191' -T fields -e http.response_for.uri -e http.content_length_header` (`http.response_for.uri` sadrži ime hosta), pa proveri koja je panel, a koja webpošta.

- Ili: Edit → Find Packet → String „Administratorski“.

**Odgovor:** `tabla-z6.brzi-paket.internal`

---

## BO2D · Rečna Luka — skriveni zapis (2/3)
**250 poena** · Mreže · težina: srednje · ATT&CK: T1590.002

**Zadatak.** Banner sa `stanica` kaže da se provera panela i njegova adresa nalaze u **DNS TXT zapisima** domena `recna-luka.internal`. Pitaj baš taj DNS server (`ns`) — kao `dig @ns1...` na M2.

### Rešenje

bonus, srednje (250). Drugi deo lanca „Rečna Luka” (BO2C → BO2D → BO2E); isti terminal i mete (`stanica`, `ns`) kao BO2C (`terminal_of: BO2C`). Ceo lanac je i u writeup-u BO2C.

**Flag (BO2D):** `WSK{62d0f2851ad2}` — TXT zapis `panel-provera` u zoni `recna-luka.internal`.

#### DNS: TXT / AXFR

Banner iz BO2C kaže „pogledaj u DNS”. Zonski server `ns` dozvoljava prenos zone (**AXFR**), pa se ceo sadržaj povuče jednom komandom; ili se direktno traže TXT zapisi. Mora se pitati **eksplicitno** zonski server (`@ns…`), jer bez toga ime na internoj mreži ne rekurzira:

```
dig @ns.recna-luka.internal axfr recna-luka.internal # prenos cele zone

dig @ns.recna-luka.internal txt recna-luka.internal

```

#### Kako se dolazi do odgovora

- BO2C banner upućuje na DNS. `ns` je DNS meta (vidi se iz BO2C ili `nmap`).

- `dig @ns... axfr` vrati celu zonu: među TXT zapisima je `panel-provera=WSK{...}` (flag) i `panel-host=...` (meta za BO2E). `spf`/`dmarc` TXT su mamci.

**Flag:** `WSK{62d0f2851ad2}`

---

## BO2J · Arhiva pod ključem
**250 poena** · Mreže · težina: srednje · ATT&CK: T1040, T1560.001

**Zadatak.** Na M3 si iz FTP saobraćaja pročitao lozinku i sadržaj fajla. Ovde je magacioner firme „Brzi Paket” preko FTP-a preuzeo dva fajla, a jedan je ZIP arhiva zaključana lozinkom. Kao i mnogi ljudi, koristio je istu lozinku svuda.

**Fajlovi:** `ftp_prenos.pcap` (8 KB)

### Rešenje

- `ftp` → `PASS <lozinka>`, `RETR izvestaj_q4.zip`.

- File → Export Objects → FTP-DATA → sačuvaj `izvestaj_q4.zip` (ili Follow TCP Stream na toj ftp-data vezi → Show as Raw → Save as). tshark: `tshark -r ftp_prenos.pcap --export-objects ftp-data,izvoz`

- `unzip -P '<lozinka>' izvestaj_q4.zip` (ili 7-Zip / Windows) → `pristup.txt`.

**Flag:** `WSK{abeb8efa11582b48}`

---

## BO2E · Rečna Luka — panel po meri (3/3)
**300 poena** · Mreže · težina: teško · ATT&CK: T1071.001

**Zadatak.** Sad imaš sve: iz BO2C „pristupni token”, iz BO2D naziv hosta `panel.recna-luka.internal`. Taj panel ne vidiš kad samo otvoriš IP adresu `stanica` — server ga prikazuje tek kad ga zatražiš pod tim imenom hosta (virtuelni host). Otvori panel pod pravim imenom i na putanji koja je baš tvoj token — tamo je poslednji flag.

### Rešenje

bonus, teško (300). Treći deo lanca „Rečna Luka”; isti terminal i mete kao BO2C/BO2D (`terminal_of: BO2C`). Spaja token sa bannera (BO2C) i panel-host iz DNS-a (BO2D).

**Flag (BO2E):** `WSK{3492baf18f0a}` — telo odgovora panela.

#### Virtuelni host + tajna putanja

Panel je **Host-header vhost** na meti `stanica` (vidi se samo pod imenom `panel.recna-luka.internal`, ne po IP-u). Putanja je „pristupni token” (8 heks znakova) sa bannera sync servisa iz BO2C:

```

curl http://panel.recna-luka.internal/<token> # -> WSK{3492baf18f0a}
```

#### Kako se dolazi do odgovora

- Iz BO2C se uzme „Token panela” sa bannera (`stanica:51337`).

- Iz BO2D (DNS TXT `panel-host`) se zna ime vhost-a `panel.recna-luka.internal`.

- `curl http://panel.recna-luka.internal/<token>` — panel odgovara samo pod tim imenom i samo na putanji koja je token; telo sadrži flag.

**Flag:** `WSK{3492baf18f0a}`

---

## BO2M · Odliv u komadima
**300 poena** · Mreže · težina: teško · ATT&CK: T1048.003, T1132.001

**Zadatak.** Napadač iznosi podatke iz firme „Brzi Paket” kroz DNS (*DNS exfiltration*). Podatke sakriva u imenima poddomena svog domena. Ovaj je pažljiviji od običnog:

**Fajlovi:** `odliv.pcap` (15 KB)

### Rešenje

```
tshark -r odliv.pcap -Y 'dns.flags.response==0 && dns.qry.name contains ".up."' -T fields -e dns.qry.name \
 | sort -u | sort -t. -k2,2 | cut -d. -f1 | tr -d '\n' | tr a-z A-Z | base32 -d
```

(`sort -t. -k2,2` radi jer su redni brojevi iste dužine, 2 heks znaka.) Ili CyberChef: spoji pa „From Base32“.

Svaki komad od 8 znakova je pun base32 blok (5 bajtova), pa se može dekodirati i posebno.

**Flag:** `WSK{3a744a98cdcbbc60}`

---

## BO2Q · Tiho brojanje
**350 poena** · Mreže · težina: teško · ATT&CK: T1048, T1001

**Zadatak.** Računar `10.40.5.90` firme „Brzi Paket” ponaša se čudno. Svake sekunde pošalje po jedan pokušaj povezivanja (SYN) na server `10.40.1.20`, svaki put na sledeći port, i svaki put dobije odbijanje. Liči na spor, dosadan port sken. Paketi ne nose nikakve podatke (nemaju payload). Ipak, IT tim sumnja da tim „skenom” iz firme curi poruka.

**Fajlovi:** `sken.pcap` (45 KB)

### Rešenje

```
tshark -r sken.pcap -Y "ip.src==10.40.5.90 && tcp.flags.syn==1" -T fields -e ip.id | sed 's/0x//' | tr -d '\n' | xxd -r -p
```

Wireshark: isti filter, desni klik na Identification → Apply as Column, pa prepiši/eksportuj (File → Export Packet Dissections → CSV) i CyberChef „From Hex”.

**Flag:** `WSK{15c2401d97fd9bc4}`

---

## BO2S · Čovek u sredini
**350 poena** · Mreže · težina: teško · ATT&CK: T1557.002

**Zadatak.** U lokalnoj mreži računari ne šalju pakete po IP adresi, nego po MAC adresi mrežne kartice. Koja MAC adresa pripada kojoj IP adresi, saznaju protokolom **ARP** („Ko ima 10.40.6.1? Javi se”). ARP nema nikakvu proveru: svako može da odgovori „to sam ja”. Napadač tako može da ubedi kolegu da je on ruter, a ruter da je on kolega. Ceo saobraćaj onda ide kroz njegov računar (*ARP spoofing*, *man-in-the-middle*).

**Fajlovi:** `lan.pcap` (11 KB)

### Rešenje

- Analyze → Expert Information: „Duplicate IP address configured (10.40.6.1)” i „(10.40.6.12)”. Filter `arp.duplicate-address-detected` → Sender MAC = napadač.

- `arp.opcode==1 && eth.src==<MAC napadača>` → „Tell <IP napadača>”.

- Potvrda: `http.request` ima dva primerka po zahtevu žrtve. eth.dst prvog je MAC napadača.

**Odgovor:** `10.40.6.166`

---

## BO2P · Ključ ispod otirača
**400 poena** · Mreže · težina: teško · ATT&CK: T1040, T1552.001

**Zadatak.** HTTPS (TLS) šifruje saobraćaj, pa u snimku vidiš samo nečitljive bajtove. Postoji jedan izuzetak. Programeri ponekad, radi otklanjanja grešaka, uključe promenljivu `SSLKEYLOGFILE`. Tada program zapisuje tajne ključeve svake TLS sesije u tekstualni fajl (*key log*). Ko ima taj fajl, može da dešifruje te sesije u Wireshark-u.

**Fajlovi:** `https.pcap` (15 KB)

### Rešenje

- `http` → odgovor na `/raw/...` je key log. File → Export Objects → HTTP → Save kao `keys.log` (ili Follow HTTP Stream, kopiraj redove sa tajnama u fajl).

- Edit → Preferences → Protocols → TLS → (Pre)-Master-Secret log filename = `keys.log`.

- Filter `http` → sada se vidi `GET /nalog` i odgovor 200. U njemu je „Interni kod za proveru: WSK{…}”. tshark: `tshark -r https.pcap -o tls.keylog_file:keys.log -Y http -V | grep WSK`

**Flag:** `WSK{482b23d91342f2b9}`

---

## BO2R · Komande iz oblaka
**450 poena** · Mreže · težina: teško · ATT&CK: T1071.004, T1105, T1132.001

**Zadatak.** Do sada si gledao kako podaci kroz DNS cure napolje. Ovaj program na računaru `10.40.5.61` koristi DNS u oba smera:

**Fajlovi:** `c2_dns.pcap` (10 KB)

### Rešenje

```
tshark -r c2_dns.pcap -Y 'dns.flags.response==1 && dns.qry.name contains ".c.azur"' -T fields -e dns.txt | while read t; do echo "$t" | base64 -d; echo; done
tshark -r c2_dns.pcap -Y 'dns.flags.response==1 && dns.qry.name contains ".f.azur"' -T fields -e dns.qry.name -e dns.txt | sort -u | cut -f2 | tr -d '\n' | base64 -d > faza2.zip
unzip -P '<lozinka>' faza2.zip && cat beleska.txt
```

**Flag:** `WSK{7c239b5ec39bde23}`
