# Dan 5 — CTF takmičenje

**HUB201 Winter Cyber Camp · 14–18. decembar 2026 · Beograd**  
Osnovni trek · zvanični writeup

Jeopardy CTF sa zadacima iz sve četiri oblasti kampa (nove varijante zadataka sa dana 1–4).

---

## COF1 · Zaboravljeni token
**100 poena** · Forenzika · težina: lako · ATT&CK: T1140

**Zadatak.** U fajlu `app.conf` je obična konfiguracija aplikacije. Jedan komentar krije rezervni token, zapisan kao base64 da se "ne vidi na prvi pogled". Dekoduj ga: dobijena vrednost je flag (predaj je kao WSK{vrednost}).

**Fajlovi:** `app.conf`

### Rešenje

U app.conf, komentar u [backup] sekciji ima base64 niz posle "rezervni token:".

echo '<niz>' | base64 -d → vrednost tokena; flag je WSK{vrednost} (prihvata se i sama vrednost).

U fajlu je kodirana samo vrednost, bez WSK{ }, pa grep za kodirani početak flaga ne pomaže. Vrednost je slučajna po kampu.

**Flag:** `WSK{09dbb95176640eb2}`

---

## COF2 · Niska u gomili
**100 poena** · Forenzika · težina: lako · ATT&CK: T1027

**Zadatak.** `program.bin` je binarni fajl. Takvi fajlovi skoro uvek sadrže čitljive delove teksta (poruke, imena, putanje). Izvuci čitljive niske i među njima pronađi flag.

**Fajlovi:** `program.bin`

### Rešenje

strings program.bin | grep WSK → flag. Binarni sadržaj je slučajan po kampu, flag je jedna od niski.

Na Windowsu: strings.exe (Sysinternals) ili CyberChef "Extract strings".

**Flag:** `WSK{063a8d8b72c27f8f}`

---

## COF3 · Čudan posetilac
**100 poena** · Forenzika · težina: lako · ATT&CK: T1071.001

**Zadatak.** `access.log` je dan rada veb servera: stotine zahteva. Skoro svi imaju običan User-Agent (Chrome, Firefox, botovi). Jedan zahtev ima User-Agent koji nije pravi pregledač nego base64 niz. Nađi taj zahtev i dekoduj njegov User-Agent: dobijena vrednost je flag (predaj je kao WSK{vrednost}).

**Fajlovi:** `access.log` (44 KB)

### Rešenje

U access.log svi User-Agent-i su normalni osim jednog koji je base64.

grep -oE '"[A-Za-z0-9+/]{16,}={0,2}"' access.log → nađe čudan UA; base64 -d → vrednost; flag je WSK{vrednost} (prihvata se i sama vrednost). Kodirana je samo vrednost, bez WSK{ }, pa grep za kodirani početak flaga ne pomaže.

Uči da se u logovima kriju tragovi u poljima koja se retko gledaju (UA). Vrednost slučajna po kampu.

**Flag:** `WSK{195693f4e200da4f}`

---

## COF15 · Test za daltoniste
**200 poena** · Forenzika · težina: teško · ATT&CK: T1027.003

**Zadatak.** `tablice.png` su tri tablice za proveru vida za boje (kao kod lekara). U svakoj su dva znaka napisana narandžasto-crvenim kružićima među zelenim kružićima iste svetline.

**Fajlovi:** `tablice.png` (130 KB)

### Rešenje

Tablice: (['XH', '58', 'RD'],) -> WSK{XH58RD}. Bez boja: Split Colour Channels -> red. Mamac PNG tekst: WSK{RNB8CN}.

**Flag:** `WSK{XH58RD}`

---

## COF16 · Spljošteno
**200 poena** · Forenzika · težina: teško · ATT&CK: T1027.003

**Zadatak.** Pokvaren skener je dokument sačuvao kao `traka.png`: tekst je spljošten na visinu od svega 14 piksela, a uz to je i okrenut kao u ogledalu. Vrati sliku u normalan oblik i pročitaj flag.

**Fajlovi:** `traka.png` (16 KB)

### Rešenje

Resize 1400x2100 bez aspekta + Flip Horizontal: WSK{spljosteno-y4cpw}. Mamac PNG tekst: WSK{spljosteno-wsny9}.

**Flag:** `WSK{spljosteno-y4cpw}`

---

## COF9 · Crni snimak
**200 poena** · Forenzika · težina: teško · ATT&CK: T1027.003

**Zadatak.** Sigurnosna kamera u kancelariji je u 02:14 snimila `snimak.png`. Slika izgleda potpuno crno. Pikseli ipak nisu svi nula: kamera je zabeležila malo svetla, samo je razlika među nijansama toliko mala da je oko ne vidi. Na monitoru je bio zalepljen papirić. Šta piše na njemu?

**Fajlovi:** `snimak.png` (209 KB)

### Rešenje

Normalise Image -> papirić: WSK{mrak-krije-ygnhs}. Mamac PNG tekst: WSK{kamera-02-zcemj}.

**Flag:** `WSK{mrak-krije-ygnhs}`

---

## COC14 · Zapetljani kablovi
**250 poena** · Forenzika · težina: teško · ATT&CK: T1027

**Zadatak.** U razvodnom ormanu (`orman.png`) je 12 kablova. Svaki ide od jednog slova na levoj letvici do jednog porta desno (1 do 12). Prati svaki kabl i zapiši koje slovo stiže na koji port.

**Fajlovi:** `orman.png` (46 KB)

### Rešenje

Slovo->port: (['u->6', 'v->4', 'j->7', '4->9', '3->1', 'q->2', '3->11', 's->8', 'v->5', 'z->12', '4->10', 'f->3'],) -> WSK{3qfvvujs443z}. Mamac (letvica odozgo): WSK{uvj43q3svz4f}.

**Flag:** `WSK{3qfvvujs443z}`

---

## COF11 · Treptanje
**250 poena** · Forenzika · težina: teško · ATT&CK: T1565.001

**Zadatak.** Bezbednosna kamera je ujutru i uveče snimila isti zid sa grafitima slova (`jutro.png` i `vece.png`). Tokom dana je neko promenio tačno 10 slova. Nova slova (sa VEČERNJE slike), čitana sleva nadesno, daju flag: WSK{10 slova}. Slova sa jutarnje slike na tim mestima su mamac.

**Fajlovi:** `blink.html` (471 KB), `jutro.png` (118 KB), `vece.png` (118 KB)

### Rešenje

Nova slova sa vece.png sleva nadesno: WSK{qutcwtagkx}. Mamac = jutarnja slova WSK{nrqk3fgpxn}. (x, staro, novo): ([(64, 'n', 'q'), (148, 'r', 'u'), (248, 'q', 't'), (319, 'k', 'c'), (380, '3', 'w'), (516, 'f', 't'), (645, 'g', 'a'), (703, 'p', 'g'), (790, 'x', 'k'), (871, 'n', 'x')],)

**Flag:** `WSK{qutcwtagkx}`

---

## COF12 · Isečen dokument
**250 poena** · Forenzika · težina: teško · ATT&CK: T1485

**Zadatak.** Iz kancelarije uprave smo izvukli isečen dokument: 25 uspravnih traka (`iseceno.png`), izmešanih. Složi trake u pravi redosled i pročitaj novi pristupni kod. Na papiru je i stari kod, koji više ne važi: to nije flag.

**Fajlovi:** `iseceno.png` (45 KB), `slagalica.html` (75 KB)

### Rešenje

Složene trake: WSK{seckalica-hmnxr}. Mamac (stari kod na papiru): WSK{seckalica-wdzpq}. Redosled (traka i je na prikazanoj poziciji): ([9, 14, 12, 15, 19, 18, 8, 5, 11, 3, 0, 21, 6, 24, 20, 2, 1, 10, 16, 22, 13, 17, 7, 23, 4],)

**Flag:** `WSK{seckalica-hmnxr}`

---

## COF13 · Pokvaren displej
**250 poena** · Forenzika · težina: teško · ATT&CK: T1027

**Zadatak.** Displej trezora prikazuje tajni kod heksadecimalnim ciframa (0-9 i A-F), ali je pokvaren: segmenti nasumično trepere, pa na svakoj fotografiji (`displej1.png`, `displej2.png`, `displej3.png`) svetli samo deo segmenata. Svaki segment koji je deo cifre svetli na BAR JEDNOJ od tri fotografije.

**Fajlovi:** `displej1.png` (23 KB), `displej2.png` (23 KB), `displej3.png` (23 KB), `preklapanje.html` (5 KB)

### Rešenje

Unija 3 foto (lighten): ('57534b7b646973702d337865367d',) -> From Hex: WSK{disp-3xe6}. Mamac PNG tekst displej1: WSK{disp-y7a6}.

**Flag:** `WSK{disp-3xe6}`

---

## COF14 · Magična slika
**250 poena** · Forenzika · težina: teško · ATT&CK: T1027.003

**Zadatak.** `magicna.png` je "magična slika" (stereogram sa nasumičnim tačkama): obrazac tačkica se ponavlja udesno svakih nekoliko desetina piksela, a tamo gde je skriven tekst ponavlja se malo ranije. Zato tekst "iskoči" u 3D ako gledaš razrokim ili opuštenim pogledom.

**Fajlovi:** `magicna.png` (148 KB), `pomeraj.html` (5 KB)

### Rešenje

SIRDS period 96 (tekst 86); pomeraj.html na 96 px: WSK{3d-k8kdc}. Mamac PNG tekst: WSK{3d-yucdv}.

**Flag:** `WSK{3d-k8kdc}`

---

## COF17 · Harmonika
**250 poena** · Forenzika · težina: teško · ATT&CK: T1027

**Zadatak.** Na papiru `harmonika.png` su dva teksta isečena u uske uspravne trake i složena naizmenično: traka prvog teksta, traka drugog, traka prvog... Zato se vidi samo zajednički početak, a kraj je kaša.

**Fajlovi:** `harmonika.html` (5 KB), `harmonika.png` (42 KB)

### Rešenje

harmonika.html širina 7, početak 30, prve trake: WSK{harmonika-pzsy8q}. Druge trake (mamac): WSK{harmonika-2b4vyd}.

**Flag:** `WSK{harmonika-pzsy8q}`

---

## COF7 · Nevidljivo mastilo
**250 poena** · Forenzika · težina: teško · ATT&CK: T1027.003

**Zadatak.** Iz kancelarije je procureo dopis `dopis.png`. Kod koji se na papiru vidi je stari i više ne važi (to nije flag).

**Fajlovi:** `dopis.png` (280 KB)

### Rešenje

CyberChef Randomize Colour Palette -> u dnu papira: WSK{mastilo-bez-boje-9j2b} (boja 252,252,247 na papiru 252,251,247).

Mamci: odštampan kod WSK{pristup-portal-7f77}, PNG tekst WSK{mastilo-sa-bojom-bw6m}.

**Flag:** `WSK{mastilo-bez-boje-9j2b}`

---

## COF4 · Razglednica sa viškom
**300 poena** · Forenzika · težina: teško · ATT&CK: T1027.003, T1048

**Zadatak.** Iz firme je mejlom izašla slika `razglednica.jpg`. Na slici je samo more i pozdrav, ali je fajl veći nego što bi takva slika trebalo da bude, a pošiljalac je u julu imao pristup platnim spiskovima.

**Fajlovi:** `razglednica.jpg` (20 KB)

### Rešenje

- CyberChef Extract EXIF → ImageDescription `arhiva: Z2FsZWItNTU5MQ==` → From Base64 → lozinka `galeb-5591`.

- Scan for Embedded Files → PKZIP na offsetu 20478. Drop bytes (0, 20478) → Unzip (galeb-5591) → Decode text.

- U plata_jul.txt: `WSK{razglednica_sa_viskom_saqk}`. (Može i Extract Files → sačuvati ZIP → otvoriti lozinkom u 7-Zip/Windows.)

**Flag:** `WSK{razglednica_sa_viskom_saqk}`

---

## COF5 · Neuspela dostava
**300 poena** · Forenzika · težina: teško · ATT&CK: T1566.001, T1027

**Zadatak.** Ana iz računovodstva prijavila je sumnjiv mejl i sačuvala ga kao `neuspela_dostava.eml`. Mejl NE otvaraj u mejl programu: otvori ga kao običan tekst (npr. Notepad) i analiziraj.

**Fajlovi:** `neuspela_dostava.eml` (2 KB)

### Rešenje

- Otvori .eml kao tekst; prilog faktura_2026-1187.zip je base64 ispod Content-Disposition.

- CyberChef: From Base64 → Unzip → Decode text → HTML sa `var _0x5f = "..."` i atob(...reverse()).

- Uzmi niz: Reverse → From Base64 → URL `https://kurirex-dostava.test/preuzmi.php?id=7731&k=WSK{faktura_nije_faktura_n7kf}`. Usput: From je kurirex-dostava.test, a Reply-To i Received idu na mail-relay88.test (203.0.113.77) — klasičan phishing.

**Flag:** `WSK{faktura_nije_faktura_n7kf}`

---

## COF6 · Šapat u plavom
**300 poena** · Forenzika · težina: teško · ATT&CK: T1027.003

**Zadatak.** Kolega M. je sa "odmora" poslao razglednicu `razglednica2.png`. Bezbednosni tim sumnja da je u njoj sakriven kod. Golim okom se ne vidi ništa.

**Fajlovi:** `razglednica2.png` (1.2 MB)

### Rešenje

CyberChef View Bit Plane, Blue, bit 1 -> flag nacrtan u 2 reda: WSK{plavo-sapuce-jem5}.

Mamci: Extract LSB (R,G,B bit 0) daje AI-napomenu + WSK{plavo-sapuce-tdhm}; Red bit 1 nacrtan WSK{crveni-trag-7ya8}.

**Flag:** `WSK{plavo-sapuce-jem5}`

---

## COF8 · Dva koda
**300 poena** · Forenzika · težina: teško · ATT&CK: T1027.003

**Zadatak.** Na stolu kafića "Bajt" je ostao letak `letak.png` sa QR kodom "za Wi-Fi". Kad ga skeniraš, dobiješ nešto što liči na flag, ali to je mamac.

**Fajlovi:** `letak.png` (813 KB)

### Rešenje

View Bit Plane Green bit 2 -> QR -> Parse QR Code: WSK{dva-koda-beavd3}. Mamac: vidljivi QR = WSK{dva-koda-ysyved}.

**Flag:** `WSK{dva-koda-beavd3}`

---

## COC1 · Presretnuta poruka
**100 poena** · Kripto · težina: lako · ATT&CK: T1140

**Zadatak.** Presreli smo poruku koju je jedan agent poslao drugom (poruka.txt). Na prvi pogled je besmislica, ali razmaci, tačke i dužine reči stoje kao u običnoj rečenici, pa poruka sigurno nešto znači. Otkrij kako je sakrivena, vrati je u čitljiv oblik i pročitaj lozinku koju agenti razmenjuju: to je flag.

**Fajlovi:** `poruka.txt`

### Rešenje

CyberChef "ROT13 Brute Force", ili probaj sve pomeraje dok se ne pojavi čitljiva rečenica sa "WSK{...}". Flag je taj token. Pomeraj je slučajan po kampu.

**Flag:** `WSK{cf735d9b5311faf0}`

---

## COC2 · Jedan bajt
**100 poena** · Kripto · težina: lako · ATT&CK: T1140

**Zadatak.** Fajl `tajna.bin` izgleda kao smeće. Zapravo je tekst XOR-ovan jednim istim bajtom. Pronađi taj bajt (ima samo 256 mogućnosti) i pročitaj flag.

**Fajlovi:** `tajna.bin`

### Rešenje

Jednobajtni XOR: ceo tekst XOR-ovan istim bajtom. 256 mogućnosti → gruba sila.

CyberChef "XOR Brute Force" (key length 1), ili petlja koja proba sve ključeve i traži čitljiv tekst.

Tačan ključ otkriva rečenicu sa flagom WSK{...}. Ključ je slučajan po kampu.

**Flag:** `WSK{eeeb7594657edb33}`

---

## COC15 · Kockice
**200 poena** · Kripto · težina: teško · ATT&CK: T1027

**Zadatak.** Kockari su dogovarali šifru bacanjem kockica (`kockice.png`). Svaki par kockica je jedan znak: bela kockica je RED, žuta je KOLONA u tablici 6x6 koja je nacrtana na stolu. Parove čitaj sleva nadesno, red po red. Kockice su iskrivljene, pažljivo broj tačkice.

**Fajlovi:** `kockice.png` (47 KB)

### Rešenje

Parovi (bela,žuta): ([(2, 5), (3, 3), (1, 3), (2, 5), (1, 1), (4, 5), (3, 2), (4, 2), (6, 4), (6, 6)],) -> WSK{KOCKAWNT79}. Mamac PNG tekst: WSK{KOCKAE7BCU}.

**Flag:** `WSK{KOCKAWNT79}`

---

## COC3 · Sloj po sloj
**200 poena** · Kripto · težina: srednje · ATT&CK: T1132.001

**Zadatak.** Na zaraženom računaru forenzičari su našli fajl `slojevi.txt` sa jednim dugim nizom znakova. Napadači retko ostavljaju podatke u čitljivom obliku: pakuju ih tako da ih jednostavna pretraga po disku ne prepozna. Otkrij šta je u fajlu i raspakuj ga do kraja. Kad stigneš do čitljivog teksta, to je flag.

**Fajlovi:** `slojevi.txt`

### Rešenje

Tri sloja: base64 → heks → gzip → flag.

CyberChef recept: From Base64 → From Hex → Gunzip. Ili Python:

 import base64, gzip; gzip.decompress(bytes.fromhex(base64.b64decode(open('slojevi.txt').read()).decode()))

Flag je unutar gzip-a. Sadržaj je slučajan po kampu.

**Flag:** `WSK{cebdba0db058bda3}`

---

## COC11 · Lavirint
**250 poena** · Kripto · težina: teško · ATT&CK: T1027

**Zadatak.** Kurir je flag sakrio u lavirint (`lavirint.png`). Slova su rasuta po celom lavirintu, ali flag čine samo slova koja leže na JEDINOM putu od ulaza (zelena strelica, gore levo) do izlaza (crvena strelica, dole desno), redom kojim nailaziš na njih. Slova u ćorsokacima su mamci.

**Fajlovi:** `lavirint.png` (40 KB)

### Rešenje

Slova na putu ulaz->izlaz: WSK{lavirint-s8gsc}. Mamac PNG tekst: WSK{lavirint-cr8cj}. ('path 321 cells',)

**Flag:** `WSK{lavirint-s8gsc}`

---

## COC12 · Računaljka
**250 poena** · Kripto · težina: teško · ATT&CK: T1027

**Zadatak.** U učionici je ostala računaljka (`racunaljka.png`): 34 reda, u svakom 15 kuglica i crvena pregrada. U svakom redu prebroj kuglice gurnute DESNO od pregrade. To je broj od 0 do 15, odnosno jedna heksadecimalna cifra (10 = a, 11 = b, 12 = c, 13 = d, 14 = e, 15 = f).

**Fajlovi:** `racunaljka.png` (53 KB)

### Rešenje

Heks cifre: ('5 7 5 3 4 b 7 b 7 0 6 a 3 4 6 8 2 d 6 b 7 5 6 7 6 c 6 9 6 3 6 5 7 d',) -> From Hex: WSK{pj4h-kuglice}. Mamac PNG tekst: WSK{dma2-kuglice}.

**Flag:** `WSK{pj4h-kuglice}`

---

## COC13 · Kucanje kroz zid
**250 poena** · Kripto · težina: teško · ATT&CK: T1027

**Zadatak.** Zatvorenici iz ćelija 7 i 8 su se noću dopisivali kucanjem kroz zid, "kucajućim kodom" (tap code). Prislonili smo mikrofon na zid: `zid.png` je snimak jačine zvuka kroz vreme (svaki šiljak = jedan udarac, sitne neravnine su šum).

**Fajlovi:** `zid.png` (41 KB)

### Rešenje

Tap: ('5-5 / 2-4 / 1-4 / 2-4 / 3-2 / 1-1 / 4-5 / 4-3 / 2-4 / 2-1 / 1-4 / 4-5 / 3-5',) -> WSK{ZIDIMAUSIFDUP}. Mamac PNG tekst: WSK{ZIDIMAUSIAYXN}.

**Flag:** `WSK{ZIDIMAUSIFDUP}`

---

## COC16 · Metro
**250 poena** · Kripto · težina: teško · ATT&CK: T1027

**Zadatak.** Kurir je krenuo sa stanice označene zastavicom START na mapi `metro.png` i vozio se ovim redom:

**Fajlovi:** `metro.png` (37 KB)

### Rešenje

Ruta: (['zelena linija, 2 stanice na istok', 'braon linija, 3 stanice na sever', 'plava linija, 5 stanica na zapad', 'narandžasta linija, 2 stanice na jug', 'zelena linija, 4 stanice na istok', 'braon linija, 5 stanica na sever', 'crvena linija, 4 stanice na zapad', 'narandžasta linija, 4 stanice na jug', 'zelena linija, 4 stanice na istok'],) -> WSK{smagspcgs}. Mamac PNG tekst: WSK{2epd5kxw3}.

**Flag:** `WSK{smagspcgs}`

---

## COC17 · Inventar
**250 poena** · Kripto · težina: teško · ATT&CK: T1027

**Zadatak.** Na slici `magacin.png` su igračke razbacane po podu. Prebroj tačno ove (ostale oblike i boje ne računaj):

**Fajlovi:** `magacin.png` (35 KB)

### Rešenje

Brojevi: ([('crvenih zvezda', 9), ('plavih krugova', 4), ('zelenih trouglova', 6), ('žutih kvadrata', 14), ('ljubičastih krstića', 5), ('narandžastih krugova', 7)],) -> WSK{946e57}. Mamac PNG tekst: WSK{889477}.

**Flag:** `WSK{946e57}`

---

## COC18 · Stari telefon
**250 poena** · Kripto · težina: teško · ATT&CK: T1056.001

**Zadatak.** Na starim telefonima slova se kucaju više puta istim tasterom: 2 jednom = A, 2 dvaput = B, 2 triput = C, 7 četiri puta = S, i tako dalje (slova su ispisana na tasterima). Kad se slovo završi, telefon kratko čeka pa prelazi na sledeće.

**Fajlovi:** `kadrovi.png` (52 KB)

### Rešenje

Kadrovi: ('6 6 _ 6 6 6 _ 5 5 _ 4 4 4 _ 2 _ 3 3 _ 5 _ 2 2 2 _ 5 5 5 _ 9 _',) -> WSK{NOKIAEJCLW}. Mamac PNG tekst: WSK{NOKIATTNZM}.

**Flag:** `WSK{NOKIAEJCLW}`

---

## COC5 · Pesnikova šifra
**250 poena** · Kripto · težina: teško · ATT&CK: T1027

**Zadatak.** Iz zaplenjene sveske prepisana je jedna strana (`sveska.txt`): pesma i, na poleđini, kratak šifrovan red. Oblik `XXX{...}` odaje da je to flag, ali su slova promenjena.

**Fajlovi:** `sveska.txt`

### Rešenje

- Prva slova stihova: S-V-E-T-I-O-N-I-K → ključ `SVETIONIK`.

- CyberChef: Vigenère Decode (ključ SVETIONIK) na redu sa poleđine → `WSK{akrostih_cuva_tajnu_siws}`.

**Flag:** `WSK{akrostih_cuva_tajnu_siws}`

---

## COC8 · Prazan prostor
**250 poena** · Kripto · težina: teško · ATT&CK: T1027

**Zadatak.** Presreli smo pismo `pismo.txt`. Tekst je bezazlen, ali fajl ima nekoliko puta više bajtova nego što ima vidljivih slova. Između reči su ubačeni NEVIDLJIVI znakovi (znakovi nulte širine) koji nose skrivenu poruku u binarnom obliku: jedan znak znači 0, drugi 1.

**Fajlovi:** `pismo.txt` (7 KB)

### Rešenje

U+200D=0 U+2060=1 -> From Binary: WSK{nevidljivo-vqy866}. Mamac U+200B/U+200C: WSK{nevidljivo-6fgare}; Unicode tag kopija AI napomene u 1. redu.

**Flag:** `WSK{nevidljivo-vqy866}`

---

## COC9 · Satovi
**250 poena** · Kripto · težina: teško · ATT&CK: T1027

**Zadatak.** U hotelu je svaki gost na izlasku iz sobe ostavio jedan znak, a sat u sobi je stao u trenutku kad je izašao. Na slici `satovi.png` su sve sobe, ali izmešane: raspored na slici NIJE redosled.

**Fajlovi:** `satovi.png` (38 KB)

### Rešenje

Po vremenu 1..12: WSK{evm6eah4ukh8}. Raspored (pozicija: vreme=znak): (['10:50=k', '4:05=6', '11:25=h', '5:40=e', '6:40=a', '12:05=8', '9:35=u', '3:15=m', '1:05=e', '7:10=h', '8:25=4', '2:15=v'],). Mamac (po redovima): WSK{k6hea8umeh4v}.

**Flag:** `WSK{evm6eah4ukh8}`

---

## COF10 · Providne folije
**250 poena** · Kripto · težina: teško · ATT&CK: T1027

**Zadatak.** Kurir je nosio tri providne folije (`folija_A.png`, `folija_B.png`, `folija_C.png`) punim nasumičnih crno-belih tačkica. Ovo je "vizuelna kriptografija": svaka folija sama je čist šum, a kad se dve odgovarajuće stave jedna preko druge, pojavi se poruka.

**Fajlovi:** `folija_A.png` (84 KB), `folija_B.png` (84 KB), `folija_C.png` (84 KB), `preklapanje.html` (2 KB)

### Rešenje

A+C (multiply) = PRAVI: WSK{folije-pnu96p}. A+B = TEST: WSK{folije-qmax7j} (mamac). B+C = šum.

**Flag:** `WSK{folije-pnu96p}`

---

## COC10 · Otpornici
**300 poena** · Kripto · težina: teško · ATT&CK: T1027

**Zadatak.** Na stolu osumnjičenog je ostao protoboard (`protoboard.png`) sa 15 otpornika i kodom boja sa kutije. Svaki otpornik ima tri trake sa ciframa i jednu zlatnu traku. Tri cifre daju trocifreni broj, a svaki broj je jedan znak u ASCII tabeli (npr. 087 = W).

**Fajlovi:** `protoboard.png` (47 KB)

### Rešenje

ASCII decimale: ('087 083 075 123 111 116 112 111 114 045 101 121 110 106 125',) -> From Decimal: WSK{otpor-eynj}. Mamac PNG tekst: WSK{otpor-m8ks}.

**Flag:** `WSK{otpor-eynj}`

---

## COC4 · Poznati početak
**300 poena** · Kripto · težina: teško · ATT&CK: T1027

**Zadatak.** Presreli smo poruku (`presretnuto.txt`, heks zapis). Napadači su je šifrovali XOR-om sa kratkim ključem koji se ponavlja ukrug: 1. bajt poruke sa 1. znakom ključa, 2. sa 2. znakom, i tako redom, pa ispočetka. Ključ ne znamo i nije jedan bajt, pa probanje svih ključeva ne pomaže.

**Fajlovi:** `presretnuto.txt`

### Rešenje

- CyberChef: From Hex → XOR (ključ `WSK{`, UTF8). Prva 4 znaka izlaza = ključ `o45I`.

- From Hex → XOR sa ključem `o45I` → `WSK{poznat_pocetak_eqr8}`. Ideja: poznat otvoreni tekst (known plaintext) otkriva ključ ponavljajućeg XOR-a.

**Flag:** `WSK{poznat_pocetak_eqr8}`

---

## COC6 · Nepoznato pismo
**300 poena** · Kripto · težina: teško · ATT&CK: T1027

**Zadatak.** U fioci osumnjičenog našli smo svesku sa izmišljenim pismom. Na jednoj stranici je ključ (`kljuc.png`): svaki znak je nacrtan na mreži od 3x3 tačke, a ispod piše šta znači. Na drugoj stranici je poruka napisana rukom tim pismom (`poruka.png`).

**Fajlovi:** `kljuc.png` (31 KB), `poruka.png` (12 KB)

### Rešenje

Znak po znak po ključu kljuc.png: WSK{CRTEZ_NIJE_TEKST} (normalize lower).

Mamac: PNG tekst Comment-2 "prevod: WSK{RUKOPIS_JE_LAK}".

**Flag:** `WSK{CRTEZ_NIJE_TEKST}`

---

## COC7 · Signal sa žice
**300 poena** · Kripto · težina: teško · ATT&CK: T1029, T1048

**Zadatak.** U 2 sata noću dioda na ruteru je treptala čudno. Na nju smo zakačili logički analizator i snimili signal: `analizator.png` (red ispod je nastavak reda iznad, linija gore znači da je dioda upaljena).

**Fajlovi:** `analizator.png` (25 KB)

### Rešenje

Morze: ... .. --. -. .- .-.. -....- ... .- -....- --.. .. -.-. . -....- -.-- ..- ....- -.- -> WSK{SIGNAL-SA-ZICE-YU4K}. Mamac PNG tekst (UART): WSK{UART-9600-EXBB}.

**Flag:** `WSK{SIGNAL-SA-ZICE-YU4K}`

---

## CON1 · Prijava bez zaštite
**100 poena** · Mreže · težina: lako · ATT&CK: T1040

**Zadatak.** `prijava.pcap` je snimak saobraćaja. Neko se prijavio na interni panel preko običnog HTTP-a (ne HTTPS). HTTP Basic prijava ne šifruje lozinku — samo je base64-uje. Nađi zaglavlje `Authorization` i dekoduj ga; flag je lozinka (deo posle dvotačke), predata kao WSK{lozinka}.

**Fajlovi:** `prijava.pcap`

### Rešenje

Wireshark → filter http → "Follow HTTP stream" na zahtevu ka /panel. Vidi se "Authorization: Basic <base64>" (Wireshark ga i sam dekoduje: Credentials). Base64 dekodiranje daje "admin:<lozinka>"; flag je WSK{lozinka} (prihvata se i sama lozinka). Uči da HTTP Basic ne šifruje lozinku (samo base64) i da zato treba HTTPS. Lozinka je slučajna po kampu i nema WSK{ u sebi, pa grep za kodirani početak flaga ne pomaže.

**Flag:** `WSK{5ad1719ad780b80d}`

---

## CON2 · Poruka u DNS-u
**100 poena** · Mreže · težina: lako · ATT&CK: T1071.004

**Zadatak.** `dns.pcap` je mrežni snimak. Jedan uređaj je pitao DNS za neobično ime, a odgovor je stigao kao TXT zapis. TXT zapisi mogu da nose proizvoljan tekst — ovde je poruka base64-ovana. Nađi TXT odgovor, uzmi njegov sadržaj i dekoduj ga: dobijena vrednost je flag (predaj je kao WSK{vrednost}).

**Fajlovi:** `dns.pcap`

### Rešenje

Wireshark → filter dns → DNS response za _poruka.tunel.example sadrži TXT zapis. TXT vrednost je base64; dekoduj je → vrednost; flag je WSK{vrednost} (prihvata se i sama vrednost). Uči da DNS TXT može da nosi proizvoljne podatke (zloupotreba za exfiltraciju/C2) i da treba gledati i sadržaj DNS odgovora, ne samo imena. Vrednost slučajna po kampu.

Napomena: `strings` neće naći flag jer je u TXT-u base64-ovan — mora se pročitati i dekodovati; kodirana je samo vrednost (bez WSK{ }), pa ni grep za kodirani početak flaga ne pomaže.

**Flag:** `WSK{161a81dbe385fa77}`

---

## CON3 · Tihi upiti
**300 poena** · Mreže · težina: teško · ATT&CK: T1048.003, T1071.004

**Zadatak.** Dobili smo log DNS servera iz kancelarije (`dnsmasq.log`, oko 4400 redova, 2,5 sata saobraćaja). Sumnjamo da je neko iznosio podatke tako što ih je sakrio u imena koja je pitao DNS server.

**Fajlovi:** `dnsmasq.log` (315 KB)

### Rešenje

- Sumnjiv domen: `statsync-cdn.net`, pita ga samo 10.0.5.77, poddomeni oblika `NN-heks`, odgovor NXDOMAIN.

- CyberChef: Regular expression (List matches) `\d\d-[0-9a-f]+(?=\.statsync-cdn\.net)` → Unique → Sort → Find/Replace regex `^\d\d-` → '' → Remove whitespace → From Hex.

- Izlaz: `korisnik=ana.p;lozinka=Zima2026!;racunar=KNJ-07;WSK{dns_mrvice_e9cx}` (6 delova, 2 ponovljena upita).

**Flag:** `WSK{dns_mrvice_e9cx}`

---

## COO1 · Ko je Jelena
**100 poena** · OSINT · težina: lako · ATT&CK: T1589

**Zadatak.** Jelena J. je izmišljena osoba napravljena samo za kamp. Dato ti je pet njenih „javnih” tragova (profil, objave, CV). Niko od njih sam ne odaje sve, ali zajedno otkrivaju: u kom gradu živi, gde radi i odgovor na njeno sigurnosno pitanje („ime prvog ljubimca”). Flag su te tri stavke, razdvojene zarezom, tim redom.

**Fajlovi:** `cv.txt`, `forum_objava.txt`, `komentar_blog.txt`, `objava_instagram.txt`

### Rešenje

Ukrštanje izvora (sve izmišljeno, samo za kamp):

- grad: cv.txt "Mesto stanovanja: Zrenjanin" (potvrda: Tisa/kej na Instagramu, sedište u Zrenjaninu u komentaru).

- firma: profil_linkedin.txt "planer transporta u Dunav Logistika d.o.o."

- odgovor na sigurnosno pitanje (prvi ljubimac): forum_objava.txt "prvi pas se zvao Mrvica".

Flag: Zrenjanin,Dunav Logistika,Mrvica (velika/mala slova, kvačice i "d.o.o." se zanemaruju).

Ovo je fiksna priča (ne menja se po kampu).

Uči da bezazleni tragovi zajedno odaju mete i da su odgovori na sigurnosna pitanja često javni.

**Odgovor:** `Zrenjanin,Dunav Logistika,Mrvica`

---

## COO2 · Napredna pretraga
**100 poena** · OSINT · težina: lako · ATT&CK: T1593.002

**Zadatak.** `indeks.txt` je spisak svih stranica i fajlova jednog domena (kao rezultati pretraživača). Previše ih je da se gledaju redom, a kodova ima u mnogim. Napadač ovde koristi „dork” — ciljani upit. Nas zanima tekstualni fajl (filetype:txt) u internom delu sajta (inurl:interno). Primeni taj filter, otvori pravi fajl i pročitaj pristupni kod iz njega; flag je WSK{kod}. Svi fajlovi iz indeksa su ti dati, samo po imenu fajla (bez foldera sajta).

**Fajlovi:** `arhiva.txt`, `bezbednost-lozinki.html`, `cenovnik-2025.txt`, `cenovnik.pdf`

### Rešenje

Dork: inurl:interno filetype:txt → u indeksu tačno jedan red (/interno/zabeleske.txt). Otvori zabeleske.txt → "pristupni kod za test okruženje: <kod>"; flag je WSK{kod} (prihvata se i sam kod).

Ostali fajlovi imaju kodove istog oblika (većina takođe "pristupni kod za ..."), a nijedan fajl nema WSK{, pa grep preko svih fajlova ne pomaže: pravi fajl bira samo dork nad indeksom. Uči Google dorks (site:, inurl:, filetype:) za suženje pretrage. Kod je slučajan po kampu.

**Flag:** `WSK{be8880395a4ce851}`

---

## COW1 · Ono što robots krije
**100 poena** · Web · težina: lako · ATT&CK: T1596.003

**Zadatak.** Snimili smo nekoliko fajlova sa jednog sajta. Među njima je `robots.txt`. On pretraživačima zabranjuje neke putanje — ali time ih i otkriva. Jedna od zabranjenih stranica je snimljena (kao .html fajl); u njoj je privremena lozinka. Nađi pravu stranicu i pročitaj lozinku; flag je WSK{lozinka}. (Javne stranice sajta imaju svoje lozinke i kodove; oni nisu flag.)

**Fajlovi:** `akcije.html`, `blog.html`, `cms-admin-6cbf8e.html`, `index.html`

### Rešenje

robots.txt nabraja pet Disallow putanja; jedna (interno-xxxxxx) vodi do snimljene stranice sa privremenom lozinkom. Otvori robots.txt, pogledaj Disallow linije, otvori odgovarajuće .html fajlove (npr.

interno-ab12cd.html) i pročitaj lozinku; flag je WSK{lozinka} (prihvata se i sama lozinka). Javne stranice takođe imaju lozinke i kodove istog oblika, a nijedan fajl nema WSK{, pa grep preko svih fajlova ne pomaže:

put vodi kroz robots.txt. Uči da robots.txt ne štiti ništa — samo odaje skrivene putanje. Slug i lozinka su slučajni po kampu.

**Flag:** `WSK{6b8f8b0a7a941fe2}`

---

## COW2 · Token bez tajne
**100 poena** · Web · težina: lako · ATT&CK: T1552

**Zadatak.** `token.txt` je JWT (JSON Web Token) iz jedne prijave. JWT ima tri dela odvojena tačkom; srednji deo je payload i samo je base64url-kodiran, nije šifrovan. Dekoduj payload i pročitaj flag.

**Fajlovi:** `token.txt`

### Rešenje

JWT = header.payload.potpis. Payload (srednji deo) je samo base64url, ne šifra.

jwt.io → nalepi token → payload pokazuje "note": "WSK{...}". Ili: uzmi srednji deo, dodaj "=" do dužine deljive sa 4, base64url-dekoduj, pročitaj JSON polje note. Uči da JWT ne krije sadržaj — poverljive podatke ne treba stavljati u token. Vrednost je slučajna po kampu.

**Flag:** `WSK{38df9e8d4622d2c3}`

---

## COW6 · Baterijska lampa
**200 poena** · Web · težina: teško · ATT&CK: T1005

**Zadatak.** Otvori `arhiva.html` u pregledaču. To je podrum arhive bez struje: vidiš samo ono što osvetli tvoja baterijska lampa (pomeraj miš ili prst preko crnog polja).

**Fajlovi:** `arhiva.html` (923 KB)

### Rešenje

Kutija sa crvenom trakom (x,y u sceni ((52, 275),)): WSK{lampa-3t7rd}. Mamci: WSK{lampa-4ebwn} WSK{lampa-bx2fe} WSK{lampa-qt2fa}

**Flag:** `WSK{lampa-3t7rd}`

---

## COW3 · Kapija u pregledaču
**250 poena** · Web · težina: teško · ATT&CK: T1552.001

**Zadatak.** Sačuvali smo stranicu za prijavu na interni portal (`kapija.html`). Otvori je u pregledaču (radi bez interneta). Portal traži pristupnu lozinku, a posle uspešne prijave prikazuje pristupni kod: to je flag.

**Fajlovi:** `kapija.html` (2 KB)

### Rešenje

- Otvori kapija.html, F12 → Console → `_k()` → lozinka `Kapija-Fyjmkv` (niz _q, XOR 42, obrnut).

- Unesi lozinku → "Dobro došli! Vaš pristupni kod: WSK{kapija_u_pregledacu_hrnh}". (Ili direktno `_d(_z, _k())` u konzoli.)

**Flag:** `WSK{kapija_u_pregledacu_hrnh}`

---

## COW5 · Masna tastatura
**250 poena** · Web · težina: teško · ATT&CK: T1110, T1552

**Zadatak.** Imamo fotografiju tastature na vratima server sobe (`tastatura.png`) i kopiju njene brave (`brava.html`, otvori je u pregledaču, radi bez interneta). PIN ima 4 RAZLIČITE cifre.

**Fajlovi:** `brava.html` (6 KB), `tastatura.png` (869 KB)

### Rešenje

Masni tasteri 1,5,6,7; PIN ({'pin': '6571', 'service': '0000'},) -> WSK{pin-77d6850477}. Servisni PIN 0000 -> mamac WSK{pin-011353968e}.

**Flag:** `WSK{pin-77d6850477}`

---

## COW4 · Sef u pregledaču
**350 poena** · Web · težina: teško · ATT&CK: T1027, T1552.001

**Zadatak.** Administrator čuva tajni kod u digitalnom sefu `sef.html` (otvori ga u pregledaču, radi bez interneta). Lozinku sefa nije stavio u kod stranice. Zapisao ju je na ekran, a mi imamo snimak tog ekrana: `monitor.png`.

**Fajlovi:** `monitor.png` (917 KB), `sef.html` (6 KB)

### Rešenje

Split Colour Channels -> green.png = sova-kamen-73 -> sef.html daje WSK{sef-5b96199fbee7}.

Mamci: red vetar-luka-46 i blue oblak-kruna-29 = pogrešna lozinka; komentar admin-sef-2024 otvara lažni WSK{sef-efa961db90e0}.

**Flag:** `WSK{sef-5b96199fbee7}`
