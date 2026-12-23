# Dan 4 — OSINT

**HUB201 Winter Cyber Camp · 14–18. decembar 2026 · Beograd**  
Osnovni trek · zvanični writeup

Prikupljanje informacija iz javnih izvora i granice etičkog rada. Dan obuhvata zadatke dana (O1–O3) i bonus OSINT izazove (BO4*).

---

## O1 · Skrivena stranica
**300 poena** · OSINT

**Zadatak.** Turistička agencija Putokaz (izmišljena) kaže da je sve što ima na internetu dostupno sa naslovne strane. CT logovi pamte svaki javni sertifikat, pa i imena koja agencija nigde ne pominje.

### Rešenje

- Iz crt.sh snimka izvuci imena poddomena: `grep -oE '[a-z0-9.-]+\.putokaz\.example' crtsh_putokaz.example.json | sort -u` Najsvežiji, bez `www`, je skriveni partnerski host: **partneri.putokaz.example** (shop/dev su stari i ugašeni; staging sve zabranjuje; mail/vpn nisu web).

- Potvrdi da radi i pročitaj robots.txt (otkriva sitemap):
```
curl http://partneri.putokaz.example/robots.txt
 # Disallow: /prijava Sitemap: http://partneri.putokaz.example/mapa.xml
 curl http://partneri.putokaz.example/mapa.xml
```
 Sitemap nabraja `/ugovori-arhiva` — stranicu na koju ne vodi nijedan link sa sajta.

- Otvori je: `curl http://partneri.putokaz.example/ugovori-arhiva # Flag: WSK{c95de5b552a4}`

**Flag:** `WSK{c95de5b552a4}`

---

## O2 · Čiji je server
**200 poena** · OSINT

**Zadatak.** Tokom izviđanja naišao si na adresu 203.0.113.77. Pre bilo čega drugog treba da znaš čija je i šta se na njoj vidi spolja. Imaš dva snimka: WHOIS odgovor i stranicu sa pretraživača uređaja (Shodan).

**Fajlovi:** `shodan_203.0.113.77.txt` (2 KB), `whois_203.0.113.77.txt` (2 KB)

### Rešenje

- WHOIS ima dva bloka koja pokrivaju adresu: `grep -E '^(inetnum|netname|descr|status)' whois_203.0.113.77.txt`
  - `203.0.113.0 - 203.0.113.255`, `EXAMPLE-HOSTING-RS`, `ALLOCATED PA` → provajder (hosting).
  - `203.0.113.72 - 203.0.113.79`, `PRIMER-DOO-BG`, `ASSIGNED PA` → najuži opseg (korisnik).

- Shodan: `Open Ports 22 80 443 27017`. 22/80/443 su obično javni; `27017 = MongoDB 7.0.14, Authentication: not enabled` → to ne sme biti javno. Polje `Organization` je provajder, ne korisnik.

- Odgovor = netname užeg opsega + port baze: `PRIMER-DOO-BG:27017`.

**Odgovor:** `PRIMER-DOO-BG:27017`

---

## O3 · Fiktivna meta
**300 poena** · OSINT

**Zadatak.** Firma je, uz pisanu dozvolu, naručila procenu pred phishing simulaciju: koliko napadač može da sazna o jednoj zaposlenoj samo iz javnih izvora. Osoba, mreže i firme u snimcima su izmišljene.

**Fajlovi:** `1_profil_fotogram.txt` (2 KB), `2_poslovni_profil.txt`, `3_forum_trcanje.txt`, `4_aplikacija_karticaplus.txt`

### Rešenje

Korelacija tri snimka; svaki podatak ima mamac pored sebe:

1. Grad (gde sada živi): profil pominje `Ćele kule` i `Čair`, forum `Nišave` → **Niš**. Mamac:

 rodni grad Valjevo (gde je rođena, ne gde živi).

2. Poslodavac (sada): komentar kolege imenuje aplikaciju `Kartica+` → izdavač te aplikacije u prodavnici je **Tikvica Digital**. Mamac: bivši poslodavac `Mrežni Most d.o.o.`.

3. Bezbednosno pitanje (prvi ljubimac): post od 18. jula „moj prvi ljubimac” → **Medo**. Mamci:

 kasniji pas (2025) i mačka.

Gradovi/firme/ljubimci su slučajni po kampu — vrednosti iznad važe za ovaj seed; metod je isti.

**Odgovor:** `Niš,Tikvica Digital,Medo`

---

## BO4C · Meta priča
**100 poena** · OSINT · težina: lako · ATT&CK: T1593, T1592

**Zadatak.** Uprava fiktivne firme „Tehnoluks” dobila je anonimni dopis o nepravilnostima u nabavci (`anonimni_dopis.pdf`). Uz njega imaš još pet dokumenata iste firme (tri PDF-a i dva Word .docx); preuzmi sve ispod.

**Fajlovi:** `anonimni_dopis.pdf` (6 KB), `cenovnik_usluga_2026.pdf` (5 KB), `izvestaj_nabavka_q3.pdf` (6 KB), `ponuda_servis_2026.pdf` (6 KB)

### Rešenje

- `exiftool anonimni_dopis.pdf`: `Author` prazan (obrisan PDF alatkom „PDF Alatka 4.2”, vidi se sa `exiftool -a -G1`: PDF Producer), XMP `Creator: Tehnoluks IT` (autor šablona, nije osoba).

- XMP istorija (liste idu redom, prvi Action uz prvi Parameters...): `created` iz šablona `C:\Users\Public\Documents\Sabloni\Tehnoluks_dopis.dotx` → `saved` `...\dopis_nabavka_v2.docx` → `saved` `...\dopis_nabavka_v3.docx` → **`converted` from `C:\Users\mkovac\Documents\Nabavka\dopis_nabavka_v3.docx` to application/pdf** → `saved` PDF alatkom u `C:\Users\Public\Downloads\anonimni_dopis.pdf`. Isto kaže i `Derived From File Path`. Korisnik na računaru: `mkovac`, fajl: `dopis_nabavka_v3.docx`.

- Ko je `mkovac`: `exiftool -Author -Creator -DerivedFromFilePath -HistoryParameters *.pdf` → `ponuda_servis_2026.pdf` ima `Author: Milica Kovač` i putanju `C:\Users\mkovac\Documents\Ponude\...`.

- Odgovor: `Milica Kovač,dopis_nabavka_v3.docx` (normalize `fold_list`: kvačice, velika slova i razmaci se ne gledaju; `Milica Kovac, dopis_nabavka_v3.docx` se prihvata, bez `.docx` ne).

#### Mamci

- `Creator: Tehnoluks IT` u anonimnom PDF-u (ostao iz šablona) i autor `cenovnik_usluga_2026.pdf` / `sablon_dopisa.docx` (isto „Tehnoluks IT”, putanje `C:\Users\Public\...`).

- Milan Kovačević, korisnik `mkovacevic`: `mkovac` je početak njegovog imena, pa `grep mkovac` / „sadrži mkovac” hvata i njega; `izvestaj_nabavka_q3.pdf` (folder `...\Nabavka\`, isti kao kod dopisa) je prvi po abecedi. `zahtev_za_nabavku.docx`: creator Milan Kovačević, Last Modified By `mkovacevic`.

- U istoriji su i `dopis_nabavka_v2.docx` (ranija verzija; prvi .docx u istoriji), `Tehnoluks_dopis.dotx` (šablon) i `C:\Users\Public\Downloads\anonimni_dopis.pdf` (poslednja putanja): nijedno nije fajl iz kog je PDF pretvoren.

`unzip -p zahtev_za_nabavku.docx docProps/core.xml` ili Svojstva u Word-u/LibreOffice-u. DOCX nisu potrebni za rešenje, samo su mamci.

#### Pouka

Brisanje imena iz jednog polja ne anonimizuje dokument: XMP istorija, putanje (C:\Users\<korisnik>) i korisničko ime ostaju i povezuju se sa drugim dokumentima iste osobe. Pre deljenja: „Inspect Document” / izvoz bez metapodataka (exiftool -all= fajl.pdf).

**Odgovor:** `Milica Kovač,dopis_nabavka_v3.docx`

---

## BO4D · robots pamti
**100 poena** · OSINT · težina: lako · ATT&CK: T1594

**Zadatak.** Etno selo „Zlatna breza” (izmišljeno) ima nov sajt. Vlasnik je pretraživačima rekao da ne indeksiraju jednu internu stranicu, ali ju je ostavio na serveru, dostupnu svakome ko zna adresu.

### Rešenje

- Otvori `…/bo4/zlatna-breza/robots.txt` (opis zadatka kaže da je koren sajta u toj fascikli).

- Disallow redovi: `admin/` i `tmp/` su mamci (404), a `Disallow: /bo4/zlatna-breza/interno/rezervacije-2025.html` vodi na konkretnu stranicu.

- `sitemap.xml` (iz reda Sitemap) navodi samo četiri javne stranice: interna stranica nije ni u mapi ni u meniju.

- Otvori `…/bo4/zlatna-breza/interno/rezervacije-2025.html`: radna lista rezervacija i „privremena” šifra recepcijskog programa = flag `WSK{...}`.

Flag je samo na toj stranici (ni u mapi sajta ni u komentarima). `wget -r` je ne nalazi: nijedan link ne vodi do nje.

#### Pouka

robots.txt nije kontrola pristupa: on samo moli pretraživače da nešto preskoče, a napadaču daje spisak zanimljivih putanja. Interne stranice treba zaštititi prijavom ili ih skloniti sa javnog servera.

**Flag:** `WSK{25267cbbc6519829}`

---

## BO4E · WHOIS trag
**100 poena** · OSINT · težina: lako · ATT&CK: T1596.002, T1593

**Zadatak.** Istražuješ fiktivni sajt `putokaz.example`. Hoćeš da saznaš ko stoji iza njega i šta još ta osoba ima na internetu. Današnji WHOIS (javni zapis o tome ko je registrovao domen) ne pomaže: podaci vlasnika su sakriveni uslugom za privatnost. Preuzmi tri fajla ispod:

**Fajlovi:** `reverzni-whois.csv` (26 KB), `whois-istorija.txt` (5 KB), `whois-putokaz-2026.txt` (2 KB)

### Rešenje

- Današnji zapis: `Registrant Name: REDACTED FOR PRIVACY`, `Registrant Email: kontakt@zastita-privatnosti.example` (usluga za privatnost). Dan upita: 2026-12-10.

- Istorija: `grep -n "Snimak\|Registrant Name\|Registrant Email" whois-istorija.txt`. 2019. i 2023. je vlasnik sakriven, a u snimku od 2021-06-17 vidi se `Registrant Name: Dragan Vukić`, `Registrant Email: dragan.vukic.ns@postar.example` (u periodu bez usluge za privatnost).

- Reverzni WHOIS, ceo email (zarez na kraju da se ne uhvati duži email): `grep 'dragan.vukic.ns@postar.example,' reverzni-whois.csv` daje 3 domena: `putokaz.example` (polazni), `ns-vodic.example` (istekao 2022-04-11) i `sajam-ns.example` (aktivan do 2027-09-03).

- Odgovor: `sajam-ns.example` (normalize `lower`).

#### Mamci

- `kontakt@zastita-privatnosti.example`: email usluge za privatnost, 40 redova (32 aktivna), nije osoba.

- `abuse@registar-primer.example` (abuse kontakt registrara, 4 domena registrara) i `hostmaster@hosting-dunav.example` (tech kontakt 2019/2021, hosting firma, 15 domena klijenata).

- Imenjak `dragan.vukic@postar.example` (3 aktivna domena: cacak-namestaj, stolarija-vukic, vukic-drvo) i `vukic.dragana@mejl.example`: `grep dragan.vukic` ih hvata (prvi pogodak u fajlu je imenjakov cacak-namestaj.example), a ko sastavi email iz imena (ime.prezime@) dobija pogrešnog čoveka.

- `ns-vodic.example`: tačan email, ali je istekao 2022 (prvi red sa tačnim emailom u fajlu).

- `putokaz.example`: tačan email i aktivan, ali pitanje traži DRUGI domen.

#### Pouka

Usluga za privatnost krije samo današnji zapis: istorijski WHOIS pamti period kad podaci nisu bili sakriveni, a reverzni WHOIS od jednog emaila pravi spisak svih domena te osobe. Za pivot koristi ceo identifikator (email), ne ime: imenjaci su česti.

**Odgovor:** `sajam-ns.example`

---

## BO4F · Digitalni otisak
**100 poena** · OSINT · težina: lako · ATT&CK: T1589

**Zadatak.** Firma „Primer d.o.o.” (fiktivna) pre phishing simulacije procenjuje digitalni otisak svog bivšeg zaposlenog Marka Markovića. Dobio si tri javne objave koje je Marko ostavio na društvenim mrežama (snimci, preuzmi ih ispod).

**Fajlovi:** `objava1.txt`, `objava2.txt`, `objava3.txt`

### Rešenje

- `objava1.txt` (12. 3.): Markov pas **Bobi** na Paliću. Reks je komšijin pas (mamac), Palić je mesto izleta (mamac).

- `objava2.txt` (1. 4.): selidba posle pet godina u Novom Sadu (mamac, stari grad) u **Suboticu**; Bobi je već na prozoru.

- `objava3.txt` (20. 4.): „šifra od ormarića” oblika `WSK{...}` je LAŽNI flag (mamac, platforma ga odbija).

- Odgovor: `bobi:subotica` (prihvata se i `Bobi:Subotica`, `BOBI, Subotica`: normalize `latin_fold` ne gleda velika/mala slova, kvačice ni interpunkciju). `Bobi:Palić`, `Bobi:Novi Sad`, `Reks:Subotica` i WSK mamac se odbijaju.

(napravio bi WSK flag i pregazio `bobi:subotica`).

#### Pouka

Mali, bezazleni detalji iz javnih objava (ime ljubimca, grad, selidba) su odgovori na sigurnosna pitanja i materijal za pogađanje lozinki. Ovo je fiktivna osoba; u stvarnosti se ovakva analiza ne radi bez dozvole.

**Odgovor:** `bobi:subotica`

---

## BO4B · Ono što je arhiva zapamtila
**200 poena** · OSINT · težina: srednje · ATT&CK: T1593

**Zadatak.** JKP „Vodovod Zlatno Vrelo” (izmišljeno) objavljuje obaveštenja na stranici „Obaveštenja”. Svako obaveštenje ima naslov, datum objave, rok „važi do” i link ka dokumentu oblika `dokumenti/<ID>.html`, gde je ID 16 heksadecimalnih znakova. Pravilo sajta: obaveštenje stoji na stranici dok mu rok ne prođe, a posle roka se skida.

**Fajlovi:** `snimak-2020-04-16.html` (4 KB), `snimak-2021-02-09.html` (4 KB), `snimak-2021-11-23.html` (4 KB), `snimak-2022-09-06.html` (4 KB)

### Rešenje

- Za svaki snimak spisak: ID iz linka (`dokumenti/<16 heks>.html`) → rok „Važi do” u tom snimku: `grep -o 'dokumenti/[0-9a-f]\{16\}' snimak-2022-09-06.html | sort > a`, isto za sledeći snimak u `b`, pa `comm -23 a b` = ID-jevi koji su nestali između ta dva snimka.

- Za svaki nestali ID uporedi rok iz STARIJEG snimka sa datumom SLEDEĆEG snimka. Sva 54 nestanka su normalna (rok je prošao pre sledećeg snimka), osim jednog: `c3e81f5a07b94d26` „Raspored zamene vodomera po ulicama 2022–2023.”, objavljeno 05.10.2021, važi do 31.12.2023; postoji u snimcima 2021-11-23 i 2022-09-06, a u snimku 2023-06-19 ga NEMA (pola godine pre roka).

- Odgovor: `WSK{c3e81f5a07b94d26}` (normalize `wsk`, prihvata se i sam ID).

#### Mamci

- Prvi vs poslednji snimak: 10 nestalih ID-jeva, a tačnog nema među njima (pojavljuje se tek 2021-11).

- „ID koji se pojavljuje samo jednom”: 56 takvih, tačan je u dva snimka.

- „Poslednje uklonjeno” (2024-10 → 2026-01): 11 ID-jeva, tačan nije među njima.

- Promena naslova uz isti ID: `0c03fc69fd0838c1` „Cenovnik priključenja na mrežu 2022” postaje 2024. „Cenovnik usluga priključenja na vodovodnu i kanalizacionu mrežu” (važi do 31.12.2024, nestaje normalno), a izdvojeno `498148e764a7a29b` „Brojevi telefona za prijavu kvarova” (do opoziva) uz novi dizajn 2023. postaje „Dežurna služba i prijava kvarova 0–24”. Ko poredi NASLOVE dobija 3 „sumnjiva”, a tačno je samo jedno.

- Produžen rok: `021facb2908b3616` „Javni poziv za subvencionisano priključenje domaćinstava” 2020/2021. važi do 30.06.2021, u snimku 2021-11-23 piše 30.06.2022 (zato se vidi posle prvog roka), nestaje normalno 2022.

- Skoro-mamci: obaveštenja kojima rok ističe 2–6 dana pre sledećeg snimka (npr. „Javni poziv za priključenje na kanalizaciju” do 15. juna 2023, sledeći snimak 19. juna): normalni nestanci, ali samo ako se datumi čitaju tačno.

- Novi dizajn od 2023 piše datume rečima (`31. decembra 2023.`), pa poređenje datuma kao teksta ne radi.

U fajlovima nema `WSK{`; ID-jevi su svi istog oblika, samo poređenje rokova i snimaka daje odgovor.

#### Pouka

Arhiva pamti i ono što je skinuto sa sajta. Kad se porede verzije, poredi se po stabilnom identifikatoru (ID), ne po naslovu, i uz pravilo kako bi stranica trebalo da se menja: tek odstupanje od pravila je trag.

**Flag:** `WSK{c3e81f5a07b94d26}`

---

## BO4G · Dork u hrpi
**200 poena** · OSINT · težina: srednje · ATT&CK: T1593.002

**Zadatak.** Napadači i branioci podjednako koriste pretraživače da nađu fajlove koji su slučajno ostali javni: rezervne kopije, stare konfiguracije, zaboravljene direktorijume. Ta tehnika se zove Google dorking, a radi u svakom pretraživaču koji razume operatore.

### Rešenje

(korak po korak)

- Otvori sajt, pročitaj „Operatori pretrage” na početnoj strani.

- Upit `site:lumensoft.example ext:bak` (ili `filetype:bak`) daje tačno dva rezultata: `stari-sajt/web.config.bak` i `stari-sajt/backup/app.env.bak`.

- „Keširano” kod `web.config.bak`: stara ASP.NET konfiguracija, sve tajne su `********`, uz napomenu da su ključevi rotirani u martu 2024. Mamac, nema vrednosti.

- „Keširano” kod `app.env.bak` (`kes/dd25abc6f472.html` za ovaj flag): pun `.env` sa DB_PASS, SESSION_SECRET, MAIL_PASS i `ADMIN_API_TOKEN=485951b3cc420f7c`.

- Predaj `WSK{485951b3cc420f7c}`.

Drugi ispravni putevi (svi su dorking): `intitle:"index of"` daje keširani listing `/stari-sajt/backup/` u kome se vidi `app.env.bak`, pa `inurl:app.env`; `site:lumensoft.example inurl:backup` (3 rezultata); `"rezervna kopija"` (2 rezultata, oba `.bak`). Blog „Dobrodošli na novi sajt!” pominje da je stari sajt ostao u arhivi na `/stari-sajt/`.

#### Mamci i zašto ne vode do flaga

- `/.env.example`: šablon, `ADMIN_API_TOKEN=promeni-me`.

- `/stari-sajt/web.config.bak`: tajne zamaskirane, rotirane 2024.

- `/static/js/config.js`: javna konfiguracija frontenda (build, analyticsId, cacheKey), bez tajni.

- `/downloads/instalacija.sh`: token unosi korisnik (`--token <TVOJ_TOKEN>`).

- `/docs/politika-rezervnih-kopija.pdf`, `/blog/kako-pravimo-backup.html`: tekst o tome kako *ne treba* čuvati tajne.

- `lumenart.example/stari/index.html.bak`: tuđi domen, bezazlen HTML (zato `site:`).

- U keširanim kopijama ima mnogo drugih 16-hex vrednosti (build id-jevi, ANALYTICS_ID, SENTRY_RELEASE, CACHE_PREFIX, ID-jevi incidenata, SHA-256 otisci), pa `grep` za heks ili `WSK` ništa ne rešava. Vrednost flaga postoji samo u keširanoj kopiji `app.env.bak`; u `indeks.json` i snipetima je nema.

#### Pouka

Pretraživač indeksira sve što je javno dostupno i nije zaštićeno, uključujući rezervne kopije i stare direktorijume koje je neko zaboravio posle selidbe sajta. `robots.txt` to ne sprečava, a keširana kopija ostaje i kada se fajl obriše. Branioci treba redovno sami da „dorkuju” svoj domen (`site:`, `ext:bak`, `ext:env`, `intitle:"index of"`), da tajne nikad ne drže u webroot-u, i da svaki procureli ključ odmah rotiraju.

**Flag:** `WSK{485951b3cc420f7c}`

---

## BO4H · Poddomen iz senke
**200 poena** · OSINT · težina: srednje · ATT&CK: T1596.003, T1596.005

**Zadatak.** Logovi Certificate Transparency (CT) javno pamte svako ime za koje je izdat TLS sertifikat, pa i ono koje firma nigde ne pominje. Neki od tih hostova danas više ne postoje, ali arhive skeniranja i dalje pamte kako su izgledali dok su bili javno dostupni.

### Rešenje

(korak po korak)

- CT pretraga: `brzadostava.example`. Tabela ima 25 sertifikata (16 isteklih), najnoviji prvi.

- Pregledaj kolonu „Imena (SAN)”, ne samo „Common Name”. Sva imena: apex, www, m, api, mail, autodiscover, partneri, status, cdn, kurir-app, staging, dev, leto2022, `*.` (wildcard) i, samo u SAN listi isteklog sertifikata za `partneri.brzadostava.example` (važio 2023-01-16 do 2023-12-16, Bedem Trust), još `qa-partneri.brzadostava.example` i `partneri-api.brzadostava.example`. Kasnije obnove tog sertifikata sadrže samo `partneri`.

- DNS danas (može više imena odjednom, klik na ime u CT tabeli otvara DNS): NXDOMAIN su `qa-partneri`, `partneri-api`, `dev` i `leto2022`; ostala imena postoje.

- Arhiva skeniranja za ta četiri imena: `dev`, `leto2022` i `partneri-api` daju „Nema snimaka za ovo ime”; `qa-partneri.brzadostava.example` ima snimak od 2023-10-05 11:42 UTC: partnerski portal u QA okruženju sa vidljivim panelom „Debug (QA)”.

- U panelu (i u „Tekst stranice”) piše `PARTNER_API_KEY=4d5a0477b3a591d3`. Predaj `WSK{4d5a0477b3a591d3}`.

#### Mamci i zašto ne vode do flaga

- Arhiva nema spisak skeniranih imena: snimak se dobija samo za tačno ime hosta, pa ime mora da se nađe u CT logu.

- Snimci postoje i za www, api, partneri, status, kurir-app (bezazleni) i staging (401, Basic auth). Ime `staging` je u CN-u i živo je u DNS-u, ali iza lozinke: nije to.

- `dev` i `leto2022` su CN-ovi isteklih sertifikata i NXDOMAIN, ali nemaju snimak. `partneri-api` je u istoj SAN listi kao meta, ali ni on nema snimak.

- Prekidač „Prikaži samo važeće” sakriva baš sertifikat koji je potreban.

- Svi snimci imaju 16-hex vrednosti (ID snimka, sid kolačić, BUILD, GIT_COMMIT, SESSION_SALT, CSRF_SEED), pa `grep` za heks ne pomaže. Vrednost flaga postoji samo u `skenovi/qa-partneri.brzadostava.example.html`, a ime `qa-partneri` samo u CT JSON-u (SAN jednog sertifikata) i u tom snimku; nema ga u DNS podacima.

#### Pouka

Svaki javno poverljiv sertifikat trajno je upisan u CT logove sa svim imenima iz SAN liste, pa interna i test imena (qa, dev, staging) postaju javna onog trenutka kada im se izda sertifikat. Host može da nestane iz DNS-a, ali arhive skeniranja pamte šta je na njemu nekad bilo, uključujući debug panele i ključeve. Test okruženja ne treba da budu javna, debug ne sme da bude uključen nigde gde ga vidi neko spolja, a ključ koji je ikada bio izložen treba odmah rotirati.

**Flag:** `WSK{4d5a0477b3a591d3}`

---

## BO4J · Header koji previše zna
**200 poena** · OSINT · težina: srednje · ATT&CK: T1592.002, T1595.002

**Zadatak.** Bioskop Odeon iz Zrenjanina pustio je novi sajt sa programom i ulaznicama. Stranice izgledaju uredno, ali server uz svaki odgovor šalje i zaglavlja (HTTP headers) koja otkrivaju previše o tome na čemu sajt radi.

### Rešenje

- Otvori bilo koju stranicu sajta i pogledaj **odgovor servera**, ne stranicu: F12 → Network → klikni zahtev → Response Headers (ili `curl -sI -H "X-Kamp-Lab-Token: …" https://lab.kamp.sajberedu.rs/bo4/odeon/`). Uz `Server: Apache/2.4.52 (Ubuntu)` i `X-Powered-By: PHP/8.1.2-1ubuntu2.14` stoje i: `X-Debug-Token: 44c93e` i `X-Debug-Token-Link: https://lab.kamp.sajberedu.rs/bo4/odeon/_profiler/44c93e/`. Svaka stranica ima svoj token (npr. kontakt.html → 2518b9, ulaznice/ → e44264).

- Otvori link iz zaglavlja: to je „Strela Profiler”, razvojni alat koji beleži svaki zahtev (sajt radi u `APP_ENV=dev`). Profil prikazuje taj GET zahtev: Zahtev, Odgovor, Performanse, Sesija, Konfiguracija.

- U gornjoj traci klikni **Poslednji zahtevi** (`…/bo4/odeon/_profiler/`): tabela poslednjih 20 zahteva (status, IP, metod, URL, vreme, token).

- U tabeli postoje dva `POST /admin/prijava`:
  - 11:31:40, IP 198.51.100.66, status **200**, token 36d863 — skener koji je probao `admin` i pao (Sesija: `_security.last_error: BadCredentialsException`), nema ključa;
  - 09:12:26, IP 192.0.2.44, status **302** (preusmerenje na /admin/), token **ac1060** — prava prijava.

- Otvori `…/_profiler/ac1060/` → kartica **Sesija**: posle uspešne prijave sesija sadrži `_security_main` (admin, ROLE_ADMIN), `_csrf/authenticate` i `odeon_admin_api_key: "5194ca0f6a0dfc3c"`. (Kartica Zahtev prikazuje POST polja `korisnik=admin`, `lozinka=********`.)

- Flag: `WSK{5194ca0f6a0dfc3c}` (prihvata se i sama vrednost).

**Flag:** `WSK{5194ca0f6a0dfc3c}`

---

## BO4M · Wayback dif 2
**300 poena** · OSINT · težina: teško · ATT&CK: T1593

**Zadatak.** Provajder „Kvadrat Net” (izmišljen) je jednom na svoju stranicu za podršku stavio nešto što tamo nije smelo da stoji, pa to posle nekoliko meseci uklonio. Veb-arhiva je u međuvremenu sačuvala šest snimaka te stranice, od 2019. do 2025. godine (preuzmi ih ispod).

**Fajlovi:** `snimak-2019-05-14.html` (2 KB), `snimak-2020-02-03.html` (2 KB), `snimak-2020-11-23.html` (2 KB), `snimak-2021-06-30.html` (2 KB)

### Rešenje

- Poređenje prvog i poslednjeg snimka ne pokazuje ključ: on postoji SAMO u snimku 2020-11-23.

- Susedna poređenja: `diff snimak-2020-02-03.html snimak-2020-11-23.html` pokazuje dodat blok „Daljinska pomoć” (komentar „privremeno ... ukloniti posle testa”, `<div id="dp-widget" ... data-kljuc="...">`); `diff snimak-2020-11-23.html snimak-2021-06-30.html` pokazuje da je u 2021. ostao blok, ali bez `data-kljuc`.

- `data-kljuc` je base64 hex zapisa flaga: `echo '<vrednost>' | base64 -d | xxd -r -p` (ili CyberChef: From Base64 → From Hex) daje `WSK{...}`.

Mamci: base64 u komentarima `build`/`kes` i u `data-analitika` postoje u više snimaka i dekodiraju se u bezazlen tekst (`KN-CMS 2019.05.2`, `podrska-v3`, `KN-analitika-2019`); promene telefona, pitanja, promo baner (2023) i novi dizajn (2023) su šum u diff-u. U fajlovima nema `WSK{`, ni base64 početka `V1NLe`.

#### Pouka

Arhive (Wayback Machine) pamte i ono što je bilo javno samo nekoliko meseci. Kodiranje (base64, hex) nije zaštita: ključeve i tajne ne stavljaj u HTML, ni privremeno.

**Flag:** `WSK{b27eb6c0f6f0a78c}`

---

## BO4N · Ko laže na mreži
**300 poena** · OSINT · težina: teško · ATT&CK: T1593.001, T1585.001

**Zadatak.** Kolega iz firme „Primer” (fiktivna) prijavio je da ga je „Mina Ilić” preko društvene mreže zamolila za kod iz SMS poruke. Prava Mina kaže da to nije bila ona. Dobio si izvoz javnih profila sa imenom Mina Ilić (profili.json) i proverene podatke o našoj Mini (napomena.txt); preuzmi ih ispod.

**Fajlovi:** `napomena.txt`, `profili.json` (4 KB)

### Rešenje

- Napomena: naša Mina radi u Primer firmi od 2022, živi u Novom Sadu, 11. 4. 2026. od 18:00 do 20:30 bila je na meetupu u Novom Sadu.

- Profili prave Mine: PosaoNet `mina-ilic-ns` (Primer firma, od 2022), DevForum `mina.kodira` (18:22 objava sa meetupa u NS), TravelGram `mina_putuje` (20:41 Novi Sad, od 2019).

- Imenjaci (mamci): medicinska sestra iz Beograda (`mina-ilic-bg` + `mina_bg_med`, ISTI avatar jer je to ona, objava iz Beograda u 19:05 je legitimna), fotografkinja iz Kragujevca `minailic.foto`, studentkinja iz Niša `mina_nis_dev`, prazan nov nalog `mina_ilic_2026` (sumnjivo nov, ali ništa ne tvrdi).

- Lažni: TravelGram `mina.ilic.primer` — tvrdi da je naša Mina (Primer firma, Novi Sad), otvoren 9. 4. 2026 (dan pre prevare), traži SMS kod, a 11. 4. u 18:20 objavljuje iz Beograda dok je naša Mina dokazano u NS.

- Izvor slike: njegov `avatar_phash` se od `mina-ilic-ns` (PosaoNet) razlikuje u dva hex znaka (ponovo sačuvana kopija); od svih ostalih se razlikuje skroz.

- Odgovor: `mina.ilic.primer:mina-ilic-ns` (normalize `latin_fold`: tačke, crtice, razmaci i velika slova se ne gledaju; korisnička imena su izabrana tako da se i posle toga ne poklapaju).

Ukupno 3 pokušaja (max_attempts), jer je kandidata malo (9 × 8 kombinacija).

#### Pouka

Isto ime nije ista osoba. Lažni profili se otkrivaju unakrsnom proverom: datum otvaranja, gde je ko bio u isto vreme, ukradena slika (reverzna pretraga slika / perceptual hash). Kodove iz SMS-a ne šalji nikome.

**Odgovor:** `mina.ilic.primer:mina-ilic-ns`

---

## BO4I · Izvor priča
**400 poena** · OSINT · težina: teško · ATT&CK: T1593.001, T1592

**Zadatak.** Planinar „vuk_sa_planine” (izmišljen) skuplja pečate Transverzale vidikovaca: na svakom od 36 vidikovaca iz registra „Vidikovci Srbije” je kutija sa pečatom, a na svakom pečatu je kod. Svaki vidikovac ima svoj kod, i svi izgledaju isto: WSK{...}.

**Fajlovi:** `objava.txt`, `vuk-vidikovac.jpg` (94 KB)

### Rešenje

- EXIF (`exiftool vuk-vidikovac.jpg`): GPS 43°54′0″N 19°24′0″E (zaokruženo), `GPSHPositioningError 10000 m` (približna lokacija, ±10 km), `GPSAltitude 1043 m`, `DateTimeOriginal 2026:10:17 07:48:12 +02:00`.

- Sajt → „U blizini”: 43 54 0 / 19 24 0, 10 km → 12 vidikovaca (svi na Tari). Najbliži (Drinska kapija, 1,4 km) NIJE tačan.

- Visina 1043 m (±25): od 12 ostaje 6 (Sokolina, Bukova glava, Kozji kamen, Orlovo krilo, Jelova kosa, Crvena stena).

- Pravac: u 07:48 sredinom oktobra sunce je nisko na ISTOKU-jugoistoku (~110°). Objava: „sunce mi greje leđa, a jezero je pravo ispred mene”, a na fotografiji njegova duga senka pada ka jezeru: gleda ka ZAPADU. Panorame šestorice: samo Orlovo krilo ima jezero na zapadu (Zlatičko jezero 284°). Kozji kamen ima jezero na ISTOKU (96°: mamac za one koji misle da im je sunce ispred), Crvena stena na jugu (190°), Jelova kosa na jugoistoku (140°), Sokolina samo reku na zapadu, Bukova glava nema jezero.

- Flag = kod pečata sa stranice Orlovo krilo.

Konstrukcija: krug (A) = 12, A∩visina = 6, A∩jezero-zapad = 6, visina∩jezero-zapad (cela Srbija) = 6, sva tri = 1. Ko iskoristi samo dva traga ima 6 kandidata za 3 pokušaja.

Kodovi su samo na 36 zasebnih stranica, ni u jednom JSON-u (`podaci/vidikovci.json` ima samo ime, planinu, koordinate i visinu).

#### Pouka

Fotografija odaje mesto i kad je lokacija „približna”: visina, vreme, senke i ono što se vidi suze krug na jednu tačku. Pre objave ukloni metapodatke i razmisli šta se vidi na slici.

**Flag:** `WSK{e10e32e97a919886}`

---

## BO4K · Trag nadimka
**400 poena** · OSINT · težina: teško · ATT&CK: T1593.003, T1589

**Zadatak.** Na fiktivnom forumu crni-kanal.example nalog „nocna_ptica” tvrdi da ima VPN pristup u internu mrežu firme „Tehnoluks d.o.o.” i hvali se: „moji alati su javni, ko zna da traži, naći će”. Cela objava je u fajlu pretnja.txt (preuzmi ga ispod).

**Fajlovi:** `pretnja.txt` (2 KB)

### Rešenje

- **Objava (`pretnja.txt`).** Nadimak `nocna_ptica`, potpis „— n.p.”, i isečak koda sa jedinstvenim imenom funkcije `sova_prozivka(opseg)` i banerom `"~ noćna ptica vidi sve ~"`. Nema linka ni imena. Odgovori ispod objave („menjali su sve pristupe” / „moj i dalje radi”) nagoveštavaju da je token rotiran.

- **Nadimak je ćorsokak.** Pretraga korisnika `pretraga.html?q=nocna_ptica&tip=korisnik` daje „Nema korisnika… Nalog je možda preimenovan ili obrisan.” Adresa `korisnici/nocna_ptica.html` vraća 404.

- **Pretraga koda.** `pretraga.html?q=sova_prozivka&tip=kod` (radi i baner: `noćna ptica` ili bez kvačica `nocna ptica`). Pogoci: `ivan_prodanovic/mrezni-alati` (`sova.py`, `tests/test_sova.py`) i `marko_dev/mrezni-alati` (`sova.py`, oznaka **fork**). Original je `ivan_prodanovic/mrezni-alati`.

- **Ko stoji iza nadimka.** `ivan_prodanovic/mrezni-alati/commits.html` (tab „Istorija”, 14 commit-ova). Najstarijih šest (2.3.–2.4.2026.) potpisuje `nocna_ptica <nocna.ptica@posta.example>`, a od `c694112` „prebacio na argparse” (20.6.2026.) isti repozitorijum nastavlja `Ivan Prodanović <ivan.prodanovic@posta.example>`. Nalog je preimenovan: **nocna_ptica = Ivan Prodanović** (u `.ovpn` piše i `# korisnik: i.prodanovic`).

- **Istorija VPN profila** (stranice `ivan_prodanovic/mrezni-alati/commit/<sha>.html`):
  - `a1cd645` „dodat vpn profil za test” (8.9.2026.): dodaje `profili/tehnoluks.ovpn` sa `# pristupni token: 19969092b347d982` (stari token).
  - `293af57` „rotiran token posle prijave” (14.10.2026.): crveno `19969092b347d982`, zeleno `e1db291f6d05e758`.
  - `e07ae5d` „uklonjeni licni profili” (19.11.2026.): fajl je **obrisan**. Svi redovi su crveni, među njima `# pristupni token: e1db291f6d05e758`. To je token koji je važio u trenutku brisanja. Isti commit dodaje `profili/` i `*.ovpn` u `.gitignore`.

- **Flag:** `WSK{e1db291f6d05e758}`.

profili” → red `- # pristupni token: …`.

#### Mamci i zamke

- **Nadimak:** pretraga korisnika i profil po nadimku ne daju ništa (nalog je preimenovan). Mora se pivotirati preko koda.

- **Fork `marko_dev/mrezni-alati`:** napravljen posle dodavanja profila, a pre rotacije (poslednji zajednički commit je `a1cd645`, Markovi commit-ovi su od 16.9.2026.). Na trenutnom stanju forka `profili/tehnoluks.ovpn` i dalje postoji, sa **starim** tokenom `19969092b347d982`. Ko otvori fork umesto originala i ne čita istoriju originala, preda pogrešan token. Fork se vidi i u rezultatima pretrage koda (oznaka „fork”).

- **Commit `a1cd645`** (dodavanje profila) takođe prikazuje stari token. Pitanje je koji je token važio kada je profil obrisan, a to je onaj iz commit-a koji fajl briše.

- **Pretraga koda** pokriva samo trenutno stanje glavne grane i ne indeksira `.ovpn` fajlove: token se ne može naći pretragom, nego samo kroz istoriju.

- **Puno „sličnih” vrednosti:** 34 različite 16-heksadecimalne vrednosti po sajtu (ID-jevi uređaja, test ključevi, build/eksperiment ID-jevi, GPG ID, zamenjeni ID modula u istoriji) plus 40-hex SHA svakog commit-a. Nigde ne piše `WSK{`, pa `grep WSK` ili grep po hex-u ne vodi do rešenja.

**Flag:** `WSK{e1db291f6d05e758}`

---

## BO4L · Zaboravljeni JS
**400 poena** · OSINT · težina: teško · ATT&CK: T1594

**Zadatak.** Kafeterija Zrno iz Novog Sada ima novu web aplikaciju: meni, porudžbine unapred i karticu lojalnosti. Kod je „spakovan” za produkciju (umanjen JavaScript), ali programeri su zajedno sa njim objavili više nego što misle.

### Rešenje

- Otvori sajt i pogledaj izvor (Ctrl+U) ili F12 → Network: stranica učitava jedan umanjen bundle `assets/app.c3fbf331.js` (i `assets/app.924ca835.css`, `api/v1/*.json`).

- Otvori bundle. Pri vrhu je `const BUILD="2026.11.27-r3"` (ista vrednost piše i u podnožju sajta: „verzija 2026.11.27-r3”), a poslednji red je `//# sourceMappingURL=app.c3fbf331.js.map`.

- Otvori mapu `https://lab.kamp.sajberedu.rs/bo4/zrno/assets/app.c3fbf331.js.map` (JSON; Firefox ga lepo prikazuje, ili F12 → Sources kad DevTools učita mapu). U `sources` je 9 originalnih fajlova, a u `sourcesContent` njihov kod. Među njima je `src/legacy/arhiva.ts`, koji **nije** u bundle-u (izbačen pri buildu); `src/api.ts` ga pominje komentarom „Stari izvoz kartica (v0)… Vidi legacy/arhiva.ts”.

- `src/legacy/arhiva.ts`: komentar kaže da je izvoz kartica isključen iz aplikacije 2025-09, ali da ga CI posle svakog deploy-a i dalje upisuje na server i da ga server i dalje služi; putanja je „potpisana” i zavisi od BUILD-a. Fajl sadrži `fnv1a()`, `potpisArhive(build, kljuc)` (dva FNV-1a 32-bit heša: nad `"zrno-izvoz:" + build` i nad obrnutim nizom, 2 × 8 heks cifara) i `ARHIVA_PUTANJA = (build) => `api/v0/arhiva/${potpisArhive(build, "zrno-izvoz")}.json``.

- BUILD se uzima iz bundle-a/podnožja: `src/config.ts` u mapi ima samo `__BUILD__` (vrednost upisuje build).

- U konzoli (F12 → Console) nalepi tri definicije iz fajla (bez reda `export {…}`) i pozovi `ARHIVA_PUTANJA("2026.11.27-r3")` → `api/v0/arhiva/d3a2c9522c195608.json`. Provera: primer iz komentara (`2025.08.14-r1` → `api/v0/arhiva/f07063bbf0242ccb.json`) mora da se poklopi; ta putanja postoji, ali vraća „Izvoz za build 2025.08.14-r1 je istekao i obrisan”.

- Otvori `https://lab.kamp.sajberedu.rs/bo4/zrno/api/v0/arhiva/d3a2c9522c195608.json` (u odnosu na koren sajta): izvoz kartica (uzorak članova sa maskiranim telefonima) sa `"servisni_token": "WSK{3ffca1ab3a9b4a8c}"`.

- Flag: `WSK{3ffca1ab3a9b4a8c}`.

**Flag:** `WSK{3ffca1ab3a9b4a8c}`
