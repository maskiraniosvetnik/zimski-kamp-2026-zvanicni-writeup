# Dan 1 — Digitalna forenzika

**HUB201 Winter Cyber Camp · 14–18. decembar 2026 · Beograd**  
Osnovni trek · zvanični writeup

Izazovi iz digitalne forenzike u pregledaču i u terminalu: metapodaci, tipovi fajlova, logovi i skriveni tragovi.

---

## JZ1 · Pravi tip fajla
**100 poena** · Digitalna forenzika · težina: lako

**Zadatak.** Pred takmičenje je iz robotskog kluba „Bajt” nestao projekat robot_v3. Prvi trag je zapisnik sa poslednjeg sastanka: fajl se zove zapisnik_sastanka.txt, ali kad ga otvoriš kao tekst, vidiš samo nerazumljive znakove.

**Fajlovi:** `zapisnik_sastanka.txt`

### Rešenje

Fajl `zapisnik_sastanka.txt` je PDF (počinje sa `%PDF`). Tekst u PDF-u je komprimovan, pa ga Notepad/strings ne pokazuju.

- Pogledaj prve bajtove: Notepad (Windows), `head -c 8` (macOS/Linux) ili `file zapisnik_sastanka.txt` (Linux) → `%PDF-1.4`.

- Preimenuj u `.pdf` i otvori u pregledaču/PDF čitaču.

- Red „Sifra ormarica: ...”.

**Odgovor:** `JJZ{f4406748b22c1c08}`

**Flag:** `JJZ{f4406748b22c1c08}`

---

## JZ2 · Ko je snimio fotografiju
**100 poena** · Digitalna forenzika · težina: lako

**Zadatak.** Neko je fotografisao robota na stolu kluba neposredno pre nestanka projekta. Na slici se vidi samo robot, ali fotografije u sebi čuvaju i podatke o snimanju (metapodatke, EXIF): uređaj, vreme i autora.

**Fajlovi:** `robot_na_stolu.jpg` (23 KB)

### Rešenje

EXIF polje **Artist** (Windows ga prikazuje kao Authors / Autori; upisano i kao XPAuthor). Ostala polja: Make „Bajt”, Model „KlubKam 3”, snimljeno 27.11.2026. 16:42:10.

- Windows: desni klik → Properties → Details → Authors.

- macOS: Preview → Tools → Show Inspector → TIFF (Artist); ili `mdls robot_na_stolu.jpg`.

- Linux: `exiftool robot_na_stolu.jpg`; svuda radi i `strings robot_na_stolu.jpg | grep JJZ`.

**Odgovor:** `JJZ{50e9f7681c2377ae}`

**Flag:** `JJZ{50e9f7681c2377ae}`

---

## JZ3 · Skriveni tekst
**100 poena** · Digitalna forenzika · težina: lako

**Zadatak.** Ekipa je napisala prijavu za takmičenje. Dokument izgleda uredno, ali neko je u njega upisao napomenu i sakrio je umesto da je obriše.

**Fajlovi:** `prijava_takmicenje.docx` (2 KB)

### Rešenje

`.docx` je ZIP. U `word/document.xml` jedan red ima osobinu `<w:vanish/>` (skriveni tekst): „Napomena za ekipu: rezervna šifra za NAS je ...”.

- ZIP put: preimenuj u `.zip` (Windows/macOS) ili `unzip -p prijava_takmicenje.docx word/document.xml` (macOS/Linux), potraži `w:vanish`.

- Word: Home → ¶ (Show/Hide) prikazuje skriveni tekst sa tačkastim podvlačenjem. LibreOffice: prikaz skrivenih znakova.

**Odgovor:** `JJZ{e61b617b80f0daf1}`

**Flag:** `JJZ{e61b617b80f0daf1}`

---

## JZ4 · Ko je preuzeo projekat
**200 poena** · Digitalna forenzika · težina: srednje

**Zadatak.** Ovo je prvi izazov u terminalu. Klikni Pokreni terminal: isti terminal koristiš i za JZ5 i JZ6, a fajlovi su u ~/test/JZ4, ~/test/JZ5 i ~/test/JZ6.

### Rešenje

- `grep robot_v3.zip ~/test/JZ4/pristup.log | grep ' 200 '` → jedini uspešan zahtev: IP **10.20.0.59**, vreme **16:58:12** UTC (ostali pokušaji su 403).

- `grep 'DHCPACK.* 10.20.0.59 ' ~/test/JZ4/dhcp.log` → adresu su imali redom: PC-5AJW (ujutru), LAPTOP-FW5K (14:12), **TABLET-LNMX** (16:31), pa ponovo PC-5AJW (18:09, posle preuzimanja: zamka).

- Poslednji DHCPACK pre 16:58:12 je TABLET-LNMX.

Česta greška: uzeti prvi ili poslednji red za tu adresu. Velika/mala slova nisu bitna.

**Odgovor:** `TABLET-LNMX`

---

## JZ5 · Istorija pregledača
**200 poena** · Digitalna forenzika · težina: srednje

**Zadatak.** Isti terminal kao za JZ4 (ako je ugašen, pokreni ga ovde). U ~/test/JZ5/History je istorija pregledača sa klupskog laptopa: Chrome je čuva kao malu SQLite bazu.

### Rešenje

Chrome vreme = mikrosekunde od 1.1.1601.

```
sqlite3 ~/test/JZ5/History
SELECT datetime(v.visit_time/1000000-11644473600,'unixepoch') AS t, u.title
 FROM visits v JOIN urls u ON u.id = v.url
 WHERE t LIKE '2026-11-27 17:0%' ORDER BY v.visit_time;
```

U 17:05 (17:05:06 UTC) je otvorena tema „Forum roboti - brisanje tragova - kod ...”. Pre nje (17:02) pretraga „kako obrisati fajl sa usb da se ne vidi”. Oko 70 drugih naslova ima kod istog oblika (zamke u 17:03 i 17:07), pa grep i pogađanje ne pomažu.

**Odgovor:** `JJZ{9555961d7acb9cd9}`

**Flag:** `JJZ{9555961d7acb9cd9}`

---

## JZ6 · Snimak mreže
**300 poena** · Digitalna forenzika · težina: teško

**Zadatak.** Isti terminal kao za JZ4. U ~/test/JZ6/snimak.pcap je mrežni saobraćaj sa klupske mreže u trenutku preuzimanja. Kroz mrežu je prošla cela arhiva robot_v3.zip.

### Rešenje

- `tshark -r ~/test/JZ6/snimak.pcap -Y http.request -T fields -e ip.src -e http.host -e http.request.uri` → među zahtevima `/projekti/robot_v2.zip` (10.20.0.251, zamka) i `/projekti/robot_v3.zip` (10.20.0.59).

- `tshark -r ~/test/JZ6/snimak.pcap --export-objects http,izvoz`

- `unzip -p izvoz/robot_v3.zip robot_v3/README.txt`

README u robot_v2.zip ima drugi kod istog oblika (pogrešan). Sadržaj je komprimovan, pa `strings` na pcap-u ne pomaže.

**Odgovor:** `JJZ{8dc4c4cb5b34b962}`

**Flag:** `JJZ{8dc4c4cb5b34b962}`

---

## JZ7 · USB mixtape
**300 poena** · Digitalna forenzika · težina: srednje

**Zadatak.** Neko ti je gurnuo stari USB: 'napravio sam ti mixtape'. Par pesama, par slika, poruka. Ali nešto je obrisano pre nego što je stiglo do tebe — vrati to.

**Fajlovi:** `usb_mixtape.dd` (256.0 MB)

### Rešenje

Fajl za preuzimanje: `usb_mixtape.dd`, slika celog USB-a, 256 MiB (268435456 bajtova), sha256 `e112540478478105da4d3e995a3fca2603dd4a58c5da4119b7b5082bca252875` (isti heš je u `usb_mixtape.dd.sha256`).

Rešava se na svom računaru, ne u terminalu izazova JZ4.

Slika ima MBR i jednu FAT32 particiju koja počinje na sektoru 2048. Zato Sleuth Kit traži `-o 2048`; bez toga javlja „Cannot determine file system type”.

- `mmls usb_mixtape.dd` → particija „Win95 FAT32” počinje na sektoru 2048.

- `fls -o 2048 -rd usb_mixtape.dd` → jedini obrisan fajl: `r/r * 446294: obrisi_me.txt`. Broj ispred dvotačke je inode.

- `icat -o 2048 usb_mixtape.dd 446294` → `JJZ{obr1san_fajl?}`

Drugi putevi do istog fajla:

- Autopsy ili FTK Imager (Windows): obrisan fajl je u korenu diska, označen kao obrisan.

- testdisk (Advanced → Undelete) ili photorec.

- Fajl je običan tekst, pa ga nađe i `strings usb_mixtape.dd | grep 'JJZ{'` (na Windows-u pretraga u heks editoru). To je prečica; priznaje se.

Šta učenik vidi kad sliku samo otvori (7-Zip, ili `sudo mount -o ro,loop,offset=$((2048*512)) usb_mixtape.dd /mnt`):

pet fajlova (priča `Heroic - The Drowned Chapel.txt`, dve MP3 pesme, dve PNG slike). To je atmosfera, flag nije u njima.

Obrisanog `obrisi_me.txt` tu nema.

Česta greška: predati tekst bez `JJZ{` i `}`. Velika i mala slova nisu bitna, upitnik jeste deo flaga.

**Odgovor:** `JJZ{obr1san_fajl?}`

**Flag:** `JJZ{obr1san_fajl?}`

---

## JZ8A · Windows disk: skrivena tajna
**300 poena** · Digitalna forenzika · težina: teško

**Zadatak.** Imidž diska Windows računara, dva korisnika. Jedan je nešto sakrio duboko u svom profilu.

**Fajlovi:** `windows_c.dd.zip` (2.7 MB)

### Rešenje

Preuzima se `windows_c.dd.zip` (2,9 MB, originalna arhiva). U njoj je `windows_c.dd` (2 GiB kad se raspakuje, najvećim delom prazan) i njegov `windows_c.dd.sha256`; isti sha256 fajl je i drugi fajl za preuzimanje (počinje sa `f1f67300`). Ista arhiva se koristi i u JZ8B.

`windows_c.dd` je slika jednog NTFS volumena, diska C: Windows računara. Nema particionu tabelu: fajl-sistem počinje od početka fajla (offset 0), pa `mmls` ne nalazi ništa i nije potreban.

Korisnici su `Users/Ana` i `Users/Marko`. Flag je ceo sadržaj fajla `Users/Marko/Documents/Personal/tajna.txt`, koji ima atribut Hidden.

- **Sleuth Kit** (isprobano): `fls -r -p windows_c.dd | grep -i tajna` → `r/r 5488-128-2: Users/Marko/Documents/Personal/tajna.txt`, pa `icat windows_c.dd 5488-128-2`.

- **7-Zip** (isprobano komandom `7z`): otvara sliku kao NTFS arhivu i prikazuje i skrivene fajlove. Windows: desni klik na `windows_c.dd` → 7-Zip → Open archive, pa Users → Marko → Documents → Personal. Komandom: `7z e -so windows_c.dd "Users/Marko/Documents/Personal/tajna.txt"`.

- **Montiranje** (uobičajen put, ovde nije isprobano): Linux `sudo mkdir -p /mnt/disk`, `sudo mount -o ro,loop windows_c.dd /mnt/disk`, pa `ls -la /mnt/disk/Users/Marko/Documents/Personal/`. Windows Explorer skriveni fajl prikazuje tek kad se uključi View → Show → Hidden items.

Kako se slika otvara na Windows-u, macOS-u i Linux-u piše na kraju opisa izazova (besplatno, bez putanje); tri nagoveštaja se tiču samo toga gde je fajl.

Prečica za koju treba znati: oba flaga (ovaj i JZ8B) stoje u slici kao običan tekst, pa ih `strings windows_c.dd | grep "JJZ{"` nađe za nekoliko sekundi, bez ikakve forenzike. Tako se ne vidi koji flag pripada kom izazovu, ali su samo dva.

**Odgovor:** `JJZ{sazna8_tajnu}`

**Flag:** `JJZ{sazna8_tajnu}`

---

## JZ8B · Windows disk: drugi korisnik
**200 poena** · Digitalna forenzika · težina: srednje

**Zadatak.** Isti disk, drugi korisnik. Nemaju svi password manager.

**Fajlovi:** `windows_c.dd.zip` (2.7 MB)

### Rešenje

Ista arhiva kao u JZ8A: `windows_c.dd.zip` (2,9 MB), u njoj `windows_c.dd` (2 GiB kad se raspakuje), slika jednog NTFS volumena bez particione tabele (offset 0). Drugi korisnik je Ana: na njenom desktopu je `Users/Ana/Desktop/passwords.txt`, spisak lozinki u običnom tekstu. Flag je u poslednjem redu („tajni kod iz kluba: ...”).

- **Sleuth Kit** (isprobano): `fls -r -p windows_c.dd | grep -i "Ana/Desktop"` → `r/r 5489-128-2: Users/Ana/Desktop/passwords.txt`, pa `icat windows_c.dd 5489-128-2`.

- **7-Zip** (isprobano komandom `7z`): Windows: desni klik na `windows_c.dd` → 7-Zip → Open archive, pa Users → Ana → Desktop. Komandom: `7z e -so windows_c.dd "Users/Ana/Desktop/passwords.txt"`.

- **Montiranje** (uobičajen put, ovde nije isprobano): Linux `sudo mkdir -p /mnt/disk`, `sudo mount -o ro,loop windows_c.dd /mnt/disk`, pa `cat /mnt/disk/Users/Ana/Desktop/passwords.txt`.

Kako se slika otvara na Windows-u, macOS-u i Linux-u piše na kraju opisa izazova, isto kao u JZ8A.

Ostali fajlovi na Aninom desktopu su prazni (0 bajtova), pa se `passwords.txt` odmah izdvaja. Prečica je ista kao u JZ8A: `strings windows_c.dd | grep "JJZ{"` nađe oba flaga bez otvaranja fajl-sistema.

**Odgovor:** `JJZ{pa$$word_manager_vredi}`

**Flag:** `JJZ{pa$$word_manager_vredi}`
