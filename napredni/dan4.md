# Dan 4 — DFIR

**HUB201 Winter Cyber Camp · 14–18. decembar 2026 · Beograd**  
Napredni trek · zvanični writeup

Digitalna forenzika i odgovor na incident (DFIR): dubinska analiza tragova. Zadaci dana (D1–D3) i bonus (BN4*).

---

## D1 · Vremenska linija
**300 poena** · DFIR

**Zadatak.** Firma Primer d.o.o. prijavila je upad. Dobio si izvoz iz četiri izvora: prijave na Entra ID, log VPN servera, Windows događaje i log web proksija. Ne beleže svi vreme na isti način.

**Fajlovi:** `README.txt` (1 KB), `entra_signin.csv` (15 KB), `proxy.log` (74 KB), `vpn.log` (2 KB)

### Rešenje

Isti incident kao S1–S3 (Primer d.o.o.): spraying → upad na VPN/RDP → PowerShell → nov admin nalog → LSASS → pomak na FS01 → iznošenje. Traže se **četiri UTC
vremena HH:MM, po redu**; normalize `hhmm` (sekunde se ignorišu).

**Odgovor:** `05:34,05:46,06:03,06:38`

Tražena četiri trenutka:

1. **05:34** — prva uspešna prijava sa adrese sa koje je išlo spraying (203.0.113.92), nalog `jelena.markovic`.

2. **05:46** — VPN konekcija sa te iste adrese (`vpn.log`).

3. **06:03** — nalog dodat u Administrators na prvoj radnoj stanici (WS-124).

4. **06:38** — početak slanja (upload) arhive ka spoljnom skladištu (`upload.storage.example.net`).

#### Kako se dolazi do odgovora

- U prijavama (SigninLogs/Entra) jedna adresa pada na više naloga, pa uspe na jednom (05:34) — to je spraying.

- VPN log pokazuje konekciju iste adrese u 05:46.

- Na WS-124: kreiranje naloga i dodavanje u Administrators (06:03).

- Odliv: upload ka `upload.storage.example.net` počinje 06:38.

#### Zamke

- `vpn.log` je u **lokalnom vremenu bez zone** (UTC+1), `proxy.log` je `+0100` — preračunaj u UTC (−1h). Najčešća greška su vremena pomerena za sat.

- Upload ka `backup.example.com` je **legitiman** firmin backup, ne odliv.

- Sekunde se ne gledaju; redosled četiri vremena jeste bitan.

**Odgovor:** `05:34,05:46,06:03,06:38`

---

## D2 · KQL lov
**200 poena** · DFIR

**Zadatak.** Isti upad, ali sada u obliku u kom ga vidi SOC: pet tabela kakve imaju Sentinel i Defender, sa nekoliko običnih radnih dana oko dana napada. Učitaj ih u svoj besplatan Azure Data Explorer klaster (uputstvo je u README.txt) i lovi KQL upitima.

**Fajlovi:** `DeviceLogonEvents.csv` (53 KB), `DeviceNetworkEvents.csv` (86 KB), `DeviceProcessEvents.csv` (143 KB), `README.txt` (4 KB)

### Rešenje

Isti incident kao D1/S-serija, ali kroz KQL upite nad tabelama (SigninLogs, SecurityEvent, DeviceLogonEvents, DeviceProcessEvents, DeviceNetworkEvents).

Traže se **četiri imena, po redu**; normalize `names` (velika/mala slova, delovi domena `PRIMER\`, `@example.com`, `.primer.example.com` i razmaci se ignorišu).

**Odgovor:** `jelena.markovic,WS-124,it.stojanovic,FS01`

Traženi redosled: kompromitovani nalog, prva radna stanica, nalog kojim se napadač pomerio dalje, host na koji je prešao.

#### Kako se dolazi (KQL)

- **SigninLogs:** jedna adresa (203.0.113.92) pada na mnogo naloga pa uspe na jednom → `jelena.markovic` (kompromitovani nalog).

- **DeviceLogonEvents:** jedina `RemoteInteractive` (RDP) prijava tog naloga, sa VPN adrese → `WS-124` (prva radna stanica).

- **DeviceLogonEvents/SecurityEvent:** NTLM mrežna prijava na `FS01` nalogom IT admina `it.stojanovic`, i to sa stanice koja nije admin-ova → nalog za pomak + odredišni host.

- **DeviceProcessEvents na FS01:** procesi koje pokreće `PSEXESVC.exe` potvrđuju PsExec pomak.

**Odgovor:** `jelena.markovic,WS-124,it.stojanovic,FS01`

---

## D3 · Izveštaj
**0 poena** · DFIR

**Zadatak.** Uprava firme Primer d.o.o. traži pisani izveštaj o upadu koji si istražio u zadacima D1 i D2: šta se dogodilo, dokle je napadač stigao i šta treba uraditi.

### Rešenje

**Nema flag** — izveštaj se piše u editoru. Polaznik u D1/D2 rekonstruiše isti incident (Primer d.o.o.); D3 je pisani izveštaj o njemu.

#### Šta dobar izveštaj sadrži

- **Vremenska linija (UTC, hronološki):** spraying (~05:09) → prva uspešna prijava `jelena.markovic` (05:34) → VPN + RDP na WS-124 (05:46/05:48) → encoded PowerShell i preuzimanje alata (05:53) → nov lokalni nalog i dodavanje u Administrators (06:01/06:03) → LSASS dump (06:12) → PsExec na FS01 nalogom `it.stojanovic` (06:23) → dodavanje u Administrators na FS01 (06:27) → arhiviranje finansija 7-Zip-om (06:35) → upload ka `upload.storage.example.net` (06:38).

- **Indikatori:** napadačeva adresa 203.0.113.92, VPN adresa 192.0.2.222, nalozi `jelena.markovic` i `it.stojanovic`, backdoor nalog `svc_update6`, hostovi WS-124 i FS01, `files.example.net/u.ps1`, odredište odliva `upload.storage.example.net`.

- **ATT&CK tehnike:** password spraying (T1110.003), valjani nalozi (T1078), RDP (T1021.001), encoded PowerShell (T1059.001/T1027), kreiranje naloga + Administrators (T1136.001/T1098), LSASS dump (T1003.001), PsExec (T1021.002/T1570), arhiva + exfil (T1560/T1567).

- **Dve-tri konkretne preporuke:** MFA/uslovni pristup (protiv spraying-a), zabrana/nadzor RDP-a preko VPN-a, zaštita LSASS-a (Credential Guard), detekcija kreiranja admin naloga.

Važno: odvojiti **posledicu** (FS01, upload) od **uzroka** (spraying → WS-124). Upload ka `backup.example.com` je legitiman backup, ne odliv.

---

## BN4B · Prva sumnja
**100 poena** · DFIR · težina: lako · ATT&CK: T1110.003, T1078

**Zadatak.** Firma Severni Most d.o.o. (fiktivna) ima SSH bastion `srv-bastion01` koji je dostupan sa interneta. Dobio si njegov `auth.log` za 16. decembar (sshd, cron, sudo, systemd-logind; preuzmi ispod). Na bastion svakog dana kucaju skeneri sa interneta, zaposleni se uglavnom prijavljuju ključem, a poneko i lozinkom.

**Fajlovi:** `auth.log` (379 KB)

### Rešenje

- Za svaku IP adresu izbroj RAZLIČITE naloge na kojima je pala (`invalid user` pomera kolone, zato sed):
```
grep 'Failed password' auth.log \
 | sed -E 's/.*Failed password for (invalid user )?(\S+) from (\S+) port.*/\3 \2/' \
 | sort -u | awk '{print $1}' | uniq -c | sort -rn | head
```
 → `198.51.100.23` 37, `203.0.113.57/.58/.59` po 25, ostali 1–3.

- Ko se uopšte prijavio lozinkom: `grep 'Accepted password' auth.log | awk '{print $11, $9}' | sort | uniq -c` → sedam parova: interni `z.kostic`, `m.savic` (rade lozinkom), `p.nikolic`, `s.ristic`; spolja `192.0.2.44 t.vasic` (3×), `198.51.100.140 j.markovic` (2×) i `203.0.113.58 nadzor` (1×).

- Presek: jedina adresa koja ima i neuspehe na više naloga i `Accepted password` je `203.0.113.58`, nalog `nadzor`. Provera: `grep 203.0.113.58 auth.log | grep -v Failed | grep -v 'authentication failure'` pokazuje otvaranje i zatvaranje sesije (12:41:58–12:51:39).

- Odgovor: `203.0.113.58,nadzor` (normalize `fold_list`: razmaci, velika slova i tačke se ne gledaju).

KQL-stil razmišljanja (isti postupak): `summarize dcount(user) by ip where result=="Failed"` pa `join` sa `result=="Accepted" and method=="password"`.

#### Mamci (i zašto nisu odgovor)

- **IP sa najviše neuspeha**: `198.51.100.23` (226 `Failed password`, najviše i različitih imena: 37) je noćni brute force skener (root po 6 pokušaja po vezi + spisak tipičnih imena). Nikad nije ušao.

- **Isti /24**: `203.0.113.57` i `203.0.113.59` sprejuju isti spisak naloga, ali nemaju uspešnu prijavu.

- **Prvi „Failed pa Accepted”**: admin `p.nikolic` sa `10.40.1.15` u 08:31 tri puta pogreši SVOJU lozinku (nov laptop bez ključa) pa uđe — jedan nalog, nije sprej. Isto `s.ristic` sa `10.40.1.31` u 14:10 (jedan neuspeh).

- **„Accepted password sa spoljne adrese”**: `t.vasic` radi od kuće sa `192.0.2.44` (07:52, 12:40, 16:05), a `j.markovic` sa `198.51.100.140` (06:44 i 20:13), oboje lozinkom i bez ijednog neuspeha. To su prvi, poslednji i najčešći spoljni uspesi, ali nisu napadač. `z.kostic` i `m.savic` interno uvek ulaze lozinkom.

- **`grep nadzor`**: nalog `nadzor` se svaki sat prijavljuje KLJUČEM sa servera za nadzor `10.40.0.30` (24 legitimne prijave); napadačeva je jedina lozinkom.

- ~60 legitimnih `Accepted publickey` prijava osoblja i servisnih naloga, cron svakih 10 minuta, sudo.

#### Pouka

Sprej se ne vidi po broju neuspeha nego po ŠIRINI: jedna adresa, mnogo različitih naloga, malo pokušaja po nalogu. Pravi signal je presek „sprej sa adrese X” i „uspešna prijava sa adrese X”. Odgovor IR tima:

blokirati adresu, resetovati lozinku naloga `nadzor`, isključiti mu prijavu lozinkom (samo ključ) i proveriti šta je radio u sesiji 12:41–12:51.

**Odgovor:** `203.0.113.58,nadzor`

---

## BN4C · Sumnjivo preuzimanje
**100 poena** · DFIR · težina: lako · ATT&CK: T1105, T1036.008, T1204.002

**Zadatak.** U firmi Severni Most d.o.o. (fiktivna) stigla je prijava da su neki zaposleni dobili mejl sa linkom ka „dokumentu” za preuzimanje. Dobio si izvoz web proksija za taj radni dan, 16. decembar od 08:00 do 17:00 UTC (`proxy.csv`, preuzmi ispod). Kolone: `time, host, user, method, url, status, bytes, content_type, category` (content_type je tip sadržaja koji je server zaista poslao, category je kategorija domena po proksiju).

**Fajlovi:** `proxy.csv` (571 KB)

### Rešenje

- Izvršni tipovi koje je server zaista poslao, samo uspešni: `awk -F, 'NR>1 && $6==200 && ($8=="application/x-msdownload" || $8=="application/x-msi")' proxy.csv | wc -l # 64`

- Od njih, imena fajlova iz URL-a (bez `?…`):
```
awk -F, 'NR>1 && $6==200 && ($8=="application/x-msdownload" || $8=="application/x-msi") {
 split($5,a,"?"); p=a[1]; sub(/.*\//,"",p); print p}' proxy.csv | sort | uniq -c | sort -rn
```
 → sve su `.exe`/`.msi` ažuriranja (ili `latest` bez ekstenzije), osim jednog: `faktura_2026_12.pdf`.

- `grep faktura_2026_12.pdf proxy.csv` → `WS-127`, `r.tomic`, domen `fakture-posta.example`, 200, 812544 B. (Python: `csv.DictReader`, uslov `status=="200" and ctype in EXEC and urlsplit(url).path.endswith(DOC_EXT)`.)

- Odgovor: `WS-127,fakture-posta.example` (normalize `fold_list`).

#### Mamci (i zašto nisu odgovor)

- **`grep exe` / `.msi`** (56 redova): ažuriranja sa domena proizvođača (`azuriranja.kancelarija-soft.example`, `dl.pdfcitac.example` — i u njemu piše „pdf”, `update.brauzer-x.example`, `dl.arhiver.example`, `sastanci`, `repo.it-alati.example`) na ~40 hostova. Prvi, poslednji, najčešći i najveći su svi legitimni.

- **Instaler bez ekstenzije** `download.sastanci.example/client/latest?os=win64` (x-msdownload): pravi program, nije prerušen u dokument.

- **`.exe` sa gole IP adrese** `http://198.51.100.92/up/setup.exe` na `WS-145`: 403, proksi ga je odbio (`text/html` stranica o blokadi), nije preuzeto.

- **Lookalike domen firme** `severni-most.example/download/Faktura_2026_12.pdf.exe` na `WS-108`: dupla ekstenzija, ali 404 — ništa nije preuzeto.

- **`Newly Registered Domain`**: novogodišnji popusti, kafić, parking, Božićni sajam (pravi PDF od 2,4 MB, `application/pdf`), restoran (PDF meni) i sajam zapošljavanja (oba posećuje po jedan host), i `sale-rezervacije.example` sa legitimnim `RezervacijeSetup.exe` (688 KB, x-msdownload — najmanji izvršni fajl u logu, ali nije prerušen: zove se `.exe`).

- **Pravi PDF-ovi**: ~190 preuzimanja (ponude, mnogo legitimnih `faktura_*.pdf` od dobavljača i e-faktura, katalog od 15 MB, izvodi); dva obrasca Poreske uprave stižu kao `application/octet-stream` — generički binarni tip, ne program.

- **Retki domeni**: ~16 domena koje je posetio samo jedan host (neki sa preuzimanjem od 20–60 MB); ~24 zahteva odbijena po kategoriji (kockanje, igrice, proksi, phishing na drugim domenima).

#### Pouka

Ekstenzija u URL-u je samo ime; tip sadržaja koji server pošalje (i potom magični bajtovi fajla na disku) govori šta je fajl. Detekcija „ekstenzija dokumenta + izvršni Content-Type” je jeftina i precizna. Sledeći korak IR-a: izolovati `WS-127`, naći fajl u `Downloads` korisnika `r.tomic`, proveriti da li je pokrenut, i blokirati `fakture-posta.example` na proksiju i mejl gateway-u.

**Odgovor:** `WS-127,fakture-posta.example`

---

## BN4D · Komanda koja bode oči
**100 poena** · DFIR · težina: lako · ATT&CK: T1059.001, T1027, T1204.002, T1105

**Zadatak.** EDR firme Severni Most d.o.o. (fiktivna) javlja „sumnjiv PowerShell” toliko često da ga niko više ne gleda: agent za upravljanje, logon skripte, makroi i administratori svakog dana pokreću skrivene i kodirane PowerShell komande. Dobio si izvoz kreiranja procesa (Security 4688 / Sysmon 1) za 16. decembar sa 30 hostova: `procesi.csv` (preuzmi ispod), kolone `time, host, user, pid, parent_image, image, command_line`.

**Fajlovi:** `procesi.csv` (561 KB)

### Rešenje

- Svi kodirani PowerShell-i (93 × `-EncodedCommand`, 7 × `-enc`): `grep -iE -- '-(enc|encodedcommand) ' procesi.csv | wc -l`

- Dekodiraj ih sve (base64 → UTF-16LE) i stavi host/nalog ispred:
```
python3 - <<'EOF'
import csv, base64, re
for r in csv.DictReader(open('procesi.csv', encoding='utf-8')):
    m = re.search(r'(?i)-(?:enc|encodedcommand)\s+([A-Za-z0-9+/=]+)', r['command_line'])
    if m:
        print(r['time'], r['host'], r['user'], r['parent_image'].split('\\')[-1], '|',
            base64.b64decode(m.group(1)).decode('utf-16-le'))
EOF
```
 (ili za jednu liniju: `echo <b64> | base64 -d | iconv -f UTF-16LE -t UTF-8`, CyberChef „From Base64 → Decode text UTF-16LE”).

- Filtriraj dekodirane na `IEX`/`Invoke-Expression` + `DownloadString`: 22 su agentovi (`SYSTEM`, roditelj `sevagent.exe`, `http://10.40.0.20/agent/inventar.ps1` — interna adresa), a jedan je sa spoljne IP: `WS-118`, `v.stankovic`, roditelj `WINWORD.EXE`, `http://203.0.113.71:8080/...`. Isti zaključak daje i pogled na roditelja: Word koji pokreće PowerShell postoji samo jednom (Excel → PowerShell ima 5 puta, legitimni makro); i taj red i dalje treba dekodirati da bi se dobila IP adresa.

- Odgovor: `WS-118,v.stankovic,203.0.113.71` (normalize `fold_list`).

#### Mamci (i zašto nisu odgovor)

- **Agent za upravljanje** (`sevagent.exe`, `SYSTEM`, ~90 pokretanja na svih 30 hostova, `-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand`): inventar (OS, diskovi, softver, zakrpe, lokalni admini), `IEX` sa internog `10.40.0.20` (22×), `Invoke-WebRequest` politike sa `10.40.0.20`, i `Test-NetConnection 198.51.100.53 -Port 443` (provera VPN gateway-a — spoljna IP, ali bez preuzimanja). Prvi „hidden”, prvi kodirani, prvi IEX i najčešća adresa su svi agent.

- **Excel makro u finansijama** (`EXCEL.EXE` → `powershell.exe -nop -w hidden -enc`, tri korisnika, 5 pokretanja, ujutru i popodne): `Invoke-RestMethod` kursne liste sa internog `10.40.0.25` → CSV. Iste kratke zastavice kao napadač, Office roditelj, ali interno i bez IEX. Prvi i poslednji „Office → PowerShell”.

- **Admin `m.lazic` na `JMP-01`** (`cmd.exe` → `powershell.exe -nop -enc`): preuzima `netdiag-3.2-win64.zip` sa `preuzimanja.mrezni-alati.example` NA DISK (`-OutFile`, pa `Expand-Archive`), bez IEX; prvi spoljni URL. Isti admin u čistom tekstu radi `ping -n 2 198.51.100.53` (jedina spoljna IP u čistom tekstu) i `whoami`.

- **Logon skripte** (`gpscript.exe` → `powershell.exe -ExecutionPolicy Bypass -NoProfile -WindowStyle Hidden -File \\severnimost.example\NETLOGON\…`) na svim radnim stanicama, pod nalogom korisnika.

#### Pouka

`-w hidden`, `-enc` i `Bypass` nisu dokaz: koriste ih i alati za upravljanje. Kodirano se čita (base64 + UTF-16LE), pa se pita: šta skripta radi (IEX = izvršavanje u memoriji), odakle (interna ili spoljna adresa) i ko ju je pokrenuo (Office dokument ili servis). Za IR: izolovati `WS-118`, blokirati `203.0.113.71`, potražiti istu adresu u proksi/firewall logovima i resetovati nalog `v.stankovic`.

**Odgovor:** `WS-118,v.stankovic,203.0.113.71`

---

## BN4E · IOC na prvi pogled
**100 poena** · DFIR · težina: lako · ATT&CK: T1071.001, T1204.002, T1036.005

**Zadatak.** SOC firme Severni Most d.o.o. (fiktivna) dobio je bilten sektorskog CERT-a o kampanji „Lažna faktura” (`ioc_bilten.txt`) sa indikatorima kompromitacije (IOC): heševima fajlova, domenima, IP adresama i URL-ovima. Uz njega imaš izvoz svih EDR alarma za 14–16. decembar (`edr_alerts.json`, JSON niz; polja `id, time, host, severity, title, user, process, sha256, parent, remote_ip, remote_domain, action, status`). Preuzmi oba fajla ispod.

**Fajlovi:** `edr_alerts.json` (311 KB), `ioc_bilten.txt` (4 KB)

### Rešenje

- Heševi iz biltena: samo SHA-256 se mogu porediti sa poljem `sha256` (SHA-1/MD5 ne), i to malim slovima: `grep -oE '\b[0-9A-F]{64}\b' ioc_bilten.txt | tr 'A-F' 'a-f' > sha256.txt # 6 heševa`

- C2 domeni (refang `[.]` → `.`): `grep -E '\[\.\].*\bC2\b' ioc_bilten.txt | awk '$1 !~ /^[0-9]/ {print $1}' | sed 's/\[\.\]/./g' > c2.txt` → `sinhro-azuriranje.example`, `telemetrija-servis.example`, `cdn-statusapi.example`.

- Alarm koji ispunjava SVA TRI uslova odjednom:
```
jq -r --rawfile h sha256.txt --rawfile d c2.txt '
 ($h|split("\n")) as $H | ($d|split("\n")) as $D
 | .[] | select(.action=="allowed" and (.sha256|IN($H[])) and (.remote_domain|IN($D[])))
 | [.time,.host,.user,.process,.remote_domain] | @tsv' edr_alerts.json
```
 → jedan red: `2026-12-16T10:04:51Z WS-133 k.jankovic svcupdate.exe sinhro-azuriranje.example`. (Bez jq: `grep -i -f sha256.txt -f c2.txt` uz `-B8 -A6` na JSON-u, pa proveriti koji blok ima oba.)

- Odgovor: `WS-133,svcupdate.exe` (normalize `fold_list`).

#### Mamci (i zašto nisu odgovor)

- **IOC kakvi jesu**: `grep` defangovanih domena/IP-ova i heševa velikim slovima → 0 pogodaka.

- **Prvo poklapanje heša**: `WS-112` (15. 12. 09:03) — isti lanac (wscript ka distribuciji), ali je `svcupdate.exe` v1 `quarantined` pri upisu: nikad nije pokrenut, nema mreže. Ujedno je i prvi „host koji ima i heš i domen” — ali u RAZLIČITIM alarmima (domen je imao `wscript.exe`).

- **SOC sandbox `SEC-SANDBOX01`** (status `analiza`): pokreće uzorke v1 (15. 12.) i v2 (16. 12. popodne) offline — heš se poklapa i `allowed`, ali nema mreže; prvi, poslednji i najčešći host sa poklapanjem heša. Analitičar curl-om proverava C2 domen (15. 12. 16:10): prvo poklapanje C2 domena, ali `curl.exe` nije fajl iz biltena.

- **`WS-147`**: Edge iz Outlook-a ka phishing domenu `fakture-online.example` — `blocked`.

- **`WS-150`**: Edge ka `203.0.113.200` (IP iz biltena), ali to je deljeni hosting i drugi domen (`slike-galerija.example`), 14. 12.; bilten kaže da je ta IP C2 bila do 11. 12.

- **`wscript.exe` ka `dokumenta-preuzmi.example`** (`WS-112`, `WS-133`): distributivni domen, i proces nije iz biltena — na `WS-133` je to korak pre, ali odgovor je proces koji je pričao sa C2.

- **Legitimni `svcupdate.exe`** (updater „Kancelarija Soft”, dva druga heša, `SYSTEM`, roditelj `services.exe`): 71 alarm na ~30 hostova, mnogi `high`/`critical` („Rare process network connection” ka `azuriranja.kancelarija-soft.example`), zatvoreni kao benigni; 7 poslednjeg dana još `novo`. Prvi, najčešći, „critical + allowed” i „svcupdate + novo” su legitimni.

- Šum: ~90 PowerShell alarma agenta, ~110 novoregistrovanih domena, ~70 blokiranih web pretnji, PUA i potpisi u karantinu, AV koji čita LSASS, skener mreže, bekap, LOLBin-ovi.

#### Pouka

IOC se pre poređenja vraćaju u pravi oblik (refang, mala slova, pravi algoritam heša). Jedno poklapanje nije incident: karantin znači da fajl nije radio, sandbox je naš, blokirana poseta nije komunikacija, IP deljenog hostinga zastareva. Incident je kada se u ISTOM događaju poklope fajl iz biltena, izvršavanje i C2. IR:

izolovati `WS-133`, obrisati Run ključ i `%APPDATA%\SvcUpdate`, resetovati lozinku `k.jankovic`, prijaviti CERT-u.

Sada nema flaga; dodat je bilten sa IOC-ima i ~700 alarma, a odgovor je host i proces iz korelacije.

**Odgovor:** `WS-133,svcupdate.exe`

---

## BN4F · Vremenska linija prijava
**200 poena** · DFIR · težina: srednje · ATT&CK: T1110.003, T1078.004

**Zadatak.** Firmi „Severni Most d.o.o.” (fiktivna) stiglo je upozorenje da je neko 9. 12. 2026. pogađao lozinke zaposlenih. Dobio si izvoz Entra ID prijava za ceo taj dan: `signin.csv` (kolone kao u tabeli SigninLogs u Microsoft Sentinel-u; sva vremena su UTC). Preuzmi ga ispod.

**Fajlovi:** `signin.csv` (1.5 MB)

### Rešenje

- Hipoteza: jedna adresa, mnogo naloga. Pogrešne lozinke po adresi (KQL stil):
```
SigninLogs | where ResultType in ("50126","50034","50053")
 | summarize Greske=count(), Nalozi=dcount(UserPrincipalName) by IPAddress | order by Nalozi desc
```
 Isto u shell-u: `awk -F, '$5==50126||$5==50034||$5==50053 {print $3","$2}' signin.csv | sort -u | cut -d, -f1 | sort | uniq -c | sort -rn | head` → Pet adresa ima 12–23 različita naloga: .52, .41, .44, .37, .29. Sledeće su kancelarija 203.0.113.10 (4 naloga, ali hiljade uspeha), 203.0.113.11 i kućne adrese sa 1 nalogom.

- Svi redovi sa tih pet adresa, po vremenu, prvi sa ResultType "0": `grep -E ',198\.51\.100\.(29|37|41|44|52),' signin.csv | sort | awk -F, '$5=="0"' | head -1` → `2026-12-09T09:42:31…,j.markovic@severnimost.example,198.51.100.37,RO,0,…`

- Provera: pre toga j.markovic ima 50126 sa iste adrese (08:57), a posle 09:42 sesije iz pregledača sa .37.

#### Mamci (i zašto su pogrešni)

- „Prvi kod koji nije 50126 sa napadačevih adresa”: 50034 za nepostojeći nalog (08:07), 50053 za zaključanog d.ristic, pa 50074 s.ilic (08:53) i 50074/500121 t.nikolic (09:11). Lozinka pogođena ≠ prijava uspela.

- „Prvi uspeh iz 198.51.100.0/24”: v.jankovic sa kućne adrese 198.51.100.120 u 06:09 (dve greške pa ulazak, jedan nalog). Ista mreža nije isti napadač. Tu su i druge kućne adrese (.138, .139, .142, .163).

- „Adresa / nalog sa najviše grešaka”: d.ristic, čiji stari telefon (203.0.113.77, ActiveSync) ceo dan šalje staru lozinku (~85 grešaka, jedan nalog, povremeno 50053).

- „Prvi uspeh iz inostranstva”: m.petrovic je ceo dan u Nemačkoj (od 05:41), a.bogdanovic proverava poštu sa telefona u roamingu u Grčkoj (07:12), k.pantic radi iz Banjaluke (od 07:58). Napadačeva RO adresa nije prvi strani uspeh.

- „Aplikacija napadačevog alata” (Azure Active Directory PowerShell): koriste je i administratori n.zec i m.ilincic iz kancelarije, od 07:58.

- „Legacy auth / IMAP”: skener `skener.kancelarija` svakog sata šalje poštu (Authenticated SMTP, BAV2ROPC); IMAP uspeh s.ilic u 10:47 je napadačev, ali KASNIJI.

- „Spray adresa sa najviše naloga (.52) / poslednji uspeh napadača”: j.markovic sa .52 u 11:26, kasnije.

- „Prvi uspeh j.markovic”: pravi j.markovic radi iz kancelarije i sa telefona od jutra.

Odgovor: `j.markovic,198.51.100.37,09:42` (normalize `fold_list`: velika/mala slova, tačke, dvotačke i razmaci se ne gledaju). Prihvataju se još dva oblika: sa domenom (`j.markovic@severnimost.example,…`) i sa satom bez nule (`…,9:42`).

#### Pouka

Password spraying se vidi po adresi (mnogo naloga, malo pokušaja po nalogu), ne po nalogu. „Lozinka tačna, ali MFA” (50074) znači da je lozinka procurela: promeni je odmah, i blokiraj legacy auth koji MFA zaobilazi.

**Odgovor:** `j.markovic,198.51.100.37,09:42`

---

## BN4G · Lateralni korak
**200 poena** · DFIR · težina: srednje · ATT&CK: T1021.002, T1569.002, T1078.002

**Zadatak.** U firmi „Severni Most d.o.o.” (fiktivna) napadač je 10. 12. 2026. sa jedne radne stanice, tuđim nalogom, prešao na jedan server i tamo pokrenuo svoj program. Preuzmi dva fajla ispod:

**Fajlovi:** `dhcp.csv` (11 KB), `security.csv` (705 KB)

### Rešenje

- Odredište: novi servisi i šta pokreću. `awk -F, '$3==7045' security.csv | cut -d, -f1,2,10,11` → PSEXESVC na svim serverima u 02:00 (zakrpe), SKAgentUpd (bekap agent, Program Files), edgeupdate na WS-140, i jedan jedini iz `C:\Windows\Temp`: SRV-FS02, 13:21:24, `RxUpZbnq`.

- Ko se prijavio pre toga (KQL stil):
```
SecurityEvent | where Computer == "SRV-FS02" and EventID in (4624, 4672)
 | where TimeGenerated between (datetime(2026-12-10 13:00) .. datetime(2026-12-10 13:22))
```
 Shell: `grep SRV-FS02 security.csv | awk -F, '$1>"2026-12-10T13:00" && $1<"2026-12-10T13:22"' | grep -E ',(4624|4672),'` → 13:21:07 4624 tip 3 `svc_backup` sa **10.40.2.57**, odmah 4672. Ostalo su obični korisnici bez 4672.

- Adresa → računar, za TRENUTAK 13:21:07: `grep '^10.40.2.57,' dhcp.csv`
```
10.40.2.57,WS-147…,2026-12-09T07:30:12Z,2026-12-09T15:58:40Z
 10.40.2.57,WS-109…,2026-12-10T07:41:05Z,2026-12-10T11:52:19Z
 10.40.2.57,WS-122…,2026-12-10T12:06:41Z,2026-12-10T16:48:03Z <- 13:21 je ovde
 10.40.2.57,WS-131…,2026-12-10T17:20:55Z,2026-12-10T21:05:30Z
 10.40.2.57,WS-140…,2026-12-11T07:12:09Z,2026-12-11T15:30:44Z
```
 Isto pokazuju i prijave računarskih naloga na DC-ovima (`WS-109$` iz te adrese ujutru, `WS-122$` posle 12:06).

- Potvrda na izvoru: `awk -F, '$2=="WS-122" && $3==4648' security.csv` → 13:21:06 a.vasic → `svc_backup` → TargetServerName SRV-FS02 (i 13:16:43 ka SRV-FS01, proba).

#### Mamci (i zašto su pogrešni)

- DHCP bez vremena: prvi red za 10.40.2.57 je WS-147 (9. 12.), prvi tog dana WS-109 (do 11:52), poslednji tog dana WS-131 (uveče), poslednji uopšte WS-140 (11. 12.).

- WorkstationName je `-` (Kerberos). Samo retke NTLM prijave na fajl servere imaju ime.

- m.lazic sa JMP-01 u 02:00–02:45 instalira PSEXESVC na svakom serveru (4648 PsExec64, 4624 tip 3, 4672, 7045, DismHost iz `C:\Windows\Temp\{GUID}\`): redovne zakrpe, sa servera, ne sa radne stanice.

- BCK-01 u 01:00–01:30 svc_backup-om (tip 3 + 4672) skuplja bekap sa svih servera, a na SRV-SQL01 ažurira agent (7045 SKAgentUpd, Program Files). „Najčešći izvor svc_backup prijava” je BCK-01.

- s.lukic (WS-104, administrator bekapa) u 09:14 i 14:37 koristi svc_backup iz konzole ka BCK-01. To je „prvi/poslednji 4648 sa svc_backup na radnoj stanici”, ali tu nema servisa.

- 13:16 proba na SRV-FS01 (i Kerberos prijava na DC-02): ista adresa i nalog, ali tamo napadač ništa nije pokrenuo. Odredište je SRV-FS02.

- Nalog je `svc_backup` (njime se prijavio na server), a ne a.vasic (čija je sesija na WS-122).

Odgovor: `WS-122,SRV-FS02,svc_backup` (normalize `names`: velika/mala slova, domen ispred `\` i DNS sufiks se ne gledaju, pa prolazi i `WS-122.severnimost.example, SRV-FS02, SEVERNIMOST\svc_backup`).

Sada u fajlovima nema flaga, a izvor se dobija samo korelacijom adrese i vremena.

#### Pouka

IP adresa nije računar: DHCP adrese se dele, pa se ime traži za tačan trenutak (zakupi, prijave računarskih naloga). Servisni nalog sa radne stanice i servis iz Temp foldera su jak trag za PsExec-stil lateralnog kretanja.

**Odgovor:** `WS-122,SRV-FS02,svc_backup`

---

## BN4H · Opstala zakazana
**200 poena** · DFIR · težina: srednje · ATT&CK: T1053.005, T1036.004

**Zadatak.** U firmi „Severni Most d.o.o.” (fiktivna) napadač je prošle nedelje radio na jednoj radnoj stanici preko naloga jednog zaposlenog. Otišao je, ali je ostavio zakazani zadatak (Task Scheduler) koji ga vraća u sistem (persistence). Preuzmi dva fajla ispod:

**Fajlovi:** `dogadjaji.csv` (854 KB), `zadaci.csv` (241 KB)

### Rešenje

- Stacking po imenu zadatka, posle normalizacije SID-a / GUID-a na kraju imena: `cut -d, -f1,2 zadaci.csv | sed -E 's/-S-1-5-21-[0-9-]+$//; s/\{[0-9A-F-]+\}$//' | sort -u | cut -d, -f2 | sort | uniq -c | sort -n | head -15` → Na 1–2 hosta: `\Skenko\SkenkoUpload` (WS-108, Disabled, poslednje pokretanje 2025), `MNO Metadata Parser` (WS-111, LTE laptop), `Work Folders Logon Synchronization` i `\SeverniMost\Kalibracija plotera` (WS-130), `\Microsoft\VisualStudio\Updates\BackgroundDownload` (WS-119, WS-133), `\SeverniMost\KnjigaPro-Izvoz` (WS-124) i `\Microsoft\Windows\WindowsUpdate\UpdateHealthSvc` (WS-115).

- Šta pokreću: svi osim jednog idu iz `%windir%`, `%SystemRoot%`, Program Files ili su COM handler. Samo UpdateHealthSvc ide iz `C:\Users\Public\Libraries\`, a ugrađeni zadatak u `\Microsoft\Windows\` nikad ne pokreće program iz korisničkog foldera niti radi kao običan korisnik.

- Ko i kada ga je napravio: `grep ',4698,' dogadjaji.csv | grep 'WS-115'` → `2026-12-11T03:14:22Z,WS-115,4698,n.ilic,TaskName=\Microsoft\Windows\WindowsUpdate\UpdateHealthSvc`. Ugrađene zadatke pravi SYSTEM (npr. posle zakrpa 9. 12. 02:08–03:50), IT zadatke it.admin, a ovaj je napravila korisnica u 3 ujutru. Pre toga: `grep WS-115 dogadjaji.csv | awk -F, '$1>"2026-12-11T03" && $1<"2026-12-11T04"'` → powershell iz wscript-a (a wscript od 10. 12. iz Outlook-a).

- Odgovor: `WS-115,\Microsoft\Windows\WindowsUpdate\UpdateHealthSvc`.

Postupak: stacking sa normalizacijom → retki, aktivni, program u folderu u koji korisnik može da piše → 4698 napravio običan korisnik (ne SYSTEM, ne admin) → tačno jedan.

#### Mamci (i zašto su pogrešni)

- Author „Microsoft Corporation” ima ~50 ugrađenih zadataka na svakom hostu. Defender zadaci rade iz `C:\ProgramData\Microsoft\Windows Defender\Platform\…` (ProgramData, ali zaštićen folder, svuda).

- OneDrive zadaci (`\OneDrive Standalone Update Task-S-1-5-21-…`, `\OneDrive Reporting Task-…`): Microsoft, pokreću program iz `C:\Users\<korisnik>\AppData\…`, rade kao korisnik i ime im je jedinstveno (SID). Postoje za svakog korisnika. 10. 12. ih je OneDrive ponovo registrovao (4698 od korisnika), a m.kostic (WS-126) to je uradila u 23:47, o.zoric (WS-110) 13. 12. u 01:22: „noćni 4698 od korisnika” nije napad.

- Edge zadaci imaju GUID u imenu (jedinstveno po računaru), program u Program Files.

- SastanakPlus (10 zadataka) i Brzopis (8) su updateri po korisniku u AppData: korisnički folder, ali dobavljač je naveden i postoje na mnogo hostova.

- `\SeverniMost\IT-Inventar`: `powershell -WindowStyle Hidden -ExecutionPolicy Bypass` na svih 20 hostova (IT). Uz to, logon skripta svakog jutra pokreće powershell iz wscript-a na svakom hostu.

- `\SeverniMost\SkenerSinhronizacija`: IT ga je 9. 12. postavio na 5 hostova, program je u `C:\Users\Public\` (prvi pogodak za `grep Users\\Public`).

- `\Skenko\SkenkoUpload` na WS-108: isključen, stari, pokazuje na program koga više nema.

- Retki legitimni zadaci (MNO, Work Folders, VS, KnjigaPro, Kalibracija plotera): prvi i poslednji „zadatak napravljen ove nedelje na samo jednom hostu” su KnjigaPro (8. 12., it.admin) i Kalibracija plotera (14. 12.).

Odgovor: `WS-115,\Microsoft\Windows\WindowsUpdate\UpdateHealthSvc` (normalize `fold_list`: velika/mala slova, razmaci i kose crte se ne gledaju, pa prolazi i `ws-115, Microsoft\Windows\WindowsUpdate\UpdateHealthSvc`; Prihvata se i host kao FQDN iz zadaci.csv; samo `UpdateHealthSvc` bez putanje ne prolazi, opis traži pun naziv).

#### Pouka

Author i ime zadatka bira onaj ko ga pravi. Pravi tragovi su: koliko je zadatak rasprostranjen (stacking), odakle pokreće program i ko ga je napravio i kada (4698). Ugrađeni Windows zadaci ne rade iz korisničkih foldera i ne pravi ih korisnik u 3 ujutru.

**Odgovor:** `WS-115,\Microsoft\Windows\WindowsUpdate\UpdateHealthSvc`

---

## BN4I · Ko je obrisao trag
**200 poena** · DFIR · težina: srednje · ATT&CK: T1070.001, T1505.003, T1078.002

**Zadatak.** Dobio si SIEM izvoz Windows događaja sa 30 hostova firme „Severni Most d.o.o.” (fiktivna) za 9. i 10. 12. 2026: `dogadjaji.csv`. SIEM je događaje primao odmah, pa su tu i oni koji su posle obrisani sa hostova. Sva vremena su UTC. Preuzmi ga ispod.

**Fajlovi:** `dogadjaji.csv` (1.4 MB)

### Rešenje

- Sva brisanja: `awk -F, '$3==1102' dogadjaji.csv | cut -d, -f1,2,5` → 31 red, svi od svc_logarhiva. Van 02:00 ima šest: 09:15 SRV-LOG01, 14:10–14:14 DC-01/DC-02 (oba dana), 14:37 SRV-APP03. Vreme i nalog ne odlučuju.

- Za svako brisanje: lanac procesa na tom hostu neposredno pre 1102. Svaki `wevtutil cl` ima roditelja cmd.exe, pa gledamo ko je pokrenuo cmd.exe pod nalogom svc_logarhiva (KQL stil):
```
SecurityEvent | where EventID == 4688 and SubjectUserName == "svc_logarhiva" and NewProcessName endswith @"\cmd.exe"
 | where ParentProcessName !endswith @"\svchost.exe" | project TimeGenerated, Computer, ParentProcessName, CommandLine
```
 Shell: `awk -F, '$3==4688 && $7 ~ /cmd.exe$/ && $5=="svc_logarhiva" {print $1,$2,$6}' dogadjaji.csv | grep -v svchost` → četiri reda na SRV-APP03 sa roditeljem w3wp.exe (14:20, 14:22, 14:28, 14:37). Zatim ceo prozor: `grep SRV-APP03 dogadjaji.csv | awk -F, '$1>"2026-12-09T14:15" && $1<"2026-12-09T14:40"'` → `wevtutil cl Security` ima roditelja cmd.exe (kao svuda), ali taj cmd.exe (14:37:02) ima ParentImage `C:\Windows\System32\inetsrv\w3wp.exe`, nema događaja 200 za arhiviranje i nema `epl` pre brisanja. Kod svih ostalih 30 brisanja cmd.exe pokreće `svchost.exe` uz 200 za `\SeverniMost\Arhiviranje Security loga`.

- Vreme je vreme 1102: 14:37 (prijava pre toga je u 14:36, prva prijava sa te adrese u 14:19).

Postupak: za svaki 1102 naći poslednji `wevtutil … cl Security` pre njega na istom hostu, pa poslednji cmd.exe istog naloga pre toga, i proveriti njegov ParentImage (svchost/taskhostw = Task Scheduler).

#### Mamci (i zašto su pogrešni)

- Prvi / poslednji 1102: noćno brisanje u 02:00 / DC u 14:12 (10. 12.).

- „1102 van 02:00”: prvi je 09:15 SRV-LOG01 (ponovljen zadatak posle 203), poslednji DC-01 14:12. „Host sa najviše brisanja” je DC (4 brisanja).

- „1102 od drugog naloga”: nema, napadač koristi isti servisni nalog.

- 104 na WS-128 (Application log, helpdesk, wevtutil iz PowerShell-a): nije Security log, nije server.

- „w3wp → cmd”: intranet pravi PDF izveštaje (`pdfgen.bat`) na SRV-APP01/02/03 ceo dan kao prijavljeni korisnici. Prvi napadačev w3wp → cmd je u 14:20 (whoami), a ne brisanje.

- „svc_logarhiva prijava sa adrese koja nije server”: 14:19 i 14:36 (prijave, ne brisanje). Uobičajene svc_logarhiva tip 3 prijave su na SRV-LOG01 sa adresa servera (izvoz arhive).

- „Nema Task Scheduler događaja u blizini”: na app serverima zadatak provere aplikacije radi svakih 15 min (na SRV-APP03 u 14:30), a na DC-ovima izvoz traje 9–14 min, pa vremenski prozor ne odlučuje. Odlučuje lanac.

Odgovor: `14:37,SRV-APP03` (normalize `time_host`: redosled vremena i hosta, sekunde, datum, „UTC” i domen se ne gledaju, pa prolazi i `SRV-APP03 2026-12-09 14:37:03Z`).

#### Pouka

1102 nije dokaz napada: logove legitimno brišu i zakazani poslovi. Pitanje je ko ga je pokrenuo: proces-roditelj (i roditelj roditelja) razlikuje Task Scheduler od web aplikacije koja izvršava komande (webshell). Logove šalji u SIEM odmah, da brisanje na hostu ne izbriše i dokaz.

**Odgovor:** `14:37,SRV-APP03`

---

## BN4J · Spori beacon
**300 poena** · DFIR · težina: teško · ATT&CK: T1071.001

**Zadatak.** EDR na radnim stanicama firme „Severni Most d.o.o.” (fiktivna) ništa nije uhvatio, ali je CERT javio da se neko iz naše mreže redovno javlja nepoznatom komandnom serveru (C2). Dobio si 24 sata loga web proksija (`proxy.log`, od 15. 12. 2026. u 06:00 do 16. 12. u 06:00 UTC, oko 60 internih hostova). Proksi radi TLS inspekciju, pa vidiš ceo URL. Polja su razdvojena razmakom: `ts client_ip method url status bytes "user_agent"` (vreme je UTC, `bytes` je veličina odgovora).

**Fajlovi:** `proxy.log` (5.9 MB)

### Rešenje

- Prevalencija: koliko različitih hostova posećuje svaki domen. Domeni sa jednim hostom i bar 20 zahteva:
```
grep -v '^#' proxy.log | awk '{split($4,u,"/"); d=u[3]; n[d" "$2]++; if(!seen[d" "$2]++) h[d]++}
 END{for(k in n){split(k,a," "); if(h[a[1]]==1 && n[k]>=20) print n[k], k}}' | sort -rn
```
 Dobija se 5 kandidata: `ci.gradnja-kod.example` (238), `cdn-igraonica.example` (150), `igraonica-online.example` (119), `assets-cdn-static.example` (80), `feed.radio-amateri-ns.example` (39).

- Ritam i noć za svakog kandidata (Python):
```python
import statistics, collections, datetime as d
hits, hosts = collections.defaultdict(list), collections.defaultdict(set)
for l in open("proxy.log"):
    if l[0] == "#": continue
    ts, ip, m, url, *_ = l.split(" ", 6); dom = url.split("/")[2]
    hits[ip, dom].append(d.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")); hosts[dom].add(ip)
for (ip, dom), ts in hits.items():
    if len(hosts[dom]) > 1 or len(ts) < 20: continue
    ts.sort(); g = [(b - a).total_seconds() for a, b in zip(ts, ts[1:])]; med = statistics.median(g)
    reg = sum(.7*med <= x <= 1.3*med for x in g) / len(g); noc = sum(t.hour >= 20 or t.hour < 5 for t in ts)
    print(ip, dom, len(ts), med, f"{reg:.0%}", noc, ts[0])
```

| par | zahteva | medijana | u ±30 % | noću | zaključak |
|---|---|---|---|---|---|
| 10.40.3.186 → ci.gradnja-kod.example | 238 | 120 s | 100 % | 0 | savršen ritam, ali samo danju (CI dashboard) |
| 10.40.2.141 → cdn-igraonica.example / igraonica-online.example | 150 / 119 | 13 / 17 s | ~23 % | 147 / 111 | noću, ali bez ritma (igra) |
| 10.40.3.48 → feed.radio-amateri-ns.example | 39 | ~1850 s | 26 % | 18 | noću, ali promenljiv interval (RSS čitač) |
| **10.40.3.88 → assets-cdn-static.example** | **80** | **885 s** | **100 %** | **36** | **sva tri uslova** |

- Prvi zahtev tog para: `2026-12-15T10:21:37Z` → **10:21**.

Odgovor: `10.40.3.88,assets-cdn-static.example,10:21` (normalize `fold_list`: velika slova, razmaci i interpunkcija se ne gledaju; delovi se porede redom).

#### Mamci (i zašto nisu beacon)

- Periodični i česti (prevalencija > 1): ažuriranja `update.softver-centar.example` tačno na 3600 s sa svih 61 hosta, antivirus `defs.zastita-av.example` 1800 ±60 s sa svih, chat heartbeat `chat.brzaporuka.example` na 30 s (12 stanica, samo dok je korisnik za stolom; 10 050 redova), backup agent `api.arhiva-cloud.example` TAČNO na 900 s sa 6 servera cele noći (ko traži „15 minuta” nađe njega). „Najpravilniji par u logu” je backup.

- Periodični i noću, ali čest domen: radio stream `stream.radio-talas.example` (15 s segmenti, 5 slušalaca; 10.40.1.38 ga ostavi da svira do 23:10, pa je to stanica sa najviše noćnih zahteva) i tab sa vestima `vesti-danas.example/uzivo` koji se sam osvežava na 300 s celu noć (domen posećuje skoro cela firma).

- Periodični i redak, ali samo danju: kiosk widget (3 kioska, 600 s, 07:00–15:00) i CI dashboard jednog programera (`ci.gradnja-kod.example`, tačno 120 s, 07:40–15:35, jedini host). CI je i „redak domen sa najviše zahteva” i „najpravilniji redak par”: pada samo na uslovu noći.

- Redak i noću, ali bez ritma: prekovremeni radnik 10.40.2.141 igra browser igru 19:40–22:30 (igra i njen CDN `cdn-igraonica.example`, koji ima i „cdn” u imenu i više zahteva od C2), RSS čitač sa promenljivim intervalom (5–90 min) na 10.40.3.48 ceo dan i noć (redak domen sa najdužim rasponom, retki user agent).

- Redak, bez ritma: jedan korisnik dvaput čita blog o mikrokontrolerima; dugi rep od 45 hobi sajtova danju; 18 legitimnih preuzimanja `.exe/.msi/.zip` (grep na instalacije ne vodi nigde).

- Vreme: prvi zahtev zaražene stanice u logu je 06:01 (antivirus, stanica je uključena od ranije), a ne 10:21; ko vreme pretvori u lokalno dobije 11:21. Traži se UTC.

#### Pouka

Beacon se ne traži po sadržaju nego po ponašanju: prevalencija (koliko hostova priča sa domenom), ritam (razmaci i jitter, ne samo savršena pravilnost) i vreme (aktivnost kad korisnik nije tu). Svaki uslov sam za sebe daje mnogo lažnih pozitiva; tek zajedno izdvajaju jedan par.

**Odgovor:** `10.40.3.88,assets-cdn-static.example,10:21`

---

## BN4K · Lanac incidenta
**300 poena** · DFIR · težina: teško · ATT&CK: T1566.002, T1078, T1133

**Zadatak.** U utorak 15. 12. 2026. ujutru je više zaposlenih u firmi „Severni Most d.o.o.” (fiktivna) dobilo mejl koji se lažno predstavljao kao naša IT podrška i vodio na lažnu stranicu za prijavu. Uprava pita: da li je neko predao lozinku i da li je napadač iskoristio taj nalog? VPN firme traži samo korisničko ime i lozinku, bez drugog faktora.

**Fajlovi:** `mail_gateway.log` (296 KB), `proxy.csv` (2.0 MB), `vpn.log` (195 KB)

### Rešenje

- Mejl: pošiljaoci koji liče na IT podršku.
```
grep -o 'from=<it-podrska@[^>]*>' mail_gateway.log | sort | uniq -c
 # 118 from=<it-podrska@severnimost.example> (pravi podsetnik, 08:40, dir=int)
 # 14 from=<it-podrska@severnlmost.example> (dir=in, 08:47 CET, link sso.severnlmost.example)
```
 08:47 CET → **07:47 UTC** (zimi UTC+1).

- Proksi: zahtevi ka lažnom hostu. `awk -F, '$5 ~ /severnlmost/ && $5 !~ /portal/ {print $1, $3, $4, $6, $5}' proxy.csv` n.popovic (07:48, otvara 3 puta), **t.savic GET 07:51:09, POST 07:52:33 (302)**, m.ilic (07:56), s.djordjevic (08:03): jedini POST je t.savic.

- VPN: prijave za t.savic, epoch u UTC. `grep 'user=t.savic ' vpn.log | while read e r; do echo "$(date -u -d @$e '+%F %T') $r"; done` Kućna adresa 203.0.113.57 (8., 10., 14. 12. i 15. 12. u 06:10, pre phishinga). Posle POST-a: `1797323486` = 2026-12-15 08:31:26 UTC, `src=198.51.100.144`, nikad ranije viđena → napadač.

Odgovor: `t.savic,198.51.100.144,08:31` (normalize `fold_list`).

#### Mamci (i zašto nisu odgovor)

- Pravi podsetnik IT podrške ide 7 minuta ranije sa istim lokalnim delom adrese (`it-podrska@`), sa linkom na pravi `sso.severnimost.example`; ko grepuje „it-podrska” ili „sso” vidi oba.

- Karantinisana kampanja `posta-isporuka.example` (26 primalaca, action=quarantined) i 45 spam poruka (quarantined/rejected): nikad nisu isporučene.

- Klikovi bez lozinke: n.popovic klikne prvi i tri puta osvežava (najviše zahteva ka lažnom hostu), m.ilic i s.djordjevic samo otvore stranicu.

- U istom minutu kada t.savic šalje lozinku (07:52), r.lazarevic radi POST na PRAVI `sso.severnimost.example` (stiže u kancelariju); „prvi POST posle mejla” i „prvi POST na sso.*” su drugi korisnici koji se jutros prijavljuju. Tri bezazlena sajta kategorije „Newly Registered Domain”, na dva se šalju forme (prvi POST u 07:31, pre phishinga).

- Bez pretvaranja vremena: ko 08:47 iz mejla čita kao UTC, nađe j.ristic (primalac, nije kliknula) sa njene uobičajene kućne adrese u 08:46:52Z, najbližu VPN prijavu tom vremenu; a klikova „posle mejla” onda nema. Ko epoch pretvori u lokalno vreme, dobije 09:31.

- Pogrešna prijava pravog naloga: 06:10 je t.savic od kuće (poznata IP), 08:29 je neuspeh za „tsavic”, 11:40 je napadačev drugi ulazak.

- Nova IP, ali nema predate lozinke: k.vasic (primalac, nije kliknula) prvi put sa hotelske adrese 203.0.113.201 (geo AT) u 08:05:19Z, na službenom putu; p.markovic sa novog kućnog provajdera u 06:33.

- d.pesic se svaki dan javlja iz inostranstva sa 192.0.2.88 (geo DE): poznat putnik. Napadač je geo RS, pa „prijava iz inostranstva” ne vodi do njega. v.nikolic tri puta promaši lozinku pa uđe sa svoje adrese.

- „Na dva mesta u isto vreme”: pored žrtve, četiri korisnika na VPN-u imaju kancelarijski PC koji je ostao prijavljen (Outlook šalje `POST /EWS/Exchange.asmx` na 5 min sa radne stanice).

#### Pouka

Incident se rekonstruiše povezivanjem izvora: mejl (ko je dobio i koji je link), proksi (ko je kliknuo, a ko je POSLAO podatke) i autentikacija (nova adresa posle krađe lozinke). Pre povezivanja sve vreme svedi na UTC.

VPN bez drugog faktora (MFA) pada od jedne upisane lozinke.

**Odgovor:** `t.savic,198.51.100.144,08:31`

---

## BN4L · Dva dokaza, jedan napadač
**300 poena** · DFIR · težina: teško · ATT&CK: T1560.001, T1048.002, T1036.005, T1027, T1047

**Zadatak.** U firmi Severni Most d.o.o. (fiktivna) EDR je 16. decembra podigao nekoliko alarma o arhiviranju i o PowerShell vezama ka internetu. Većina toga je svakodnevni posao (bekap, programeri, IT), ali uprava sumnja da su poverljivi dokumenti iznešeni napolje. Dobio si Sysmon izvoz sa 15 računara (`sysmon.csv`: događaji 1 = pokrenut proces, 3 = mrežna veza, 11 = napravljen fajl; vreme je UTC) i izvoz EDR alarma (`edr_alerts.json`). Preuzmi oba fajla ispod.

**Fajlovi:** `edr_alerts.json` (11 KB), `sysmon.csv` (1.6 MB)

### Rešenje

korak po korak

- Spoljne veze (događaj 3, DestinationIp nije 10.x): ima ih hiljade (pregledač, sastanci, oblak, kancelarijski paket), pa se ne gleda adresa nego proces. PowerShell ka internetu ide na dva mesta: WS-122 (IT, 09:47) i WS-131 (14:06), oba PID 6120. `awk -F, '$3==3 && $6 ~ /powershell/ && $11 !~ /^10\./' sysmon.csv # (CSV ima navodnike: bolje python/csv)`

- Za svaku vezu nađi događaj 1 sa istim računarom i PID-om, poslednji pre veze, i dekodiraj komandu: `echo '<base64>' | base64 -d | iconv -f UTF-16LE -t UTF-8`
  - WS-122: `Install-Module … ; Save-Module …` – preuzimanje modula, ništa se ne šalje.
  - WS-131: `$f='C:\ProgramData\Intel\ShaderCache\0c41d7e2.bin'; Invoke-WebRequest … -Method Put -InFile $f`.

- Događaj 11 sa tačno tom putanjom na WS-131 pre 14:06 → ProcessId **5844**, Image `C:\ProgramData\Intel\igfxsvc.exe` (13:58:45). Događaj 1 za 5844 na WS-131 u 13:58:42 pokazuje 7-Zip parametre (`a -p… -mhe=on`) i izvor `\\SRV-FS02\Finansije\2026\*`, roditelj cmd.exe ← WmiPrvSE.exe.

- IP iz događaja 3 tog PowerShell procesa: **203.0.113.140**.

#### Mamci (i zašto nisu odgovor)

- **WS-108, m.ristic:** pravi `7z.exe` sa lozinkom (`release-1.4.7z`), i to PID 5844, pa `curl -T` (PID 6120) šalje arhivu, ali na INTERNI `artifacts.severnimost.example` (10.40.0.60). `grep 7z` i otvoren alarm „Kreirana arhiva zaštićena lozinkom” vode ovamo.

- **WS-122, IT:** kodiran PowerShell (PID 6120) ka spoljnoj adresi 198.51.100.53, alarm „visoko/novo”, ali samo preuzima modul.

- **Bekap agent (serveri):** pravi .zip u D:\BackupStage i šalje ga, ali na interni bekap server.

- **WS-131 ujutru:** k.vasic sama pakuje `Izvestaj_Q4.zip` (Compress-Archive) i šalje ga internom poštom.

- **WS-140:** pregledač je i preuzeo .zip i pričao sa internetom: to je preuzimanje, ne slanje.

- **WS-117:** fotografije spakovane na USB (E:), bez mreže.

- **PID-ovi:** 5844 je na WS-131 i notepad (09:02) i Chrome renderer (15:41, sa spoljnom vezom), a postoji i na WS-108, WS-112 i SRV-APP03; 6120 i na WS-108, WS-122, WS-144. Ko poveže PID bez računara i vremena, dobija pogrešan proces.

- **`C:\ProgramData\Intel`:** pravi Intel-ov igfxEM.exe na svakom računaru piše tamo .bin i .log fajlove; „prvi fajl u tom folderu” nije napadačev.

- **Skriveni PowerShell:** logon skripta svakog jutra radi `-WindowStyle Hidden`; agent za upravljanje radi kodirane komande kao SYSTEM (interni inventar).

- Napadačev arhivator nema alarm (preimenovan je), a alarm o PowerShell-u na WS-131 ne daje ni PID ni fajl.

#### Pouka

Dokaz o iznošenju podataka retko stoji u jednom redu: arhivu pravi jedan proces, šalje drugi. Veza je fajl (putanja iz komande ↔ događaj 11), a PID ima smisla samo zajedno sa računarom i vremenom.

**Odgovor:** `WS-131,5844,203.0.113.140`

---

## BN4M · Noćni odliv
**300 poena** · DFIR · težina: teško · ATT&CK: T1041, T1029

**Zadatak.** Firma „Severni Most d.o.o.” (fiktivna) sumnja da neko noću iznosi podatke. Dobio si 24 sata Zeek logova sa internog senzora za 15. 12. 2026. (00:00–24:00 UTC): `conn.log` (sve konekcije) i `dns.log` (DNS upiti i odgovori). Oba su pravi Zeek TSV: nazivi kolona su u redu `#fields`, `ts` je Unix epoch (UTC), a `-` znači da vrednost ne postoji. Interna mreža je 10.40.0.0/16.

**Fajlovi:** `conn.log` (3.9 MB), `dns.log` (1.6 MB)

### Rešenje

- Konekcije interno → spolja, prevalencija spoljne adrese i četiri uslova (Python):
```python
import statistics, collections
F = None; P = collections.defaultdict(list); H = collections.defaultdict(set)
for l in open("conn.log"):
    l = l.rstrip("\n")
    if l.startswith("#fields"): F = l.split("\t")[1:]
    if l.startswith("#"): continue
    c = dict(zip(F, l.split("\t"))); o, r = c["id.orig_h"], c["id.resp_h"]
    if o.startswith("10.") and not r.startswith("10."): P[o, r].append(c); H[r].add(o)
for (o, r), cs in P.items():
    if len(H[r]) > 1 or len(cs) <= 5: continue
    ts = sorted(float(c["ts"]) for c in cs); g = [b - a for a, b in zip(ts, ts[1:])]; m = statistics.median(g)
    est = [c for c in cs if c["orig_bytes"] != "-"]
    print(o, r, len(cs), "noc" if all(t % 86400 < 18000 for t in ts) else "-",
        "ritam" if all(.7*m <= x <= 1.3*m for x in g) else "-",
        "upload" if all(int(c["orig_bytes"]) > int(c["resp_bytes"]) for c in est) else "-",
        sum(int(c["orig_bytes"]) for c in est))
```

| par (jedan host) | konekcija | samo noću | ritam | upload | zaključak |
|---|---|---|---|---|---|
| 10.40.0.53 → 198.51.100.53 | 1793 | ne | ne | ne | DNS forwarder |
| 10.40.0.10 → 192.0.2.123 | 84 | ne | da | ne | NTP (DC) |
| 10.40.6.15 → 192.0.2.140:8883 | 144 | ne | da | da | BMS (nadzor zgrade) šalje senzore ceo dan |
| 10.40.5.31 → 203.0.113.95 | 16 | da | da | **ne** | noćni build preuzima pakete (62 MB dole) |
| 10.40.1.149 → 198.51.100.77 | 9 | da | **ne** | da | album na lični oblak (67 MB), razmaci od 9 s do 57 min |
| **10.40.5.23 → 198.51.100.201** | **13** | **da** | **da** | **da** | **odliv** |

- Zbir `orig_bytes` za taj par (awk `-` računa kao 0):
```
grep -v '^#' conn.log | awk -F'\t' '$3=="10.40.5.23" && $5=="198.51.100.201" {n++; s+=$10} END{print n, s}'
 # 13 594829
```

- Potvrda u `dns.log`: 13 upita sa 10.40.5.23 za nasumične poddomene `cdn-telemetrija.example`, svi → 198.51.100.201.

Odgovor: `10.40.5.23,198.51.100.201,594829` (normalize `fold_list`; broj bez razmaka i tačaka).

#### Mamci (i zašto nisu odliv)

- Backup 10.40.0.40 → offsite 203.0.113.30: 7,3 GB noću u tri konekcije (najveći pojedinačni i ukupni noćni upload, „host koji je noću poslao najviše”), ali ima i katalog u 13:00 i samo 4 konekcije.

- Noćni sync agent na 6 stanica → 192.0.2.60 na 20 min, 00:00–04:00, upload: periodičan, noću, upload, ali adresu deli 6 hostova (10.40.2.172 pošalje 1,48 MB, više od odliva).

- BMS računar 10.40.6.15: jedan host, ritam 600 s, upload, ali ceo dan (pada samo na „samo noću”).

- Noćni build 10.40.5.31 → mirror 203.0.113.95 na 15 min od 00:02: jedan host, samo noću, ritam, i više konekcija od odliva, ali preuzima (pada samo na uslovu upload).

- Lični oblak 10.40.1.149 → 198.51.100.77: jedan host, samo noću, upload, 9 konekcija, najveći noćni upload jednog hosta (67 MB), ali bez ritma (pada samo na uslovu ritma).

- Štampač 10.40.7.20 jednom u 03:05 (1 konekcija), ažuriranja (76 hostova, preuzimanje), NTP, DNS forwarder (par sa najviše konekcija).

- DNS: telemetrija kancelarijskog paketa sa svih 76 klijenata svakog sata, sa 16-znakovnim nasumičnim poddomenima `*.telemetrija.kancelarija-soft.example` (najveća entropija imena; `grep telemetrija` daje 1828 redova, od toga samo 26 za napadača), i programer 10.40.5.17 koji danju pravi 30 nasumičnih `pr-*.preview.razvoj-app.example` (domen sa najviše nasumičnih poddomena od jednog klijenta).

- Pogrešan zbir na pravom paru: `orig_ip_bytes` 619 113 (sa zaglavljima), `resp_bytes` 6535, oba smera 601 364, sav noćni saobraćaj tog hosta ka spolja 609 363, „prosek × broj konekcija” (S0 kao pun) 644 398.

Svaki od četiri uslova je potreban: za svaki postoji mamac koji ispunjava ostala tri.

#### Pouka

Eksfiltracija ne mora biti velika ni brza. Lov ide preko ponašanja: retka spoljna adresa (prevalencija), vreme (samo noću), ritam (beacon) i smer (više gore nego dole). Svaki znak sam daje lažne pozitive (backup, sync, build, BMS, lični oblak); tek zajedno izdvajaju jedan tok. U Zeek-u pazi na kolone: `orig_bytes` je payload, `orig_ip_bytes` uključuje zaglavlja, a `-` znači da vrednost ne postoji.

**Odgovor:** `10.40.5.23,198.51.100.201,594829`

---

## BN4A · Otkucaji u logu
**200 poena** · Lov na pretnje · težina: srednje · ATT&CK: T1071.001

**Zadatak.** Dobijaš proksi log mreže za jedno jutro: vreme, interna IP adresa, metod i URL. Negde u gomili surfovanja i zauzetih legitimnih servisa jedan zaraženi uređaj „kuca” ka komandnom serveru (C2) u skoro pravilnom ritmu — na svakih ~60 sekundi, sa malim odstupanjem (jitter). To je beaconing (T1071.001).

**Fajlovi:** `proksi.log` (343 KB)

### Rešenje

Lov na beaconing (T1071.001). Grupiši proksi log po (interna IP, domen) i gledaj razmake između zahteva. Ni obim ni dužina ne pomažu: legitimni servisi (pošta, čet, analitika, video, ažuriranja) imaju parove sa više zahteva od beacona, mnogo dužih URL-ova, a analitički pikseli nose parametar `d=` istog oblika kao iznošenje. Razlika je samo ritam: zaraženi uređaj se javlja domenu `cdn-metrics.co` 46 puta na svakih ~60 s (mali jitter, odstupanje razmaka ~0,1), a legitimni servisi u nepravilnim razmacima (~1).

Kad nađeš C2: zahtevi su `/px.gif?id=<6 heks>`, a jedan ima i `&d=<base64>` — to je iznošenje.

Dekodiraj `d` (url-safe base64) → vrednost; flag je WSK{vrednost} (prihvata se i sama vrednost).

Uči da se C2 ne poznaje po jednom zahtevu, obimu ili dužini nego po ritmu (periodičnost + jitter), i da detekcija gleda obrazac, ne pojedinačnu liniju. Uređaj i vrednost su slučajni po kampu.

**Flag:** `WSK{cc26ad1ae6bf2ed2}`
