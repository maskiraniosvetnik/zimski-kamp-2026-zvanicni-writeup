# Dan 4 — OSINT

**HUB201 Winter Cyber Camp · 14–18. decembar 2026 · Beograd**  
Osnovni trek · zvanični writeup

Izazovi iz OSINT-a: prikupljanje informacija iz javnih izvora i rekonstrukcija tragova.

---

## JO1 · Izgubljeni turnir
**200 poena** · OSINT · težina: srednje

**Zadatak.** OPERATION LOST TOURNAMENT. Početni dokaz: Instagram objava (dokaz_instagram.png).

**Fajlovi:** `dokaz_instagram.png` (2.8 MB)

### Rešenje

Dokaz: `dokaz_instagram.png` (snimak Instagram objave korisnika darksniper99, „Berlin, 2022”).

- Na ogradi tribina se vidi natpis **KATOWICE**, hala sa okruglim krovom = **Spodek**.

- Obrnuta pretraga slike (Google Lens, Bing, TinEye) vodi do Wikimedia Commons: File:IEM Katowice Major 2019.jpg, opis „Hala widowiskowa Spodek w Katowicach. IEM Katowice Major 2019”, snimljeno 27.2.2019, autor **Esports Kingdom** (CC BY 2.0, Flickr).

- Vikipedija, „IEM Katowice Major 2019” (pun naziv: *Intel Extreme Masters Season XIII – Katowice Major 2019*): Poljska, Katovice, playoff u Spodeku 28.2–3.3.2019, finale **3. mart 2019**: **Astralis – ENCE 2-0** (16-11 Inferno, 16-4 Overpass).

- Zašto je objava obmanjujuća: fotografija je autentična, ali je iz Katovica 2019, ne iz Berlina 2022 (Berlin je bio domaćin PGL Major-a 2019 i BLAST-a 2023, ne ovog turnira).

Odgovori na svih 10 pitanja: Poljska · Katowice · Spodek · Intel Extreme Masters Season XIII – Katowice Major 2019 · 2019 · 3.3.2019 · Astralis · ENCE · 2-0 · Esports Kingdom.

**Odgovor:** `OSINT{Katowice_Spodek_2019_Astralis_ENCE_2-0}`

Prihvata se i bez `OSINT{}`, sa „Katovice” i „SpodekArena”; normalizacija `latin_fold` (velika/mala slova, razmaci, `_`, `-`, `:` se ne računaju, pa važi i `2:0`).

**Flag:** `OSINT{Katowice_Spodek_2019_Astralis_ENCE_2-0}`

---

## JO2 · Skriveni programer
**200 poena** · OSINT · težina: srednje

**Zadatak.** OPERATION HIDDEN DEVELOPER. Početni dokaz: https://github.com/lukaglibo899-lab/blockforge-server-tools

### Rešenje

Početni dokaz: https://github.com/lukaglibo899-lab/blockforge-server-tools (javni repo, 5 commit-ova, 1 zatvoren issue).

- Trenutni README kaže samo „Maintained by the BlockForge team”. Istorija commit-ova: prvi commit `8546139` „Initial project release” u README.md ima *Developer: **Ethan Miller**, Username: **ByteWolf27**, Location: **Dublin**, Ireland, Role: Lead developer* (uklonjeno u `2b23ac9` „Update project description”).

- Isti prvi commit, `config/settings.json`: `"developer": "ByteWolf27"`, `"internal_project_id": "BF-2048"` (uklonjeno u `afcefc0` „Simplify server configuration”).

- Mamac: `docs/contributors.md` = Oliver Reed / CodeDragon19 / Edinburgh, „Documentation contributor”, nije glavni programer.

- Issues → Closed → #1 „Old development environment”, komentari: „The BF-2048 project has been discontinued.” / „ByteWolf27 will continue development under” / „the new project name **SilverCraft**.”

Komandna linija: `git clone …; git log -p --reverse` ili `git show 8546139:README.md`; issue preko `https://api.github.com/repos/lukaglibo899-lab/blockforge-server-tools/issues/1/comments`.

**Odgovor:** `OSINT{EthanMiller_ByteWolf27_Dublin_BF-2048_SilverCraft}`

Prihvata se i bez `OSINT{}`; normalizacija `latin_fold` (važi i `BF2048`, velika/mala slova se ne računaju).

**Flag:** `OSINT{EthanMiller_ByteWolf27_Dublin_BF-2048_SilverCraft}`

---

## JO3 · Ko je GhostPlayer47
**300 poena** · OSINT · težina: teško

**Zadatak.** Administratori Minecraft zajednice EmeraldCraft primili su nekoliko prijava igrača kojima je neovlašćeno preuzet pristup nalozima. Preliminarna istraga je pokazala da su oštećeni igrači pre toga razgovarali sa korisnikom GhostPlayer47, koji im je obećavao besplatne nagrade u igri.

**Fajlovi:** `evidence_01.jpg` (124 KB)

### Rešenje

Dokaz: `evidence_01.jpg` (snimak Discord razgovora EmeraldCraft; GhostPlayer47: „Check the original image I sent you earlier. The link isn't visible in the chat.”).

- Metapodaci (`exiftool evidence_01.jpg`; Windows → Properties → Details → Tags): XPKeywords / XMP subject = `https:/ghostcraft-archive-047.pages.dev` (namerno jedna kosa crta). Ostala polja: Artist „Cezar”, XPComment „Backup location: archive … tshhsqirniopnyg@proton.me”, naslov „hiz.” (mamci / šum).

- Sajt danas: „GhostCraft više nije aktivan … uklonili smo prethodni sadržaj sajta”.

- Wayback Machine: snimak **11.12.2026. 08:54:56 UTC** (`https://web.archive.org/web/20261211085456/https://ghostcraft-archive-047.pages.dev/`) ima objavu „A little change of plans”: **D**ecided to move my old projects … / **E**verything I built … / **V**isitors who know the way … / „Same world, different entrance. Beginnings matter more than you think.” (srpski: **D**anas … / **E**ksperimenti … / **V**rata …) → prva slova = **DEV**.

- `https://dev.ghostcraft-archive-047.pages.dev/about-me.txt`: Full name **Alex Morgan**, current GhostPlayer47, previous **NightWolf21**, United Kingdom, **Manchester**, projekat Emerald SMP.

- Mamac: `https://archive.ghostcraft-archive-047.pages.dev/old-profile.txt` = Daniel Brooks / ShadowCraft22 / London, bivši administrator, nije GhostPlayer47.

**Odgovor:** `OSINT{AlexMorgan_NightWolf21_Manchester}`

Prihvata se i bez `OSINT{}` i sa „Mančester”; normalizacija `latin_fold` (velika/mala slova se ne računaju, iako originalni tekst traži tačna slova).

**Flag:** `OSINT{AlexMorgan_NightWolf21_Manchester}`
