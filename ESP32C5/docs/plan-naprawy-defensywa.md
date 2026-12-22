# Plan naprawy warstwy defensywnej JanOS (ESP32-C5)

Dokument porządkuje i upraszcza obecny zestaw komend obronnych opisany w
[komendy-defensywne-janos.md](komendy-defensywne-janos.md). Zasada przewodnia:
**jedna pasywna sesja radia, kilka cienkich detektorów-funkcji, jeden prosty
alert.** Aktywne kontrdziałania są opcjonalne i uzbrajane jawną flagą.

## 1. Cel i zasady

- Zwinąć rozrośnięte, wielowarstwowe cykle życia (`wps_guard` + `sae_guard` +
  `wifi_trust` + `deauth_detector_v2` + `wifi_shield`) w **jedną komendę
  `defense`** na wspólnej sesji radia.
- `deauth_detector` (stary) **zostaje nietknięty** — własna ścieżka odbioru.
- Detektory to **czyste funkcje nad zdekodowaną ramką** (rdzenie `*_core.c`),
  bez własnych zadań, kolejek i dzierżaw. Jeden worker, jeden callback, jeden
  drukarz alertów.
- Usunąć infrastrukturę, która nie wpływa na decyzję „czy ktoś mnie atakuje":
  korelator kampanii, AP Health, dziennik SD, warstwę „profilu" Shield,
  zdublowany stan `QUARANTINED`.
- Dodać brakujące detekcje z listy (evil twin po SSID, pixie dust, flood SAE,
  niepełny PMKID, weryfikacja pustego kanału po CSA) oraz aktywne kontry
  (auto-wabik na polującego handszejkera, zalanie formularza evil-twina).

## 2. Docelowa architektura

```mermaid
flowchart TD
    cli["defense start / status / stop"] --> session["wifi_security_runtime<br/>sesja + lease SECURITY_MONITOR"]
    session --> worker["jeden security_worker + promiscuous callback"]
    worker --> decode["wifi_security_frame (dekoder)"]
    decode --> det["detektory = czyste funkcje nad ramką"]
    det --> deauth["deauth / disassoc"]
    det --> csa["csa + weryfikacja pustego kanalu"]
    det --> twin["evil twin (fuzzy SSID)"]
    det --> sae["sae flood / dragon drain"]
    det --> wps["wps pixie / PIN brute"]
    det --> pmkid["niepelny PMKID (M1)"]
    det --> alerts["jeden drukarz [DEFENSE] ALERT/EVENT"]
    hop["menedzer hoppingu kanalow"] --> csa
    active["--active: kontrdzialania"] --> decoy["auto-wabik (kadencja deauth + PMKID)"]
    active --> flood["flood formularza evil-twina"]
```

**Zachowujemy i wykorzystujemy czyste rdzenie (to jest dobra część kodu):**
[wifi_security_runtime.c](../main/wifi_security_runtime.c) (sesja/lease/worker),
[wifi_security_frame.c](../main/wifi_security_frame.c) (dekoder),
[csa_detector_core.c](../main/csa_detector_core.c),
[wps_guard_core.c](../main/wps_guard_core.c),
[sae_guard_core.c](../main/sae_guard_core.c),
[wifi_trust_core.c](../main/wifi_trust_core.c) (diff baseline),
[deauth_target_core.c](../main/deauth_target_core.c) (filtr `--only`),
[wpa_decoy.c](../main/wpa_decoy.c),
[deauth_defence_core.c](../main/deauth_defence_core.c) (po odchudzeniu).

**Pozostają osobne, bez zmian architektury** (są już samodzielne i proste):
`deauth_detector`, `start_antisurveillance`/`set_antisurv_sensitivity` (BLE
follower), `client_isolation_audit`, `router_audit`.

## 3. Powierzchnia komend

```text
defense start [--only <indeks> [indeks ...]] [--active]
defense status
defense stop
```

- Bez `--only` nasłuchuje wszystkich BSSID na hoppingu; z `--only` filtruje do
  wybranych celów (reuse [deauth_target_core.c](../main/deauth_target_core.c)).
- `--active` uzbraja kontrdziałania (sekcja 5). Domyślnie czysto pasywnie.
- Wyjście płaskie i jednolite: `[DEFENSE] ALERT|EVENT SOURCE=<...> TYPE=<...>
  BSSID=<...> CH=<...> SEVERITY=<...>` — bez korelatora, bez poziomów kampanii.
- `status` drukuje liczniki na źródło + stan sesji (właściciel radia,
  kanał, straty RX). Koniec kłopotliwego „quiet/watch/attack/critical".

## 4. Detektory — stan i zakres prac

| # | Detektor | Stan dziś | Co zrobić |
| --- | --- | --- | --- |
| 1 | Deauth / Disassoc | jest (ciężki `deauth_detector_v2`) | Przenieść prostą klasyfikację ramki + licznik tempa per BSSID do sesji `defense`; zachować kompaktowy rekord, usunąć forensykę/trace jako osobne produkty. |
| 2 | CSA + pusty kanał | parser jest, weryfikacji brak | Dodać pasywną weryfikację: po CSA dla celu nasłuchać `TO` przez ~3 interwały Beacon; jeśli BSSID **niesłyszany na `TO`** → alert `csa_redirect_empty`. |
| 3 | Evil twin (fuzzy SSID) | brak (tylko BSSID → `new_bssid` info) | Nowy `evil_twin_core`: porównanie SSID do zaufanych z baseline z **trymowaniem spacji, usuwaniem znaków zero-width/niewidocznych, Levenshtein‑1**; ~zgodny SSID + inny BSSID → `evil_twin_suspect`. |
| 4 | SAE flood / dragon drain | częściowo (`unconfirmed_commits≥8`) | Dodać metrykę **Commit/s per BSSID** → `sae_commit_flood`; flagować **storm tokenów anti-clogging** po tempie. Uprościć resztę progów. |
| 5 | WPS pixie dust / PIN brute | brak (tylko koperta EAPOL) | Nowy rdzeń czytający **typ wiadomości WSC** (reuse `message_type()` z [wifi_shield_wps.c](../main/wifi_shield_wps.c)); śledzić sekwencję M1→M4 i **powtarzane NACK/M4** per (BSSID,STA) → `wps_pin_brute` / `wps_pixie_suspect`. |
| 6 | Niepełny PMKID | brak jak opisano (tylko auth→assoc) | Czytać **EAPOL‑M1 z RSN PMKID** (reuse `parse_rsn` z [pmkid_parser.c](../main/pmkid_parser.c)); M1‑PMKID bez M2 w oknie → `pmkid_half_handshake`. Zastępuje heurystykę `pmkid_probe_detector`. |

Każdy detektor: pure-function rdzeń + wpięcie w jeden callback sesji. Brak
nowych zadań/kolejek.

## 5. Aktywne kontrdziałania (`--active`, gated)

| Moduł | Reguła wyzwolenia | Działanie |
| --- | --- | --- |
| Auto-wabik handszejkera | **Kadencja** powtarzanego deauth (N ramek rozłożonych w czasie, nie one‑shot) **skorelowana** z PMKID/M1 solicitacją dla tego samego BSSID → „poluje handszejker/Octo" | Nadawać wabik M1/M2 (+PMKID M1) w odstępach, żeby zaśmiecić przechwyt atakującego. Reuse [wpa_decoy.c](../main/wpa_decoy.c); **odchudzić** [deauth_defence_core.c](../main/deauth_defence_core.c) z 6‑stanowej maszyny i 192 slotów tłumienia do: tracker kadencji per BSSID + cooldown. |
| Flood formularza evil-twina | Potwierdzony `evil_twin_suspect` **i** `--active` | Połączyć się z portalem rogue AP i w pętli POST‑ować śmieci do formularza, by przeciążyć ESP32 atakującego (payload „na kokosa"). Nowy moduł na `esp_http_client`; celowany wyłącznie w wykryty rogue BSSID. |

Auto-fire **nigdy** bez `--active`. Korelacja „powtarzany deauth + PMKID" jest
warunkiem koniecznym wabika — pojedynczy deauth nie strzela.

## 6. Co usunąć / uprościć

- **Warstwa „profilu" Shield** ([wifi_shield.c](../main/wifi_shield.c) 2787–3433):
  atomowy epoch/module/phase, tokeny skanu/radia — do usunięcia. Sesja `defense`
  woła [wifi_security_runtime.c](../main/wifi_security_runtime.c) wprost.
- **Zdublowany `QUARANTINED`** na lease i profilu → jeden czysty acquire/release.
- **AP Health** ([wifi_shield_ap_health.c](../main/wifi_shield_ap_health.c)):
  jitter TSF, luki SEQ, sąsiedzi — nie wpływa na alert, usunąć.
- **Korelator kampanii** ([wifi_shield_campaign.c](../main/wifi_shield_campaign.c)):
  4‑znacznikowa historia i poziomy quiet/watch/attack/critical → usunąć; jeśli
  chcemy eskalacji cross‑source, zostawić trywialny „ostatni alert + bitmapa
  źródeł w oknie 30 s".
- **Dziennik SD** ([wifi_shield_journal.c](../main/wifi_shield_journal.c)):
  usunąć lub zredukować do prostego append‑logu (opcjonalnie).
- **Martwy kod defence** w [main.c](../main/main.c): `detector_defence_lease_generation`,
  `detector_defence_restore_valid`, sprzątanie `JANOS_RADIO_OWNER_DEFENCE`,
  zaślepka `deauth_detector_v2_profile_consume`.
- **`cmd_deauth_detector_impl`** (~650 linii, dwa produkty, `goto`) → rozbić:
  stary `deauth_detector` zostaje, reszta wsiąka w `defense`.
- **Bug startu v2**: obecny `deauth_detector_v2` prawdopodobnie nie startuje
  (konflikt lease/busy: `profile_2` / `profile_13` BASELINE_BUSY). Zniknie przez
  złożenie w `defense`; zaktualizować test
  [janos_console_admission_test.c](../tests/janos_console_admission_test.c) (asercja LEGACY dla v2 `--only`).

## 7. Testy hostowe

Zachować/zaadaptować: `wps_guard_core`, `sae_guard_core`, `csa_detector`,
`client_isolation`, `router_audit`, `wifi_trust_core`.

Nowe testy:
- `evil_twin_core`: spacja końcowa, U+200B, Levenshtein‑1, dokładny→`new_bssid`.
- CSA pusty kanał: symulowany zegar + nasłuch dwóch kanałów (potwierdzony vs
  niepotwierdzony vs obcy BSSID na `TO`).
- SAE flood: tempo Commit/s → `sae_commit_flood`; storm anti‑clogging.
- WPS pixie/brute: sekwencja typów M1..M4, powtarzane NACK/M4.
- PMKID: M1 z PMKID bez M2 → `pmkid_half_handshake`.
- Defence: kadencja (powtarzany deauth + PMKID → wabik; pojedynczy deauth → brak).

## 8. Kolejność prac (etapy)

1. **Szkielet `defense`**: sesja na `wifi_security_runtime`, hopping, filtr
   `--only`, jeden callback + drukarz alertów. Wpiąć istniejące rdzenie
   (deauth, csa, wps_guard, sae_guard, trust diff). Usunąć warstwę profilu.
2. **Uproszczenia/usunięcia** z sekcji 6 (AP Health, kampania, dziennik, martwy
   kod, QUARANTINED). Zaktualizować testy admission.
3. **Nowe detektory**: evil twin fuzzy, CSA pusty kanał, SAE flood, WPS pixie,
   niepełny PMKID — każdy jako `*_core.c` + testy hostowe.
4. **Aktywne kontry** za `--active`: odchudzić `deauth_defence_core`, dodać
   tracker kadencji i korelację z PMKID; nowy moduł floodu formularza.
5. **Dokumentacja**: zaktualizować [komendy-defensywne-janos.md](komendy-defensywne-janos.md)
   do nowej powierzchni `defense`.

## 9. Ryzyka

- **UI Tab5/Cardputer** (skille `janos`/`subghz`/`nfc`) mogą wołać stare komendy
  po UART — nowa powierzchnia `defense` wymaga aktualizacji tych klientów.
- **Aktywne kontry** nadają ramki/HTTP — tylko za `--active`, celowane w wykryty
  BSSID; wymagają prób na własnym sprzęcie.
- **Pixie dust/nonce** pasywnie jest ograniczony: realny sygnał to sekwencja
  typów WSC i powtarzane porażki PIN, nie entropia nonce.
