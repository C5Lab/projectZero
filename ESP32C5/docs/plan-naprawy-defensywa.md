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
- Dodać brakujące detekcje z listy (evil twin po SSID, powtarzane niepowodzenia WPS, flood SAE,
  niepełny PMKID, weryfikacja pustego kanału po CSA) oraz ograniczony wabik
  uzbrajany jawnym `--only ... --active`.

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
    det --> wps["WPS PIN failure suspect"]
    det --> pmkid["niepelny PMKID (M1)"]
    det --> alerts["jeden drukarz [DEFENSE] ALERT/EVENT"]
    hop["menedzer hoppingu kanalow"] --> csa
    active["--active: kontrdzialania"] --> decoy["auto-wabik (kadencja deauth + PMKID)"]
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
[defense_decoy.c](../main/defense_decoy.c) (ograniczona kadencja).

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
- `--active` wymaga `--only` i uzbraja jedynie wabik z sekcji 5. Domyślnie czysto pasywnie.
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
| 5 | WPS: powtarzane niepowodzenia PIN | WSC parser dostępny | Zachować parser typu wiadomości WSC z [wifi_shield_wps.c](../main/wifi_shield_wps.c); korelować kompletne M1→M4→NACK per (BSSID,STA) i zgłaszać `wps_pin_brute_suspect`. Sama sekwencja nie daje wiarygodnego sygnału Pixie Dust; `wps_pixie_suspect` odłożono do osobnej analizy nonce z odrębnych sesji. |
| 6 | Niepełny PMKID | zaimplementowano w D08 | Czytać **EAPOL‑M1 z PMKID** przez publiczne `pmkid_parse_frame()` z [pmkid_parser.c](../main/pmkid_parser.c); M1 bez M2 daje `pmkid_half_handshake` tylko po ciągłym nasłuchu bez strat RX. Heurystyka `pmkid_probe_detector` nie bierze udziału w `defense`. |

Każdy detektor: pure-function rdzeń + wpięcie w jeden callback sesji. Brak
nowych zadań/kolejek.

## 5. Aktywne kontrdziałania (`--active`, gated)

| Moduł | Reguła wyzwolenia | Działanie |
| --- | --- | --- |
| Auto-wabik handszejkera | Trzy deauth w odstępach 1–5 s i odebrany PMKID/M1 z tego samego BSSID w 5 s; jawne `--only ... --active`, WPA2-PSK/CCMP, zgodny kanał i lease | Co najwyżej dwie próby syntetycznego PMKID-M1 na sesję, cooldown 60 s. [defense_decoy.c](../main/defense_decoy.c) zastępuje w firmware rozbudowany stary rdzeń; [wpa_decoy.c](../main/wpa_decoy.c) buduje ramkę. Akceptacja TX przez sterownik nie dowodzi transmisji ani skutku. |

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
- WPS: kompletne M1..M4 z NACK, odrzucenie retransmisji i powtarzane niepowodzenia; bez diagnozy Pixie Dust z samych typów WSC.
- PMKID: M1 z PMKID bez M2 → `pmkid_half_handshake`.
- Defence: kadencja (powtarzany deauth + PMKID → wabik; pojedynczy deauth → brak).

## 8. Kolejność prac (etapy)

1. **Szkielet `defense`**: sesja na `wifi_security_runtime`, hopping, filtr
   `--only`, jeden callback + drukarz alertów. Wpiąć istniejące rdzenie
   (deauth, csa, wps_guard, sae_guard, trust diff). Usunąć warstwę profilu.
2. **Uproszczenia/usunięcia** z sekcji 6 (AP Health, kampania, dziennik, martwy
   kod, QUARANTINED). Zaktualizować testy admission.
3. **Nowe detektory**: evil twin fuzzy, CSA pusty kanał, SAE flood, powtarzane niepowodzenia WPS,
   niepełny PMKID — każdy jako `*_core.c` + testy hostowe.
4. **Aktywna kontra** za `--only ... --active`: tracker kadencji i korelacja
   z PMKID dla limitowanego wabika. Akcja portalowa jest wyłączona decyzją D10.
5. **Dokumentacja**: zaktualizować [komendy-defensywne-janos.md](komendy-defensywne-janos.md)
   do nowej powierzchni `defense`.

Szczegółowe, osobno weryfikowane kroki wykonania są w
[planach defensywy](defense-plans/README.md).

## 9. Ryzyka

- **UI Tab5/Cardputer** (skille `janos`/`subghz`/`nfc`) mogą wołać stare komendy
  po UART — nowa powierzchnia `defense` wymaga aktualizacji tych klientów.
- **Aktywny wabik** może nadawać ramkę tylko za `--only ... --active`, do
  wybranego BSSID; wymaga osobnego testu na własnym sprzęcie.
- **Pixie dust/nonce** pasywnie jest ograniczony: realny sygnał to sekwencja
  typów WSC i powtarzane porażki PIN, nie entropia nonce.

## 10. Wnioski z przeglądu ECC przed implementacją

- **Domknąć etap 1 przed etapem 2.** `WIFI_SECURITY_MODULE_DEFENSE` jest po
  `DEAUTH_V2` w enumie, lecz oba walidatory `wifi_security_runtime.c` dopuszczają
  najwyżej `DEAUTH_V2`. Obecna ścieżka `defense start` jest więc statycznie
  blokowana. Naprawić oba warunki i przetestować udany start; globalne `stop`
  musi wywołać `defense_stop()` przed naruszeniem callbacku lub kanału radia.
- **Ustalić rzeczywiste pokrycie kanałów.** Bez `--only` obecny start wymaga
  wcześniejszego skanu i hopuje jedynie po kanałach jego AP. Dla obietnicy z
  sekcji 3 potrzebny jest start bez skanu i jawny zestaw dozwolonych kanałów.
  Stan `status` powinien pokazać ograniczenia czasu nasłuchu i błędy tune.
- **Rozbić usuwanie Shield.** Najpierw oddzielić stary `deauth_detector` od
  nieosiągalnego v2, potem usunąć profil i osobne produkty, następnie AP Health,
  kampanię i dziennik. Zachować rdzenie używane przez `defense` i stan
  `QUARANTINED` na lease. Każda część ma własne testy i kontrolę builda.
- **Doprecyzować dowód dla detektorów.** `--only` musi przepuścić obcy BSSID
  potrzebny do porównania SSID evil twina; zaufany baseline nie może powstawać
  automatycznie z pierwszego beacona. Brak beacona po CSA i brak M2 po M1
  wymagają potwierdzonego okna nasłuchu bez strat RX, inaczej wynik jest
  niepewny. Powtarzane WSC NACK/M4 nie potwierdzają Pixie Dust.
- **Użyć właściwego parsera PMKID.** `parse_rsn()` w `pmkid_parser.c` jest
  prywatne i służy RSN IE; publiczne `pmkid_parse_frame()` już rozpoznaje PMKID
  w EAPOL. WPS `message_type()` jest prywatne w `wifi_shield_wps.c`, więc jego
  ponowne użycie wymaga zachowania lub wydzielenia parsera.
- **Oddzielić podejrzenie od aktywnej akcji.** `evil_twin_suspect` z samego SSID
  nie potwierdza tożsamości AP. Akcja portalowa wymaga odrębnej decyzji o
  identyfikacji celu i sprawdzenia powrotu do pasywnej sesji na własnym AP;
  bez tych warunków nie uruchamiać jej automatycznie. Wabik także wymaga
  kadencji deauth, PMKID/M1 dla tego samego BSSID, `--active` i limitu emisji.
- **Zamknąć kontrakty i dowody.** Każdy krok ma podane testy hostowe i kryterium
  końca w [planach wykonawczych](defense-plans/README.md). Build firmware,
  działanie na ESP32-C5, emisja RF oraz migracje Tab5/Cardputer są osobnymi
  wynikami weryfikacji; status ma je rozróżniać.

## 11. Decyzja D10 o akcji portalowej (22.12.2026)

Akcja portalowa została wyłączona z zakresu wykonania. `evil_twin_suspect`
wynika z podobieństwa SSID i obcego BSSID, więc nie identyfikuje właściciela
ani intencji AP. Nie ma testu na własnym AP potwierdzającego połączenie STA,
odzyskanie pasywnej sesji i lease po powrocie. Wymagania D10b nie są spełnione;
nie dodano połączeń ani żądań HTTP do obcych AP. Ewentualny powrót do D10b
wymaga osobnego kryterium identyfikacji i pomiaru na własnym sprzęcie.
