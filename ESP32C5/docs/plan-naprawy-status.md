# Status planu naprawy warstwy defensywnej

## Weryfikacja wykonania — 22 grudnia 2026

| Plan | Wynik bieżący | Zmienione pliki | Dowód / blokada |
| --- | --- | --- | --- |
| D01 | Implementacja, host i build OK; urządzenie niesprawdzone | `main/wifi_security_runtime.c`, `main/main.c`, `tests/wifi_security_runtime_test.c`, `tests/test_wifi_security_runtime.py`, `tests/defense_session_test.c`, `tests/test_defense_session.py`, `tests/defense_core_test.c`, `tests/test_defense_core.py`, `tests/test_legacy_console_registry.py` | Walidatory przyjmują `DEFENSE`; `cmd_stop` woła `defense_stop` przed runtime i zmianami radia. `test_wifi_security_runtime.py`: 2 OK; `test_defense_session.py`: start/status/stop/retry OK; `test_defense_core.py`: OK; admission: OK; registry: 2 OK. |
| D01b | Implementacja, host i build OK; zakres RF niesprawdzony na urządzeniu | `main/defense.c`, `main/defense.h`, `main/defense_core.c`, `main/defense_core.h`, `main/main.c`, `tests/defense_session_test.c`, `tests/test_defense_channels.py` | Bez `--only` lista pochodzi z bieżącej polityki kraju/pasma (kanały `NON_DFS`), bez danych skanu; `--only` nadal wymaga skanu. Status podaje `CHANNELS`, `DWELL_MS`, `CH`, `TUNE_FAIL`. Test sesji sprawdza start bez skanu, odmowę `--only` bez skanu i błąd tune; test polityki kanałów: OK. Wymaga sprawdzenia zakresu kanałów na urządzeniu. |
| D02 | Implementacja, host i build OK; urządzenie niesprawdzone | `main/main.c`, `main/janos_console_admission.c`, `components/janos_wps/include/janos_radio_lease.h`, `components/janos_wps/janos_radio_lease.c`, testy lease/admission/detektora | Stara komenda ma własny callback, kolejkę, filtrowanie i format `[DEAUTH]`; usunięto trace, forensics, v2 oraz profil z `main.c`. Wartość właściciela 4 jest zarezerwowana i odrzucana. 13 testów legacy OK bez pominiętych, admission i lease integration OK; `.elf` linkuje. |
| D03 | Implementacja, host i build OK; urządzenie niesprawdzone | `main/main.c`, `main/CMakeLists.txt`, `main/defense_target.h`, `main/defense.c`, `main/defense.h`, `main/wifi_security_runtime.c`, `main/wifi_security_runtime.h`, testy runtime/sesji; usunięte pliki osobnych produktów i ich testy | Brak inicjalizacji, stop, zadań, PSRAM i skanowych tokenów Shield/WPS/SAE/Trust. Runtime ma jedną kolejkę, neutralny typ celu, a błędy admission RX są liczone dla każdego modułu. Runtime 2 OK, rdzenie WPS/SAE/trust OK, defense session OK; `.elf` linkuje. |
| D03b | Implementacja, host i build OK; urządzenie niesprawdzone | `main/main.c`, `main/CMakeLists.txt`; usunięte źródła i testy AP Health, kampanii oraz dziennika Shield | Brak adapterów, pamięci statycznej, zadań i źródeł CMake tych modułów. `rg -n 'wifi_shield_(ap_health|campaign|journal)' main`: brak wyników. Zachowano `wifi_shield_wps.c/h` jako parser WSC dla D07. Testy defense session, runtime, WPS i SAE OK; `.elf` linkuje. |
| D04 | Implementacja, host i link `.elf` OK; urządzenie niesprawdzone | `main/defense_evil_twin.c/h`, `main/defense_target.h`, `main/defense_core.c/h`, `main/defense.c`, `main/main.c`, `main/CMakeLists.txt`, `tests/defense_evil_twin_test.c`, `tests/test_evil_twin_core.py`, testy sesji/rdzenia | Zaufane SSID/BSSID pochodzą wyłącznie z jawnych indeksów `--only`. Obcy beacon dociera tylko do klasyfikatora twin. Normalizacja ograniczona do 32 bajtów, odrzuca błędne UTF-8/puste nazwy; alert jest podejrzeniem. `test_evil_twin_core.py`, `test_defense_session.py`, `test_defense_core.py`, `test_wifi_trust_core.py` po 1 OK; `git diff --check` OK; `.elf` linkuje. Bez `--only` brak źródła zaufania, więc brak alertów twin. |
| D05 | Implementacja, host i link `.elf` OK; RF niesprawdzone | `main/defense_csa.c/h`, `main/defense.c`, `main/defense_core.c/h`, `main/CMakeLists.txt`, `tests/defense_csa_test.c`, `tests/test_defense_csa.py`, `tests/test_csa_detector.py`, test sesji | Tracker 8 BSSID przyznaje `TO` czas w workerze; `csa_redirect_empty` tylko po co najmniej 3 interwałach beaconów (min. 300 ms), bez strat RX/tune i bez beacona celu. Wynik niepewny: `csa_unverified`; wynik pozytywny: `csa_target_seen`. Linia podaje `LISTEN_MS` i `RX_DROPS`. Parser CSA 1 OK, tracker 1 OK, sesja 1 OK, `.elf` linkuje. Zastąpiono stary test CSA wyciągający usunięte funkcje v2/Shield testem samego parsera; legacy ma osobny test. |
| D06 | Implementacja, host i link `.elf` OK; RF niesprawdzone | `main/defense_sae_rate.c/h`, `main/defense_core.c/h`, `main/CMakeLists.txt`, `tests/defense_sae_test.c`, `tests/test_defense_sae.py`, `tests/defense_core_test.c`, wrappery rdzenia | Tracker 16 par BSSID/kierunek, okno 10 s, próg 12 odrębnych Commit lub 6 odpowiedzi anti-clogging, cooldown 30 s. Status rozdziela `SAE_COMMIT_PS_X10` i `SAE_TOKEN_PS_X10`; `sae_commit_flood` i `sae_token_burst_suspect` to obserwacje tempa, bez diagnozy DragonDrain. `test_defense_sae.py`, `test_sae_guard_core.py`, `test_defense_core.py`, `test_defense_session.py` po 1 OK; `.elf` linkuje. |
| D07 | Implementacja z udokumentowaną zmianą zakresu, host i link `.elf` OK; RF niesprawdzone | `main/defense_wps_sequence.c/h`, `main/defense_core.c/h`, `main/CMakeLists.txt`, zachowany `wifi_shield_wps.c/h`, `tests/defense_wps_test.c`, `tests/test_defense_wps.py`, plan nadrzędny | Złożony, poprawny WSC M1→M4→NACK z trzech odrębnych prób w 60 s daje `wps_pin_brute_suspect`. Retransmisje nie podnoszą licznika. Parser WSC 2 OK, rdzeń WPS 1 OK, sekwencje 1 OK, sesja/rdzeń defense po 1 OK; `.elf` linkuje. `wps_pixie_suspect` odłożono: parser nie posiada wiarygodnego nonce z odrębnych sesji, a sama sekwencja nie dowodzi Pixie Dust. |
| D08 | Implementacja, host i link `.elf` OK; RF niesprawdzone | `main/defense_pmkid.c/h`, `main/defense.c`, `main/defense_core.c/h`, `main/CMakeLists.txt`, `tests/defense_pmkid_test.c`, `tests/test_defense_pmkid.py`, test sesji, dostosowane wrappery starych testów PMKID do WSL | Publiczny `pmkid_parse_frame()` potwierdza PMKID w M1; parowanie M2 wymaga zgodnych BSSID, STA i replay. Worker trzyma kanał przez 2 s; tylko nieprzerwany nasłuch bez strat RX daje podejrzenie `pmkid_half_handshake`. M2/niepewność to EVENT. Testy: `test_pmkid.py` 3 OK, `test_pmkid_probe_detector.py` 1 OK, `test_defense_pmkid.py` 1 OK, sesja/rdzeń defense po 1 OK; `.elf` linkuje. |
| D09 | Implementacja, host i link `.elf` OK; RF nieuruchomione i niepotwierdzone | `main/defense_decoy.c/h`, `main/defense.c/h`, `main/defense_core.c/h`, `main/defense_pmkid.c/h`, `main/main.c`, `main/CMakeLists.txt`, `tests/defense_decoy_test.c`, `tests/test_defense_decoy.py`, test sesji | `--active` wymaga `--only`; trzy deauth w odstępach 1–5 s oraz PMKID/M1 tego samego BSSID w 5 s, zgodny kanał i WPA2-PSK/CCMP z jawnego wyboru. Worker może zbudować jeden syntetyczny PMKID-M1 i wywołać TX, maks. 2 próby/sesję, cooldown 60 s; stop i utrata lease blokują nowe próby. Status liczy próby i przyjęcie/błąd API osobno, bez twierdzenia o dostarczeniu. Testy `test_deauth_defence_core.py`, `test_defense_pmkid.py`, `test_defense_decoy.py`, `test_defense_session.py` po 1 OK; `.elf` linkuje. Bez rzeczywistej transmisji. |
| D10 | Decyzja „nie wykonywać”, zakres zmieniony | `docs/plan-naprawy-defensywa.md`, `docs/plan-naprawy-status.md` | `test_evil_twin_core.py` i `test_defense_session.py` OK; przegląd `esp_wifi_connect`, promiscuous i `esp_http_client` wykonany. Podobieństwo SSID nie identyfikuje rogue AP; brak próby na własnym AP potwierdzającej odzyskanie pasywnej sesji i lease. Żadnych połączeń/żądań. Aktywny portal wyłączony z planu. |
| D10b | Warunkowo pominięty zgodnie z D10 | Zmiana zakresu w planie nadrzędnym i statusie | Warunki identyfikacji celu i powrotu do sesji nie są potwierdzone, więc nie dodano żądań HTTP ani akcji po `evil_twin_suspect`. |
| D11 | Kontrakt i dokumentacja wykonane; host OK, UART sprzętowy niesprawdzony | `docs/defense-uart-contract.md`, `docs/komendy-defensywne-janos.md`, `docs/command-manual.md`, `docs/janos-radio-lease.md`, `tests/test_defense_docs.py`, `tests/test_deauth_defence_docs.py`, `tests/test_psram_storage.py` | Zapisano komendy, ARMED/ALERT/EVENT/STATUS/ACTION/STOPPED/REJECTED, semantykę `--only` i `--active`, busy/stop pending oraz brak obsługi w starszym firmware. Główny manual i lease opisują bieżącą komendę. Zachowano opis osobnego deauth, BLE i audytów. `test_defense_docs.py`: 1 OK; `test_deauth_defence_docs.py`: 3 OK; `test_psram_storage.py`: 4 OK; `test_legacy_console_registry.py`: 2 OK; `git diff --check` OK. |
| D12 | Migracja kodu i test kontraktu hostowego OK; build i test przeglądarkowy zablokowane; urządzenie niesprawdzone | W repo Tab5: `main/main.c`, `tools/ui_emulator/runtime/application.c`, `tools/ui_emulator/model/device.mjs`, `docs/deauth-detector-v2.md`, `tests/test_defense_uart_contract.py`, `tests/test_deauth_detector_v2_browser.py`; usunięto 4 stare testy przeglądarkowe V2 | UI wysyła `defense start/status/stop`, w tym `--only` i jawne `--active`; zachowuje tryb starego `deauth_detector`. Parser sprawdza `ARMED`, status źródeł, alerty/zdarzenia/akcje, busy i nieobsługiwane firmware. Test kontraktu: 1 OK. Test browser: 1 pominięty, bo `emulator.wasm` jest starszy od źródeł; przebudowę blokuje niedostępne Docker Desktop i brak Playwright. ESP-IDF 5.4.2: brak `openocd-esp32`; ESP-IDF 6.0: brak komponentu `usb` dla `m5stack_tab5`. |
| D13 | Migracja kodu, testy hostowe i build ESP-IDF 6.0 OK; urządzenie niesprawdzone | W repo CardputerADV: `main/screens/deauth_detector_screen.c`, `docs/deauth-detector.md`, `tests/deauth_detector_screen_test.c`, `tests/test_deauth_detector_screen.py`, `tests/test_defense_uart_contract.py` | Tryby pasywny/wybrany/aktywny używają `defense start/status/stop`; stary deauth pozostaje. Parser sprawdza `ARMED`, stop, busy, brak obsługi, status 7 źródeł, alerty/zdarzenia i ACTION jako wynik API, bez twierdzenia o RF. `test_deauth_detector_screen.py` i `test_defense_uart_contract.py`: po 1 OK. Build `build-defense/M5MonsterC5-CardputerADV.bin` 0x9b330 B OK. |

Testy hostowe i build są osobnymi dowodami. Nie wykonano testów na ESP32-C5 ani transmisji RF.

**Zbiorczy wynik hosta po D13:** wykonano testy sesji, runtime, starego deauth, polityki kanałów, parserów i trackerów D04–D09 oraz dokumentacji. Wszystkie uruchomione testy hostowe firmware przeszły; w tym `test_deauth_defence_docs.py` 3 OK i `test_psram_storage.py` 4 OK po usunięciu dawnych produktów. `test_wifi_channel_policy.py` pod WSL z `IDF_PATH=/mnt/c/esp/v6.0/esp-idf`: 2 OK bez pominięć. Tab5: kontrakt hostowy 1 OK, browser 1 pominięty. CardputerADV: ekran 1 OK i kontrakt 1 OK. Host nie jest dowodem działania na urządzeniu.

**Build ESP-IDF (22.12.2026):** firmware ESP32-C5 po D11 zbudował się w ESP-IDF 6.0: `build-defense/projectZero.bin`, 0x2674e0 B, SHA-256 `9203F13FEC43582B9A97FDB034571DB817B0BCD3DC106602067030432851B6FD`. Pierwszy build w starym `build/` miał błąd `picolibc.specs: attempt to rename spec 'link' to already defined spec 'picolibc_link'`; świeży katalog `build-defense/` usunął problem. CardputerADV ESP-IDF 6.0: `build-defense/M5MonsterC5-CardputerADV.bin`, 0x9b330 B, SHA-256 `C5380584F5890B729383A0A510FC0A165B389F878561B30F610073D792AFAE38`. Tab5 build pozostaje zablokowany (szczegóły w D12 i niżej). Nie flashowano.

## Stan repozytoriów

- **Firmware `projectZero/ESP32C5`, branch `defense`:** D01–D09 i D11 zaimplementowane, D10 zamknięty decyzją o zmianie zakresu, D10b pominięty warunkowo. Host i build ESP-IDF 6.0 OK. Brak testu ESP32-C5, UART, RF i flashowania. Wcześniejsze lokalne zmiany w dokumentacji, `sdkconfig` i śledzonych binariach zachowane; nowe zmiany niestage’owane.
- **Tab5 `M5MonsterC5-Tab5`, lokalny branch `defence`:** branch utworzony z `development` na `dcfc68076acc71abd0c29c8d75c8a4f9e4f02cb9`; D12 zaimplementowany, test kontraktu hostowego OK. Browser nieuruchomiony na aktualnym WASM; brak dostępnego builda firmware. Brak próby UART na Tab5. Zmiany niestage’owane.
- **CardputerADV `M5MonsterC5-CardputerADV`, lokalny branch `defence`:** branch utworzony z `development` na `9a701bb11222907d770fbfbb3bc08ee8c25e14b0`; D13 zaimplementowany, oba testy hostowe i build ESP-IDF 6.0 OK. Śledzone binaria nadpisane przez build przywrócono do stanu wejściowego; artefakt pozostaje w `build-defense/`. Brak próby UART na CardputerADV. Zmiany niestage’owane.

## Historyczny punkt startowy (przed zmianami opisanymi wyżej)

Stan względem [plan-naprawy-defensywa.md](plan-naprawy-defensywa.md),
sprawdzony w drzewie źródłowym 22 grudnia 2026.

**Skrót:** szkielet etapu 1 istnieje, lecz start sesji blokują walidatory
modułu. Etapy 2–5 nie ruszyły. Wpięte są stare detektory, ale trzeba najpierw
potwierdzić działający start i stop, a następnie poprawić pokrycie kanałów.
Brakuje sprzątania starej infrastruktury, nowych detekcji, kontr za `--active`
i dokumentacji. Następny krok to domknięcie etapu 1.

**Korekta po przeglądzie statycznym:** `WIFI_SECURITY_MODULE_DEFENSE` jest
po `WIFI_SECURITY_MODULE_DEAUTH_V2`, lecz `wifi_security_runtime_start()` i
`session_config_valid()` przyjmują najwyżej `DEAUTH_V2`. Obecna ścieżka
`defense start` jest więc odrzucana przez walidację, zanim sesja ruszy.
Pierwszy krok to [D01](defense-plans/01-sesja-stop.md), potem
[D01b](defense-plans/01b-kanaly.md); dopiero po ich wynikach zaczyna się etap 2.

## Etap 1 — zrobione

Komenda UART jest zarejestrowana:

```text
defense start [--only idx...] [--active]
defense status
defense stop
```

Siedzi na `wifi_security_runtime` (`WIFI_SECURITY_MODULE_DEFENSE`), z hoppingiem
kanałów, filtrem `--only` (`deauth_target_core`) i jednym callbackiem +
drukarzem `[DEFENSE] ALERT|EVENT SOURCE=… TYPE=…`.

Wpięte istniejące rdzenie:

| Źródło | Co działa teraz |
| --- | --- |
| deauth | prosty licznik tempa per BSSID → `deauth_flood` |
| CSA | sam parser → EVENT `csa` (bez weryfikacji pustego kanału) |
| WPS | stary `wps_guard` (fragmenty) → `wps_anomaly` / `wps_retry` |
| SAE | stary `sae_guard` → `sae_unconfirmed` / `sae_malformed` / `sae_group_churn` |
| trust | diff baseline → `trust_drift` |

Kod: [defense.c](../main/defense.c), [defense_core.c](../main/defense_core.c),
[defense.h](../main/defense.h), [defense_core.h](../main/defense_core.h),
klej platformowy w [main.c](../main/main.c). Admission traktuje `defense` jak
pozostałe komendy security (`janos_console_admission.c`).

## Etap 1 — niedokończone

`defense start` przechodzi przez `wifi_security_runtime_start()` i
`session_config_valid()`. Obie funkcje odrzucają moduł `DEFENSE`, ponieważ
porównują enum do `DEAUTH_V2`. Nie ma testu hostowego udanego startu sesji.
Bez `--only` start wymaga niepustej migawki skanu, a hopping obejmuje tylko
kanały AP z tej migawki, nie pełen zestaw dozwolonych kanałów.

Plan na końcu etapu 1 kazał **usunąć warstwę profilu**. Nie usunięto:
`wifi_shield` / `wps_guard` / `sae_guard` / `wifi_trust` nadal się initują
przy starcie, nadal są w CMake, nadal mają własne `stop` w globalnym `stop`.
`defense_stop()` **nie** jest wołane z `cmd_stop`.

`--active` jest parsowane, ale **bezwładne** — komentarz w kodzie:

```c
bool active; /* --active: arm counter-measures (Stage 1: parsed, inert). */
```

Brak testów hostowych `defense_*`. Admission/registry nadal oczekują starej
powierzchni (`wifi_shield`, `deauth_detector_v2`):
[test_legacy_console_registry.py](../tests/test_legacy_console_registry.py)
nadal asertuje rejestrację `wifi_shield`.

Stary `deauth_detector` zostaje — zgodnie z planem. `deauth_detector_v2` nie
jest już zarejestrowany w konsoli, ale ścieżka v2 w `main.c` żyje
(`cmd_deauth_detector_impl` z flagą `details`,
`deauth_detector_v2_profile_consume`, lease `JANOS_RADIO_OWNER_DEFENCE`).

## Etapy 2–5 — nie zrobione

| Etap | Status |
| --- | --- |
| **2** AP Health, kampania, dziennik SD, `QUARANTINED`, martwy kod defence, rozbicie `cmd_deauth_detector_impl` | nadal w drzewie (`wifi_shield_ap_health.c`, `wifi_shield_campaign.c`, `wifi_shield_journal.c`, `detector_defence_lease_generation`, …) |
| **3** nowe detektory | brak `evil_twin_core`, `csa_redirect_empty`, `sae_commit_flood`, `wps_pixie_suspect` / `wps_pin_brute`, `pmkid_half_handshake` |
| **4** kontry za `--active` | brak trackera kadencji i floodu formularza; `deauth_defence_core` nieodchudzony |
| **5** dokumentacja | [komendy-defensywne-janos.md](komendy-defensywne-janos.md) nadal opisuje `wps_guard` / `sae_guard` / Shield / v2 |

## Detektory (sekcja 4 planu)

| # | Detektor | Stan dziś względem planu |
| --- | --- | --- |
| 1 | Deauth / Disassoc | częściowo: kompaktowy licznik w sesji `defense`; ciężki `deauth_detector_v2` i forensyka nadal w `main.c` |
| 2 | CSA + pusty kanał | parser jest, weryfikacji `csa_redirect_empty` brak |
| 3 | Evil twin (fuzzy SSID) | brak (`evil_twin_core`, Levenshtein‑1, zero-width) |
| 4 | SAE flood / dragon drain | bez zmian: nadal `unconfirmed_commits`, brak `sae_commit_flood` i stormu anti-clogging |
| 5 | WPS pixie / PIN brute | brak (tylko koperta/fragmenty EAPOL, nie typ wiadomości WSC M1→M4) |
| 6 | Niepełny PMKID | brak (`pmkid_half_handshake` nie istnieje; heurystyka `pmkid_probe_detector` zostaje) |

## Co usunąć (sekcja 6) — nic nie usunięto

Nadal obecne:

- warstwa „profilu” Shield (`wifi_shield.c`, tokeny skanu/radia, mutex profilu)
- zdublowany `QUARANTINED` na lease i profilu
- AP Health (`wifi_shield_ap_health.c`)
- korelator kampanii (`wifi_shield_campaign.c`)
- dziennik SD (`wifi_shield_journal.c` + platforma w `main.c`)
- martwy kod defence: `detector_defence_lease_generation`,
  `detector_defence_restore_valid`, `JANOS_RADIO_OWNER_DEFENCE`,
  zaślepka `deauth_detector_v2_profile_consume`
- `cmd_deauth_detector_impl` (~650 linii, dwa produkty)

## Testy hostowe (sekcja 7)

Zachowane stare: `wps_guard_core`, `sae_guard_core`, `csa_detector`,
`client_isolation`, `router_audit`, `wifi_trust_core`.

Nowych z planu brak:

- `evil_twin_core`
- CSA pusty kanał
- SAE flood
- WPS pixie/brute
- PMKID half-handshake
- kadencja defence (deauth + PMKID → wabik)

Nie ma też żadnego `defense_core_test` / `defense_integration_test`.

## Konsola i klienci

Zarejestrowane: `defense`, stary `deauth_detector`.
Niezarejestrowane w konsoli, ale nadal kompilowane i initowane:
`wps_guard`, `sae_guard`, `wifi_trust`, `wifi_shield`.

Dokumentacja klientów UART (Tab5/Cardputer, skill `janos`) i
[komendy-defensywne-janos.md](komendy-defensywne-janos.md) nie znają
powierzchni `defense` — to ryzyko z sekcji 9 planu, nadal otwarte.

## Notatki implementacyjne i tematy do dalszej dyskusji

- D01: test sesji używa rzeczywistej `defense_command` z deterministycznymi hookami. Hook `start` sprawdza `validate`, a `stop` symuluje błąd i ponowienie bez zwalniania snapshotu.
- D01b: bez `--only` snapshot platformowy jest listą kanałów, nie listą AP. Wewnętrzny `target_count=0` oznacza wszystkie BSSID; bufor kanałów pozostaje własnością sesji do końca cleanup. Wstępnie przyjęto kanały `NON_DFS` według aktywnej polityki kraju i trybu pasma. Czy pasywny nasłuch DFS ma być wspierany w tej konfiguracji sterownika oraz jakie kanały realnie dają się stroić, wymaga pomiaru na własnym ESP32-C5.
- D02: najpierw wydzielono wyłącznie starą komendę, potem uproszczono jej callback, kolejkę i worker. Test 13 scenariuszy sprawdza `--only`, indeksy, format `[DEAUTH]`, restart i odrzucenie `--details`. Nie pozostał shim v2 ani pominięty test. Numer 4 właściciela lease zachowano jako niedostępny, aby nie zmieniać kolejnych wartości numerycznych.
- D03/D03b: wycofane produkty odłączono od startu, stop, CMake i PSRAM. Wspólny runtime zachował lease `SECURITY_MONITOR` z `QUARANTINED`, a jego RX używa już tylko pełnych slotów; dropy liczy dla każdego modułu. Typ celu `defense_target_t` przeniesiono do neutralnego nagłówka. Usunięto źródła i testy dotyczące wyłącznie wycofanych produktów. Parser WSC `wifi_shield_wps.c/h` zachowano na potrzeby D07; jego historyczna nazwa wymaga rozstrzygnięcia przy migracji.
- D04: źródłem zaufania są tylko AP wskazane świadomie przez `defense start --only idx...`; zapisano ich surowe bajty SSID ze skanu, bez zastępowania Unicode znakiem `?`. Bez `--only` sesja działa pasywnie, ale nie ma wiarygodnego baseline SSID dla evil twin. Pierwszy beacon nigdy nie trafia do listy zaufanej. Odrzucane są puste i niepoprawne UTF-8 oraz bajty sterujące; porównanie jest czułe na wielkość liter, usuwa końcowe spacje i znaki zerowej szerokości, dopuszcza jedną zmianę znaku Unicode. Przy zapełnieniu tabeli 64 zgłoszonych BSSID nowe kandydatury są pomijane, bez usuwania wcześniejszych. Czy potrzebny jest trwały, jawnie zatwierdzany katalog zaufanych AP dla trybu bez `--only`, pozostaje do dyskusji.
- D05: podążanie za CSA używa tylko kanałów już dopuszczonych do planu hoppingu; CSA do innego kanału kończy się `csa_unverified` bez strojenia radia. Worker nie uruchamia nowego zadania, a każdą próbę tune oraz odstęp nasłuchu na `TO` mierzy zegarem monotonicznym. Gdy brakuje czasu, wystąpią straty RX albo tune nie powiedzie się, nie emituje alertu o pustym kanale. Domyślne 100 TU obowiązuje, gdy ramka action nie ma interwału beaconów. Dokładność strojenia i odbioru na ESP32-C5 wymaga pomiaru sprzętowego.
- D06: licznik rozróżnia Commit od odpowiedzi anti-clogging, filtruje retransmisje według (STA, sequence, typ), zachowuje ostatnich 16 identyfikatorów w każdej parze BSSID/kierunek. Progi dotyczą dodatniego sygnału zaobserwowanego w czasie hoppingu; przerwy i straty RX mogą zaniżyć wynik, nie tworzą alarmu o braku zdarzeń. Istniejące `sae_malformed`, `sae_group_churn` i `sae_unconfirmed` pozostały. Progi i fałszywe alarmy wymagają oceny na własnej sieci.
- D07: zachowany parser `wifi_shield_wps` składa TLV przez fragmenty bez magazynowania WSC payload; `defense_wps_sequence` koreluje kompletne typy i NACK per (BSSID, STA), odrzucając ostatnią retransmisję przez identyfikator EAP i hash. M4 sam w sobie nie jest porażką; dopiero NACK po poprawnym M1–M4 ją liczy. `wps_pixie_suspect` nie jest emitowany, ponieważ obecny parser nie zachowuje nonce z rozdzielnych sesji. Zmieniono zakres w planie nadrzędnym; ewentualna analiza nonce wymaga osobnego projektu i rozmowy.
- D08: po M1 z PMKID ustawiane jest okno 2 s dla pary (BSSID, STA, replay). Ten sam worker wstrzymuje hopping na właściwym kanale i liczy czas z monotonicznego zegara; obcy kanał, strata RX albo regres zegara daje `pmkid_unverified`. M2 kończy oczekiwanie bez alertu. `pmkid_probe_detector` pozostaje odrębnym, nieużywanym w `defense` kodem historycznym; nowa ścieżka używa parsera publicznego. Test hostowy nie potwierdza kompletnego odbioru na urządzeniu.
- D09: reguły kadencji przeniesiono do małego `defense_decoy`, a stary, nieużywany `deauth_defence_core/runtime` usunięto z produkcyjnego CMake (pliki i testy hostowe pozostawiono do porównania). `wpa_decoy_build_pmkid_m1` tworzy ramkę non-QoS z losowym materiałem, wysyłaną wyłącznie w workerze po jawnej fladze `--active`, wybranym AP i pozytywnych sygnałach. Przed hookiem sprawdzany jest właściciel sesji i kanał; TX unieważnia pokrycie PMKID, aby brak M2 nie dawał fałszywego alertu. `tx_accepted` oznacza wyłącznie akceptację przez API sterownika. Działania RF, prawidłowe działanie w monitor mode i skutek dla własnego AP wymagają osobnego testu sprzętowego, którego nie wykonano.
- D10/D10b: nie wykonywano połączeń, żądań HTTP ani TX wobec AP. Warunki identyfikacji celu i powrotu do pasywnej sesji na własnym AP nie są potwierdzone. Samo podobieństwo SSID nie może uzbroić akcji portalowej.
- D11: kontrakt `[DEFENSE]` opisano w osobnym pliku UART i podlinkowano z głównego manuala. Dawne sekcje dokumentujące usunięte `wps_guard`, `sae_guard`, `wifi_trust`, `wifi_shield` i V2 zastąpiono bieżącym `defense`; osobne sekcje BLE, audytu routera i izolacji klientów pozostawiono. Dokument lease nadal wymienia historyczny slot `SHIELD` w enumie, ponieważ nagłówek go zachowuje, ale żaden produkcyjny handler go nie nabywa. Testy dokumentacji i PSRAM dostosowano do obecnego produktu. Obecny parser WSC nadal ma historyczną nazwę `wifi_shield_wps`: nazwa do ewentualnego uproszczenia później, bez zmiany jego działania.
- D12: w Tab5 domyślny ekran uruchamia pasywny `defense`; jawne odznaczenie wybiera stary `deauth_detector`. Wybrane AP są kopiowane z aktualnego skanu przed `--only`, a `--active` wymaga jawnego wyboru i ostrzeżenia. Parser rozdziela ARMED, STATUS, ALERT, EVENT, ACTION, STOPPED oraz REJECTED, pilnuje zgodności `TARGETS/ONLY/ACTIVE` i po rozbieżności żąda `defense stop`. Znane podejrzenia opisuje jako podejrzenia, nie potwierdzone ataki; ACTION nie powstaje z samego alertu. Stare testy przeglądarkowe V2 usunięto i zastąpiono testem bieżącej ścieżki z bramką świeżości WASM. Test kontraktu C/host: 1 OK. Test browser: pominięty, ponieważ `tools/ui_emulator/dist/emulator.wasm` jest starszy od źródeł. `tools/ui_emulator/build.ps1 -Jobs 8` nie zbudował obrazu: `failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine ... The system cannot find the file specified`; Playwright nie jest zainstalowany w Windows/WSL. Pięć innych testów widoku/historycznego parsera (`test_detector_watch_logic`, `test_detector_history`, `test_detector_forensics`, `test_deauth_detector_csa`) również nie uruchomiło swojego kodu C, gdyż każdy wywołuje `docker run` i kończy się tym samym błędem pipe. Build Tab5 ESP-IDF 5.4.2 zatrzymał się na `ERROR: tool openocd-esp32 has no installed versions`; próba ESP-IDF 6.0 na `Failed to resolve component 'usb' required by component 'm5stack_tab5': unknown name.` Klient nie był uruchomiony na sprzęcie.
- D13: w CardputerADV ekran ma tryby Defense pasywny, wybrane AP, jawny aktywny decoy oraz osobny stary deauth. Wysyła obecne komendy, waliduje ARMED i stan skanu, pokazuje siedem liczników źródeł oraz wynik ACTION tylko jako wynik API; nie zakłada emisji RF. Wersja firmware bez `defense` kończy się czytelnym błędem bez automatycznego powrotu do V2. Test ekranu i ścisłego kontraktu UART: po 1 OK. Build ESP-IDF 6.0 po ostatniej zmianie ekranu: OK. Skopiowane przez build śledzone pliki `.bin` przywrócono do stanu wejściowego; nowy artefakt pozostaje w `build-defense/`. Sprzętowy UART nie był testowany.
- Otwarte do dalszej dyskusji: rzeczywisty zasięg kanałów `NON_DFS`, ciągłość nasłuchu i straty RX na ESP32-C5; dobór progów SAE/WPS na własnej sieci; osobny projekt dla wiarygodnej korelacji nonce przed jakimkolwiek wnioskiem Pixie; próba RF i zachowania sterownika dla D09 wyłącznie na własnym AP; identyfikacja celu i niezawodny powrót sesji przed ewentualnym wznowieniem D10b; zgodność ekranów Tab5/CardputerADV z prawdziwym UART po zbudowaniu właściwego firmware. Żadnego z tych wyników nie wywnioskowano z testów hostowych.
- Po zakończeniu prac w obu repozytoriach klientów utworzono lokalne branche `defence` bez commitu. `development` pozostał na dotychczasowym commicie; wszystkie modyfikacje, usunięcia i nowe pliki przeszły razem z bieżącym katalogiem roboczym i pozostają niestage’owane. Sam branch nie utrwala niestage’owanych plików: przełączenie branchy bez commitu lub stash może przenieść je z powrotem.
