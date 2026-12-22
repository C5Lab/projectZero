# Kontrakt UART `defense` dla Tab5 i CardputerADV

Stan implementacji: 22.12.2026, branch `defense`. Linie mają zakończenie CRLF.
Testy hostowe i build firmware nie zastępują próby UART na urządzeniu.

## Polecenia

```text
defense start
defense start --only 1 [2 ...]
defense start --only 1 [2 ...] --active
defense status
defense stop
```

`defense start` bez `--only` nie wymaga wcześniejszego skanu. Słucha BSSID
na dozwolonych kanałach `NON_DFS` z bieżącej polityki kraju/pasma.
`TARGETS=0` oznacza brak filtra BSSID, a nie brak kanałów. `--only` wymaga
aktualnej, zakończonej listy `scan_networks`. Indeksy zaczynają się od 1;
wybrane BSSID i SSID są kopiowane na początku sesji. Obce beacony są używane
wyłącznie do porównania SSID evil twin. Bez `--only` nie istnieje zaufany
baseline SSID dla tego detektora.

`--active` jest poprawne tylko po `--only`. Umożliwia najwyżej dwie próby
syntetycznego PMKID-M1 na sesję po trzech deauth w odstępach 1–5 s oraz
PMKID/M1 tego samego BSSID w ciągu 5 s; wymaga zgodnego kanału, aktualnej
sesji i wybranego AP WPA2-PSK/CCMP. Sam `evil_twin_suspect` nie uruchamia
transmisji ani żądań. Brak akcji portalowej/HTTP.

`ARMED ... ACTIVE=1` oznacza gotowość warunkowej bramki, nie próbę TX.
Sekwencja deauth musi zmieścić się w 10 s; burst poniżej 1 s jest ignorowany.
M1 musi zawierać PMKID i adres klienta, a od niego oraz ostatniego deauth do
decyzji może minąć najwyżej 5 s. Dwa alerty `deauth_flood` nie zastępują
tych warunków. Pełny opis i wynik prób na własnym AP zawiera
[manual JanOS](komendy-defensywne-janos.md#wabik).

## Linie odpowiedzi

Po udanym starcie:

```text
[DEFENSE] ARMED TARGETS=1 ONLY=1 ACTIVE=0
```

Alert lub zdarzenie:

```text
[DEFENSE] ALERT SOURCE=twin TYPE=evil_twin_suspect BSSID=02:11:22:33:44:55 CH=6 SEVERITY=warn
[DEFENSE] EVENT SOURCE=csa TYPE=csa_target_seen BSSID=02:11:22:33:44:55 CH=11 SEVERITY=info LISTEN_MS=310 RX_DROPS=0
[DEFENSE] ALERT SOURCE=pmkid TYPE=pmkid_half_handshake BSSID=02:11:22:33:44:55 CH=6 SEVERITY=warn LISTEN_MS=2000 RX_DROPS=0
```

`SOURCE` należy do: `deauth`, `csa`, `wps`, `sae`, `trust`, `twin`, `pmkid`.
`TYPE` to stały token z detektora. Klient powinien zachować nieznane wartości
`SOURCE`/`TYPE` jako zwykłą obserwację, bez dorabiania diagnozy. `ALERT`
oznacza sygnał wymagający uwagi, nie potwierdzenie sprawcy ani podatności.
`SEVERITY` to `info`, `warn` lub `alert`. `CH` jest kanałem ramki lub
obserwacji docelowej. `LISTEN_MS` i `RX_DROPS` są opcjonalne i dotyczą
werdyktów opartych na braku ramki (`csa_*`, `pmkid_*`).

Interpretacja wybranych typów:

| TYPE | Znaczenie |
| --- | --- |
| `evil_twin_suspect` | Podobny SSID na obcym BSSID; tożsamość AP niepotwierdzona. |
| `csa` | Odebrana zapowiedź zmiany kanału; `CH` to kanał źródłowy. |
| `csa_redirect_empty` | Brak beacona celu po co najmniej trzech interwałach nasłuchu bez lokalnych strat RX. |
| `csa_target_seen` | Beacon docelowego BSSID odebrano na kanale `TO`. |
| `csa_unverified` | Czas, kanał, tune lub RX nie pozwalają ocenić braku beacona. |
| `sae_commit_flood` / `sae_token_burst_suspect` | Obserwowane tempo Commit lub odpowiedzi anti-clogging; bez diagnozy DragonDrain. |
| `wps_pin_brute_suspect` | Trzy kompletne M1–M4→NACK; nie potwierdza Pixie Dust ani złamania PIN. |
| `pmkid_half_handshake` | M1 z PMKID bez dopasowanego M2 przy pełnym oknie nasłuchu; podejrzenie, nie przypisanie ataku. |
| `pmkid_m2_seen` / `pmkid_unverified` | M2 odebrano / nie ma podstaw do oceny braku M2. |

Status ma stały prefiks i pola liczbowe:

```text
[DEFENSE] STATUS RUNNING=1 STOPPING=0 RX=18 FILTERED=0 DEAUTH=0/0 CSA=0/1 WPS=0/0 SAE=0/0 TRUST=0/0 TWIN=0/0 PMKID=0/0 SAE_COMMIT_PS_X10=0 SAE_TOKEN_PS_X10=0 RX_DROPS=0 OUTPUT_FAIL=0 CHANNELS=11 DWELL_MS=300 CH=6 TUNE_FAIL=0 TX_ATTEMPTS=0 TX_ACCEPTED=0 TX_FAILED=0
```

Każda para `SOURCE=A/E` to liczba wyemitowanych ALERT/EVENT. `RX` liczy
ramki przyjęte do rdzenia, `FILTERED` ramki spoza `--only`. `RX_DROPS`
liczy lokalną utratę w puli i kolejce; nie mierzy ramek wysłanych podczas
nasłuchu innego kanału. `SAE_*_PS_X10` jest tempem razy 10 (np. 12 = 1,2/s).
`TX_ATTEMPTS` liczy wywołania hooka TX, `TX_ACCEPTED` tylko akceptację API
sterownika, `TX_FAILED` odmowę lub błąd. Żadne z tych pól nie dowodzi
faktycznej emisji ani odebrania ramki.

Linia akcji, wyłącznie przy `--active` i spełnionych warunkach:

```text
[DEFENSE] ACTION TYPE=decoy_pmkid_m1 BSSID=02:11:22:33:44:55 CH=6 OUTCOME=tx_accepted
```

`OUTCOME=tx_accepted` oznacza, że API przyjęło ramkę, a nie sukces obrony.
`tx_failed` oznacza odmowę/błąd w próbie. Klient nie powinien syntetyzować
rekordu ACTION z samego ALERT.

W trzech sesjach użytkownika z `--active` na własnym `TP-Link_0E90` JanOS
potwierdził ARMED i zgłosił alerty deauth, ale Tab5 odczytał
`TX API=0/0/0` i nie odebrał ACTION. Na tym AP wabik nie został uruchomiony;
logi nie rozstrzygają, który wewnętrzny warunek nie zaszedł.

Zakończenie i odmowa:

```text
[DEFENSE] STOPPED OUTCOME=stopped
[DEFENSE] REJECTED OUTCOME=busy
```

`REJECTED OUTCOME=invalid` dotyczy składni/indeksów. Start może też zwrócić
`STOPPED OUTCOME=invalid`, `busy`, `timeout`, `restore_failed` lub
`output_failed` po rozpoczęciu przygotowań. `STOPPING=1` oznacza sprzątanie
w toku; przy niepewnym cleanup zachowaj ekran „zatrzymywanie” i pozwól
ponowić `defense stop`. Globalne `stop` również zatrzymuje sesję `defense`.
Nie zakładaj poprawnego startu z samego echa polecenia: czekaj na `ARMED`.

Starszy firmware może nie mieć komendy `defense`. Klient powinien pokazać
„firmware nie obsługuje defense” po jawnym błędzie konsoli lub timeout,
nie wysyłać automatycznie usuniętych komend `deauth_detector_v2`,
`wifi_shield`, `wps_guard`, `sae_guard`, `wifi_trust`. Samodzielny stary
`deauth_detector`, BLE follower, `client_isolation_audit` i `router_audit`
pozostają osobnymi funkcjami.
