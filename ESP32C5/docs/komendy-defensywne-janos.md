# Komendy defensywne JanOS na ESP32-C5

Aktualny kontrakt UART `defense` dla firmware i klientów jest w
[defense-uart-contract.md](defense-uart-contract.md). Poniżej opisano
interpretację wyników i zachowane osobne funkcje. Testy hostowe i build
firmware nie potwierdzają działania na urządzeniu ani emisji RF.

## Spis treści

- [Sesja `defense`](#defense)
- [Detektory i granice dowodu](#detektory)
- [Aktywny wabik](#wabik)
- [Stary `deauth_detector`](#deauth)
- [BLE follower](#ble)
- [Audyt izolacji](#izolacja)
- [Audyt routera](#router)
- [Słownik](#slownik)

<a id="defense"></a>
## Sesja `defense`

```text
defense start
defense start --only <indeks> [indeks ...]
defense start --only <indeks> [indeks ...] --active
defense status
defense stop
```

Bez `--only` start nie wymaga skanu, a sesja hopuje po kanałach `NON_DFS`
wynikających z aktualnej polityki kraju/pasma. `--only` wymaga ukończonego
`scan_networks` i kopiuje wybrane BSSID/SSID. Obce beacony przechodzą wtedy
wyłącznie do porównania evil twin. Pierwszy usłyszany beacon nie tworzy
zaufanej listy SSID. Globalne `stop` woła `defense_stop` przed innymi
zmianami radia. Niepewne sprzątanie zachowuje lease; można ponowić `stop`.

Po starcie czekaj na `[DEFENSE] ARMED`, a nie na echo polecenia. `status`
drukuje `RUNNING`, `STOPPING`, liczby ALERT/EVENT na źródło, `RX_DROPS`,
`CHANNELS`, `DWELL_MS`, `CH`, `TUNE_FAIL` i liczniki prób TX. Wynik
`RX_DROPS=0` dotyczy lokalnej puli i kolejki; nie dowodzi, że JanOS słyszał
ramki wysłane podczas nasłuchu innego kanału.

<a id="detektory"></a>
## Detektory i granice dowodu

| SOURCE | Co jest obserwowane |
| --- | --- |
| `deauth` | Liczba deauth/disassoc per BSSID w oknie 10 s. |
| `csa` | Ogłoszenie CSA oraz beacon celu na `TO` lub jego brak po zmierzonym czasie nasłuchu. Brak czasu, tune lub strata RX daje `csa_unverified`. |
| `wps` | Poprawność koperty WSC i trzy kompletne M1–M4→NACK per para AP/STA. `wps_pin_brute_suspect` nie oznacza Pixie Dust. |
| `sae` | Poprawność SAE, obserwowane tempo Commit i odpowiedzi anti-clogging. Nie jest to diagnoza DragonDrain. |
| `trust` | Zmiana profilu znanego BSSID względem pasywnie widzianego profilu. |
| `twin` | Podobny SSID na obcym BSSID względem jawnych celów `--only`; to podejrzenie, bez potwierdzenia tożsamości AP. |
| `pmkid` | M1 z PMKID oraz M2 o tym samym replay. Alert o braku M2 wymaga 2 s ciągłego RX na kanale bez strat. |

Wiersz `[DEFENSE] ALERT|EVENT` zawiera `SOURCE`, `TYPE`, `BSSID`, `CH` i
`SEVERITY`. Werdykty CSA/PMKID dodają `LISTEN_MS` i `RX_DROPS`. `ALERT`
jest obserwacją wymagającą uwagi, bez przypisania sprawcy. Hostowe testy
`test_evil_twin_core.py`, `test_defense_csa.py`, `test_defense_sae.py`,
`test_defense_wps.py`, `test_defense_pmkid.py` oraz `test_defense_session.py`
sprawdzają algorytmy i przebieg sesji. Zachowanie sterownika i RF wymaga
oddzielnej próby na własnym sprzęcie.

<a id="wabik"></a>
## Aktywny wabik

Domyślna sesja jest pasywna. `--active` wymaga `--only`, ukończonego skanu i
jawnie wybranego AP WPA2-PSK/CCMP. Odpowiedź `ARMED ... ACTIVE=1` potwierdza
start sesji, ale nie oznacza, że wabik wykonał próbę TX.

Worker może zarezerwować próbę tylko wtedy, gdy dla tego samego BSSID i
kanału odebrał co najmniej trzy deauth/disassoc w odstępach **1–5 s** (cała
sekwencja najwyżej 10 s) oraz poprawny EAPOL M1 **z PMKID** i adresem STA.
Od M1 i od ostatniej ramki deauth do decyzji może upłynąć najwyżej 5 s.
Jednorazowy burst z odstępami poniżej 1 s nie przechodzi bramki kadencji.
Cel musi być na aktualnym kanale, a sesja nadal posiadać lease radia.
Obowiązują najwyżej dwie próby na sesję i 60 s przerwy dla tego samego AP.
Sama liczba alertów `deauth_flood` nie steruje wabikiem: dwa alerty oznaczają
dwa okna przekroczenia progu detektora, a nie spełnienie bramki kadencji i M1.

Po spełnieniu bramki worker buduje syntetyczną ramkę AP→STA `PMKID-M1` z
losowym PMK, nonce i replay counter, po czym wywołuje `esp_wifi_80211_tx`.
To nie jest prawdziwy handshake własnego AP ani mechanizm zatrzymywania
nadajnika deauth. `defense stop` blokuje wybór nowych prób. Rekord
`[DEFENSE] ACTION` i liczniki `TX_ATTEMPTS/TX_ACCEPTED/TX_FAILED` opisują
próbę na API sterownika; `OUTCOME=tx_accepted` nie potwierdza emisji RF,
odbioru ani skutku. `PMKID=0/0` w statusie oznacza zero alertów/zdarzeń tego
detektora, nie liczbę wszystkich odebranych M1. Brak `ACTION` przy
`TX_ATTEMPTS=0` oznacza, że do wywołania TX nie doszło. Status nie pokazuje
jeszcze, który wewnętrzny warunek bramki odrzucił kandydata.

**Wynik prób użytkownika na własnym AP (22.12.2026).** W dwóch sesjach
`--active` na `TP-Link_0E90` JanOS potwierdził `ACTIVE=1` w rekordzie
`ARMED TARGETS=1 ONLY=1 ACTIVE=1` i zgłosił po dwa `deauth_flood`.
W trzeciej sesji z próbą PMKID,
a następnie AutoDeauth, zgłosił trzy takie alerty. We wszystkich trzech
sesjach Tab5 pokazał `TX API=0/0/0` i nie odebrał rekordu `ACTION`: wabik
**nie uruchomił nawet próby TX**. WiFit3 pokazał M1 z `PMKID✗`, a osobna
próba PMKID na tym AP zwróciła `No PMKID in M1`. To jest wskazówka dotycząca
bramki M1, lecz log WiFit3 nie zawiera wszystkich ramek widzianych przez
JanOS; bez telemetrii bramki nie da się ustalić dokładnego powodu braku
akcji. Handshake uzyskany przez WiFit3 nie dowodzi skuteczności wabika ani
przyspieszenia przechwycenia. Szczegóły obu scenariuszy zapisano w
[statusie prób D09](plan-naprawy-status.md).

`evil_twin_suspect` nie uruchamia żadnych żądań do portalu; funkcja
portalowa jest wyłączona decyzją D10, a D10b pozostaje zablokowany.

<a id="deauth"></a>
## Stary `deauth_detector`

Stary `deauth_detector` pozostaje osobną komendą z własnym callbackiem,
kolejką i wierszem `[DEAUTH]`. `deauth_detector_v2`, `DEAUTH_FORENSIC/1`
oraz osobne komendy Shield/Guard/Trust usunięto z powierzchni firmware.
Zachowanie starej komendy sprawdza `python tests/test_deauth_detector_watch.py`.

<a id="ble"></a>
## `start_antisurveillance` i `set_antisurv_sensitivity`

JanOS kojarzy reklamy BLE z pozycjami **własnego odbiornika GPS**. `travel` opisuje, jak daleko od pierwszej znanej pozycji odbiornika ponownie widziano dany adres. Odległość urządzenia BLE od JanOS pozostaje nieznana.

```text
start_antisurveillance
set_antisurv_sensitivity <low|med|high>
stop
```

### Jak powstaje historia adresu

1. Start sprawdza, czy nie trwa już ta sesja, wardrive, skan BT lub BLE spam. Uruchamia NimBLE i wybrane źródło pozycji. `antisurv_task` zeruje liczniki i uruchamia skan. Błąd startu skanu kończy zadanie.
2. Funkcja obsługi BLE pomija adresy z listy wykluczeń wardrive. Dla nowego wpisu ustawia `as_first_us = as_last_us`, zeruje dystans i znacznik alertu. Przy kolejnych reklamach aktualizuje RSSI oraz `as_last_us`.
3. Jeżeli pozycja GPS jest poprawna, pierwsza taka obserwacja ustala punkt początkowy. Późniejsze wywołania `gps_distance_meters` porównują ten punkt z aktualną pozycją. Kod zachowuje większą z dotychczasowej i nowej odległości.
4. Bez pozycji nadal biegnie czas obecności adresu. Początek pomiaru czasu i początek pomiaru odległości mogą więc wypaść w różnych chwilach.

### Kiedy pojawia się `[FOLLOWER]`

Mniej więcej co 3 s `antisurv_evaluate_and_alert` pomija wpisy już oznaczone, bez pozycji początkowej lub niewidziane od ponad 30 s. Następnie wymaga jednoczesnego osiągnięcia progów czasu i dystansu. Czas to całkowite sekundy z `(as_last_us − as_first_us) / 1 000 000`. Przerw między reklamami kod nie odejmuje.

| Czułość | Minimalny czas | Próg dla największej odległości od początku | Adresy z ustawionym `addr[0] & 0x02` |
| --- | ---: | ---: | --- |
| `low` | 300 s | 1000 m | pomijane |
| `med`, domyślna | 180 s | 500 m | pomijane |
| `high` | 120 s | 300 m | uwzględniane |

Test bitu adresu to heurystyka implementacji. Nie ustala tożsamości urządzenia po zmianie adresu. `set_antisurv_sensitivity` zapisuje ustawienie w NVS. Funkcja oceniająca odczytuje je ponownie przy każdym przebiegu.

**Przykład.** Dla adresu dopuszczonego w `med` kolejne odległości od początku wynoszą 0, 520 i 80 m. Po 185 s od pierwszej do ostatniej obserwacji, przy świeżym odbiorze, wynik to `seen=185s travel=520m`. Powrót w pobliże startu nie zmniejsza maksimum. Nawet dwie oddzielne wizyty w tym samym miejscu mogą dać mylący wynik.

Wiersz zawiera MAC, nazwę, typ `AirTag`, `SmartTag` lub `device`, ostatni RSSI, czas i dystans zaokrąglony do metrów. Po wydruku kod ustawia `as_alerted`, sygnalizuje zdarzenie przez OLED i LED. Ekran stanu odświeża się co 2 s. `stop` kończy skan i wypisuje liczbę urządzeń oraz oznaczonych wpisów.

### Jak to przetestować

Użyj własnego nadajnika BLE ze stałym adresem i odbiornika z poprawną pozycją GPS. Dla `med` wybierz adres dopuszczany przez filtr opisany w tabeli. Zapisuj czas konsoli i pozycje odbiornika.

1. Ustaw `set_antisurv_sensitivity med` i uruchom `start_antisurveillance`. Pozostań w miejscu przez ponad 180 s. Przy poprawnym GPS i dystansie poniżej 500 m sam czas nie powinien wywołać `FOLLOWER`.
2. Przemieść odbiornik i własny nadajnik razem na odległość ponad 500 m w linii prostej od pierwszej pozycji. Utrzymaj odbiór reklam przez kolejny cykl oceny. Oczekuj jednego wpisu dla tego adresu.
3. Wróć w pobliże początku. Nie powinien pojawić się drugi alert dla tego samego wpisu. Zakończ `stop` i porównaj podsumowanie z logiem.
4. W osobnej sesji bez poprawnej pozycji sprawdź brak alertu mimo odbioru BLE. Przy zmianie czułości sprawdź wydruk nowych progów i po restarcie potwierdź zachowanie ustawienia.

**Bodziec i wynik UART.** Zewnętrzny nadajnik BLE powinien reklamować ten sam stały adres przez cały pomiar; przy `med` adres musi przejść filtr `addr[0] & 0x02`. Po co najmniej 180 s obserwacji i przemieszczeniu **JanOS z poprawnym GPS** o co najmniej 500 m od pierwszej pozycji oczekuj jednego `[FOLLOWER] MAC=<adres> ... seen=<czas>s travel=<dystans>m`. `travel` jest odległością przebytej pozycji odbiornika od punktu początkowego, więc samo przesunięcie nadajnika przy nieruchomym JanOS nie spełnia warunku. Kolejne reklamy tego wpisu nie powinny drukować drugiego alertu w tej sesji.

Test wykonuj w kontrolowanych warunkach. Do porównania progów wystarczą własne urządzenia.

### Jak to ulepszyć

Oddzielić czas od pierwszego wykrycia od czasu z potwierdzoną obecnością. Zapisywać najdłuższą przerwę między reklamami, liczbę poprawnych pozycji i wiek ostatniej pozycji. Wydzielić ocenę do funkcji przyjmującej czas i historię obserwacji. W teście porównać ciągłą obecność z dwoma krótkimi spotkaniami oddzielonymi długą przerwą. Oba przebiegi mają taki sam dystans i czas skrajnych próbek, ale powinny mieć różną pewność.

**Kod.** [Obsługa BLE i GPS](../main/main.c) — `cmd_start_antisurveillance`, `antisurv_task`, `antisurv_thresholds`, `antisurv_evaluate_and_alert` oraz aktualizacja `as_max_dist_m` w obsłudze GAP.

<a id="izolacja"></a>
## `client_isolation_audit`

Komenda sprawdza wymianę UDP między JanOS a drugim własnym klientem z uzgodnionym tokenem. Wynik dotyczy tej pary urządzeń, kierunku testu i chwili pomiaru.

```text
client_isolation_audit start <ipv4-peera> <32-znaki-hex-token> [--port <1024..65535>] [--count <1..10>]
client_isolation_audit status
```

### Warunki rozpoczęcia

- Domyślne wartości to port 48731 i 3 próby. Flaga `busy` blokuje drugi równoczesny start.
- Token ma 16 bajtów zapisanych jako 32 cyfry szesnastkowe. Wartość złożona z samych zer jest odrzucana. Kod nadpisuje argument, czyści historię konsoli i na wyjściu zeruje robocze kopie.
- Kod dwukrotnie sprawdza stan połączenia, BSSID, interfejs, lokalny IPv4, maskę i bramę. Zmiana między odczytami przerywa start. Obsługiwane są prefiksy od /1 do /30.
- Drugi klient musi mieć adres unicast w tej samej podsieci. Adres lokalny, brama, adres sieci i rozgłoszeniowy odpadają.

### Jak kod klasyfikuje odpowiedź

`client_isolation_run` dla każdej próby tworzy świeżą wartość losową (nonce). Komunikat JISO/1 ma 52 B. Początkowe 36 B obejmuje identyfikator protokołu, wersję, typ, identyfikator uruchomienia, numer próby i 16 B nonce. Ostatnie 16 B to skrócony wynik HMAC-SHA256. `jiso_decode` porównuje znacznik w stałym czasie, a `jiso_reply_matches` wiąże odpowiedź z konkretnym wyzwaniem.

| Co odebrano | Co robi pętla |
| --- | --- |
| Inny adres źródłowy lub port | Zwiększa `unrelated_datagrams` i nadal czeka. Ten licznik jest osobny od `INVALID`. |
| Oczekiwane źródło, błędny format, uwierzytelnienie lub niedopasowana próba | Zwiększa `INVALID` i nadal czeka w pozostałym czasie. |
| Poprawna odpowiedź bieżącej próby | Zwiększa `VALID`, zapisuje czas od początku próby jako `RTT_MS` i kończy odbiór tej próby. |
| Po wysłaniu brak poprawnej odpowiedzi, bez lokalnego błędu i anulowania | Ustawia `TIMEOUT=1`. Bez zmierzonego RTT pole zawiera `unknown`. |

Ograniczenia wynoszą 10 prób, 32 wywołania odbioru na próbę, 1000 ms na próbę i 15 000 ms na cały przebieg. Pętla dzieli pozostały czas między pozostałe wywołania odbioru, zaokrąglając w górę. Pojedyncze wygaśnięcie oczekiwania na datagram nie musi kończyć próby.

### Interpretacja zakończenia

`[ISO_AUDIT/1] BEGIN` opisuje sesję, `PROBE` pojedynczą próbę, `END` sumy i wynik. Poniżej przykładowy rekord zgodny z formatem UART.

```text
[ISO_AUDIT/1] PROBE SEQ=1 SEND=ok VALID=1 INVALID=1 TIMEOUT=0 RTT_MS=24
```

Pierwsza niedopasowana odpowiedź nie wykluczyła poprawnej w tej samej próbie. `choose_conclusion` wybiera pierwszy pasujący wynik z poniższej listy.

1. `peer_reachable` przy co najmniej jednej uwierzytelnionej odpowiedzi, nawet jeśli inne próby zakończyły się błędem.
2. `local_error` przy błędzie lokalnym bez poprawnej odpowiedzi.
3. `cancelled` po anulowaniu bez wcześniejszego rozstrzygnięcia.
4. `inconclusive_no_reply` w pozostałych przypadkach. Brak odpowiedzi może wynikać z izolacji, niedostępności drugiego klienta lub utraty datagramów.

`status` zwraca ostatni zakończony wynik albo `AVAILABLE=0`. Komenda działa synchronicznie i sprawdza globalne anulowanie. Nie ma podkomendy `client_isolation_audit stop`.

### Jak to przetestować

```sh
python3 -B -m unittest test_client_isolation_core test_client_isolation_runtime
```

Użyj symulowanego drugiego klienta z `client_isolation_runtime_test.c`. Test nie wymaga podawania prawdziwego tokenu ani wysyłania datagramów do sieci.

| Scenariusz | Oczekiwany wynik |
| --- | --- |
| Trzy wysłane próby, brak odpowiedzi, bez błędów lokalnych | `inconclusive_no_reply`. |
| Jedna poprawna odpowiedź na trzy próby | `peer_reachable` także przy dwóch przekroczeniach czasu. |
| Datagram z innego źródła, potem błędna odpowiedź oczekiwanego klienta | Osobne liczniki `unrelated_datagrams` i `invalid_replies`. Żadna wiadomość nie potwierdza osiągalności. |
| Błąd lokalny lub anulowanie po poprawnej odpowiedzi | Pierwszeństwo zachowuje `peer_reachable`. |
| Zatrzymany zegar symulacji | Pętla kończy się w granicach limitu odbiorów. |

Na urządzeniu porównaj `client_isolation_audit status` przed pierwszym pomiarem i po zakończonym pomiarze. Początkowe `AVAILABLE=0` powinno zmienić się na `AVAILABLE=1` z ostatnim wynikiem.

**Próba z drugim klientem.** Podłącz do własnej sieci drugi komputer w tej samej podsieci i uruchom na nim responder JISO/1 z tym samym 16-bajtowym tokenem, portem 48731 oraz poprawnym HMAC-SHA256 i odesłaniem identyfikatora bieżącej próby. W JanOS wykonaj `client_isolation_audit start <IPv4-klienta> <32-znaki-hex-token> --count 3`. Oczekuj `[ISO_AUDIT/1] BEGIN` z adresem peera, co najmniej jednego `PROBE ... SEND=ok VALID=1 ... TIMEOUT=0` i `END ... OUTCOME=peer_reachable`. Wyłącz responder i powtórz: jeśli wszystkie trzy datagramy zostały wysłane bez błędu lokalnego, oczekuj `VALID=0`, `TIMEOUTS=3` i `OUTCOME=inconclusive_no_reply`, nie potwierdzenia izolacji. Zwykły serwer UDP echo nie zastąpi respondera JISO: jego odpowiedź nie przejdzie uwierzytelnienia.

### Jak to ulepszyć

Dodać do `END` i `status` osobne liczby obcych datagramów, błędów lokalnych oraz prób zakończonych wyczerpaniem limitu odbiorów. Przy wyniku bez odpowiedzi wskazać, czy wysłano choć jeden datagram. Sprawdzić, że żaden rekord diagnostyczny nie zawiera tokenu, nonce ani znacznika HMAC.

**Kod i testy.** [CLI i UART](../main/client_isolation_command.c), [JISO](../main/client_isolation_core.c), [pętla prób](../main/client_isolation_runtime.c), [testy wyników](../tests/client_isolation_runtime_test.c).

<a id="router"></a>
## `router_audit`

Raport rozdziela dane o bramie, ocenę tożsamości oraz stan lokalnego katalogu. Każda z tych części może mieć inny poziom kompletności.

```text
router_audit scan passive
router_audit scan standard --owned
router_audit status
router_audit db status
router_audit db verify
router_audit db install [--allow-time-unknown]
```

### Skąd pochodzą dane

`scan passive` czyta lokalny stan połączonej stacji, adres bramy, wpis ARP, dane DHCP i informacje o producencie z OUI. Nie inicjuje zapytań sieciowych. Adres bramy pochodzi z konfiguracji IP. BSSID identyfikuje połączenie radiowe. W sieci z osobnym AP mogą to być różne urządzenia.

`scan standard --owned` oznacza aktywny tryb dla własnej bramy. Wymaga jawnej deklaracji `--owned`. Dane otrzymane z sieci mają ograniczoną długość, a kod nie podąża za przekierowaniami. Wynik częściowy zachowuje informacje o błędach. `scan` oraz weryfikacja i instalacja katalogu używają blokady `busy`.

### Czytanie rekordów `[ROUTER_AUDIT/1]`

| Rekord | Interpretacja |
| --- | --- |
| `EVIDENCE` | Jedno pole z przypisanym źródłem. `SOURCE` wskazuje pochodzenie, `FIELD` rodzaj, `VALUE` treść. Znaki specjalne są kodowane przed wydrukiem. |
| `IDENTITY` | Połączone `VENDOR`, `MODEL` i `FIRMWARE`. Puste pole daje `-`. `CONFLICT` oznacza sprzeczne informacje, `TRUNCATED` ucięcie, `CONFIDENCE` poziom pewności. |
| `CVE` | Informacja z lokalnego katalogu. Zgodność modelu i zgodność tekstu wersji mają różną dokładność. Sam wpis nie potwierdza stanu poprawek urządzenia. |
| `STATUS` | `BUSY` dotyczy komendy. `DB_AVAILABLE`, `SERIAL`, `STALE`, `TIME_UNKNOWN` i `DB_OUTCOME` dotyczą katalogu. `OUTCOME` opisuje wynik operacji. |
| `END` | `MODE`, liczby żądań, błędów i danych źródłowych, pewność, liczniki `CANDIDATES` i `EXACT` oraz końcowy `OUTCOME`. |

**Przykład.** Znany producent z OUI przy `MODEL=-` i `FIRMWARE=-` nie ustala modelu ani wersji. `identity_unknown` oznacza problem z identyfikacją. `catalog_unavailable` dotyczy dostępu do katalogu. `no_catalog_match` oznacza brak dopasowania w użytej bazie. Żaden z tych wyników nie potwierdza bezpieczeństwa routera.

### Cykl życia katalogu

- `status` czyta stan komendy i ostatni wynik. `db status` odczytuje metadane bazy. `TIME_UNKNOWN=1` oznacza brak wiarygodnego czasu do oceny świeżości.
- `db verify` sprawdza format, skrót, podpis, zaufany klucz, okres ważności, numer seryjny i pojemność. `unknown_key` oznacza brak rozpoznanego klucza. `bad_signature` oznacza błąd weryfikacji podpisu. `rollback` sygnalizuje próbę cofnięcia wersji.
- `db install` publikuje zweryfikowany katalog z użyciem wersji roboczej i kopii zapasowej. `--allow-time-unknown` dopuszcza brak wiarygodnego zegara i zachowuje informację o tym stanie. `published_uncertain` oznacza niepotwierdzoną trwałość publikacji, `recovery_failed` niepowodzenie odzyskiwania.

### Jak to przetestować

```sh
python3 -B -m unittest test_router_audit_wire
```

1. Porównaj `router_audit status` i `router_audit db status`. Sprawdź oddzielnie zajętość komendy, dostępność katalogu oraz stan czasu. Sam odczyt nie powinien zmienić numeru seryjnego.
2. Na własnym urządzeniu połączonym z siecią uruchom `router_audit scan passive`. W `END` oczekuj `REQUESTS=0`. Brak modelu przy dostępnych danych producenta jest dopuszczalny.
3. Na testowej kopii katalogu porównaj `db status` przed `router_audit db verify` i po nim. Weryfikacja nie powinna instalować nowej wersji. Do sprawdzenia błędów formatu UART użyj `unchanged_on_failure` w teście hostowym. Zbyt mały bufor powinien pozostać bez zmian.
4. Dla trybu aktywnego i instalacji katalogu sprawdzaj obsługę wyniku na zapisanych rekordach lub atrapach. Rozdziel przypadki `partial`, `unknown_key` i `published_uncertain`. Test odczytu raportu nie wymaga zmiany aktywnego katalogu.

**Próba na własnym routerze.** Połącz JanOS z testową siecią i z panelu routera odczytaj adres bramy, MAC/BSSID, producenta i — jeśli jest dostępna — wersję oprogramowania. Uruchom `router_audit scan passive`. W konsoli oczekuj `[ROUTER_AUDIT/1] END MODE=passive REQUESTS=0`; rekordy `EVIDENCE` powinny wskazywać źródło pól, a `IDENTITY` może mieć `MODEL=-` lub `FIRMWARE=-`, gdy router ich nie ujawnia. Na własnej bramie uruchom osobno `router_audit scan standard --owned` i porównaj `END MODE=standard`, `REQUESTS`, `ERRORS` oraz `OUTCOME` z faktycznie dostępnymi usługami testowymi. Brak identyfikacji modelu lub dopasowania w lokalnym katalogu nie oznacza braku podatności.

### Jak to ulepszyć

Dodać do podsumowania pochodzenie każdego pola tożsamości i wyraźnie oznaczyć brak danych, konflikt oraz ucięcie tekstu. W `db status` pokazywać osobno wynik ostatniej weryfikacji i numer aktualnie używanej wersji. W teście odrzuconego pliku operator powinien nadal widzieć, która poprzednia wersja pozostała aktywna.

**Kod i testy.** [Dyspozytor](../main/router_audit.c), [źródła danych](../main/router_audit_core.c), [format wyników](../main/router_audit_wire.c), [zarządzanie katalogiem](router-cve-catalog.md), [testy UART](../tests/router_audit_wire_test.c).

<a id="slownik"></a>
## Słownik i granice weryfikacji

| Skrót | Znaczenie |
| --- | --- |
| AP / STA | Punkt dostępowy / stacja kliencka. |
| SSID / BSSID | Nazwa sieci / sześciobajtowy identyfikator AP. |
| RX / TX | Odbiór / nadawanie; liczniki lokalne nie zastępują pomiaru RF. |
| WPS / WSC / EAPOL | Wi-Fi Protected Setup / Wi-Fi Simple Configuration / przenoszenie EAP w sieci lokalnej. |
| SAE / PMKID | Wymiana WPA3 / identyfikator klucza PMK. |
| TU | Jednostka 1024 µs używana przy interwale beaconów. |
| BLE / NVS / UART | Bluetooth Low Energy / trwały magazyn ustawień / konsola szeregowa. |

Testy hostowe potwierdzają tylko wykonanie logiki na komputerze. Build
potwierdza kompilację firmware. Działanie radia, ciągłość odbioru,
transmisja i komunikacja z klientami wymagają osobnych prób na urządzeniach.
