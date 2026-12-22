# Komendy defensywne JanOS na ESP32-C5

JanOS widzi ruch na kanale, na którym w danej chwili pracuje odbiornik. Między odebraniem ramki a wydrukiem na UART kod może ją odrzucić, doliczyć do istniejącego stanu albo połączyć z wcześniejszą obserwacją. Ten dokument opisuje te decyzje i pokazuje, co można wywnioskować z wyniku.

**Przykład.** Wpis `[CSA] RX: 6 | TO: 36` oznacza, że na kanale 6 odebrano zapowiedź przejścia na 36. Żeby stwierdzić, czy AP rzeczywiście tam pracuje, potrzebna jest osobna obserwacja. Sam parser kończy pracę po odczytaniu ogłoszenia.

## Spis treści

| Rozdział | Pytanie |
| --- | --- |
| [Odbiór i sesje](#odbior) | Kto steruje radiem i gdzie mogą zginąć obserwacje? |
| [WPS Guard](#wps) | Jak kod sprawdza długość wiadomości rozbitej na fragmenty? |
| [SAE Guard](#sae) | Jak kojarzy Commit z Confirm i liczy serie? |
| [Wi-Fi Trust](#trust) | Jak tworzy i porównuje profile AP? |
| [Detektory DEAUTH](#deauth) | Co różni obie wersje i co trafia do raportu? |
| [CSA i ECSA](#csa) | Jak z bajtów ramki powstaje wpis o zmianie kanału? |
| [Trace i Defence](#trace) | Kiedy radio pozostaje na jednym kanale i co oznacza wynik odpowiedzi? |
| [Wi-Fi Shield](#shield) | Jak powstaje kampania i jak czytać pomiary AP? |
| [BLE i GPS](#ble) | Co oznaczają czas i dystans w `FOLLOWER`? |
| [Audyt izolacji](#izolacja) | Co potwierdza odpowiedź drugiego klienta? |
| [Audyt routera](#router) | Jak czytać dane o bramie i stan katalogu? |
| [Słownik i weryfikacja](#slownik) | Co oznaczają skróty i co sprawdzają testy? |

<a id="odbior"></a>
## Odbiór i sesje

### Jak korzystać z testów

Polecenia `python3` uruchamiaj na komputerze z katalogu `tests`. Z katalogu głównego projektu przejdź do niego raz przez `cd tests`. Potrzebujesz Pythona 3 i kompilatora C. Część testów Shield używa opcji linkera GNU `--wrap`. Najprościej uruchomić je w Linuksie lub WSL. Domyślny linker macOS nie obsługuje tej opcji.

Wynik `OK` dotyczy uruchomionych testów hostowych. Kroki z konsolą JanOS opisują oddzielne próby na sprzęcie. Przykładowy indeks `1` zastąp indeksem własnego AP z aktualnego skanu. Przed kolejnym scenariuszem zakończ poprzednią sesję i zachowaj jej log.

W każdym rozdziale **Jak to przetestować** dotyczy obecnego kodu. **Jak to ulepszyć** opisuje propozycje oraz kryteria ich sprawdzenia po wdrożeniu. Nazwy dodatkowych pól i proponowane wyniki nie są częścią obecnego UART.

Próby radiowe wykonuj na własnym AP i własnych klientach, z JanOS ustawionym w zasięgu testowego nadajnika. Przed każdą próbą zrób `scan_networks`, zapisz BSSID i kanał celu, a przykładowy indeks `1` zastąp aktualnym indeksem. Zewnętrzny generator ramek lub drugi AP powinien podawać w logu, co rzeczywiście nadał; brak wpisu JanOS bez takiego potwierdzenia nie rozstrzyga, czy zawiódł detektor, odbiór czy strojenie kanału. Zachowuj cały wiersz UART — wartości RSSI, czasu i adresów zależą od próby.

Przykładowe narzędzia to ESP8266 Deauther dla DEAUTH, drugi AP skonfigurowany przez `hostapd` dla wariantu Evil Twin oraz Scapy z kartą obsługującą nadawanie ramek 802.11 dla WPS, SAE i CSA. Nazwa narzędzia nie jest częścią wyniku JanOS; liczą się nadane ramki i ich BSSID, kanał oraz pola.

### Wybór celu

Indeks `1` oznacza pierwszy rekord ukończonego `scan_networks`. Przy `--only` kod kopiuje dane wybranych AP na początku sesji. Późniejsze nadpisanie listy skanowania nie przesuwa filtra na inny AP. Dwa AP o tym samym SSID mogą mieć różne BSSID.

| Polecenie bez listy celów | Skąd bierze cele i kanały |
| --- | --- |
| `wps_guard start`, `sae_guard start` | Z ukończonego skanu. Błąd wyboru celu przerywa start. |
| `wifi_trust baseline capture`, `wifi_trust monitor` | Wszystkie odbierane BSSID na aktualnym kanale. Bez nowego skanu. |
| `deauth_detector`, `deauth_detector_v2` | Skan startowy i przeskakiwanie między kanałami. |
| `wifi_shield start` | Ograniczony skan po zarezerwowaniu radia. |

Guard, Trust z `--only` i Shield obserwują jeden wybrany kanał stale albo zmieniają kanał co 250 ms. Plan usuwa powtórzenia kanałów. Dla trzech AP na kanałach 1, 1 i 6 pełny obrót zajmuje nominalnie 500 ms. Przez część tego czasu odbiornik nie słyszy żadnego z dwóch AP na kanale 1. Przy nieudanym strojeniu plan ponawia próbę na bieżącej pozycji.

### Od sterownika do modułu

1. Profil uzyskuje wyłączny dostęp do radia. Shield używa właściciela `SHIELD`, Guard, Trust i detektor V2 używają `SECURITY_MONITOR`. Starszy detektor ma własną ścieżkę odbioru.
2. `wifi_security_promiscuous_callback` sprawdza klasę pakietu i maskę odbioru sesji. Sterownik wlicza cztery bajty FCS do `sig_len`. Kod odejmuje je przed przekazaniem danych MAC. Samo odjęcie nie weryfikuje sumy kontrolnej.
3. Numer generacji wiąże zgłoszenie z konkretnym uruchomieniem monitora. Dzięki temu opóźniona ramka poprzedniej sesji nie zostaje przypisana nowej.
4. Dalsza droga zależy od profilu.

| Ścieżka | Co zostaje po powrocie z funkcji odbioru |
| --- | --- |
| Zwykła kolejka Guard, Trust i dłuższych ramek Shield | Kopia do 1536 bajtów w jednym z 8 buforów, czas, kanał, RSSI i generacja. Kolejka przechowuje indeks bufora. |
| Krótkie zdarzenia Shield | Osobna kolejka 24 rekordów z maksymalnie 64 bajtami danych. Kod może już w funkcji odbioru rozpoznać krótki CSA. |
| V2 | `borrowed_receive` przekazuje tymczasowy widok danych do `deauth_detector_capture_packet`. Detektor zapisuje własny rekord, zanim sterownik odzyska bufor. |

Zadanie `security_worker` pobiera ograniczoną partię z kolejki, wywołuje obsługę Shield i funkcję okresową profilu. `dropped_pool` oznacza brak wolnego bufora, `dropped_queue` brak miejsca w kolejce. Guard sumuje je w `RX_DROPS`. Osobno liczy brak miejsca w tablicach analizy i błędy wypisywania. Brak strat lokalnych nie mówi, ile ramek wysłano na innych kanałach.

### Co robi `stop`

Stan dzierżawy przechodzi przez `PREPARING → RUNNING → CLEANUP → IDLE`. Kod blokuje nowe zgłoszenia, odłącza funkcję odbioru i wyłącza tryb promiscuous. Zadanie kończy obsługę już przyjętych danych. Koordynator czeka na zakończenie zadania, przywraca filtr i kanał, kończy generację i zwalnia radio.

Jeśli nie uda się potwierdzić zakończenia zadania, przywrócenia radia lub zwolnienia dzierżawy, właściciel zachowuje stan `QUARANTINED`. Ponowne `stop` może dokończyć operację. W Shield trzeba też zamknąć nadawanie i opróżnić kolejkę wyników.

### Jak to przetestować

```sh
python3 -B -m unittest test_wifi_security_runtime test_wifi_security_frame
```

1. Po `scan_networks` wybierz własny AP. Uruchom `wps_guard start --only 1`, jeśli ma indeks 1. Sprawdź `wps_guard status` i spróbuj uruchomić `sae_guard start --only 1`.
2. Druga sesja powinna zostać odrzucona. Pierwsza powinna nadal odpowiadać na `status`. Zatrzymaj ją przez `wps_guard stop`, uruchom SAE ponownie i zakończ `sae_guard stop`.
3. Na hoście sprawdź też ścieżkę błędu przywracania filtra. Dopóki sprzątanie się nie uda, kolejny właściciel nie powinien przejąć radia.

**Próba z drugim urządzeniem.** Na własnym AP uruchom zwykłą próbę dołączenia klienta przez WPS, gdy aktywny jest `wps_guard start --only 1`. Po odrzuconym starcie SAE sprawdź, że `wps_guard status` nadal drukuje `[WPS_GUARD/1] STATUS` z `RUNNING=1` i rosnącym licznikiem odbioru, jeśli JanOS słyszy wymianę. Sam poprawny fragment WPS nie musi utworzyć wiersza zdarzenia. Po `wps_guard stop` uruchom `sae_guard start --only 1` i próbę dołączenia własnego klienta WPA3; oczekuj `[SAE_GUARD/1] STATUS`, a nie jednoczesnego działania obu monitorów.

### Jak to ulepszyć

Dodać do `status` właściciela radia, generację, ostatni zakończony krok sprzątania i maksymalne zajęcie kolejki. Przy nieudanym `stop` dałoby się odróżnić oczekiwanie na zadanie od błędu przywracania kanału. Po ponownej próbie sprawdzić, czy generacja zmienia się dopiero przy nowym starcie.

**Kod i testy.** [Integracja sterownika](../main/main.c) — `security_shield_submit` i `security_worker`, [kolejki](../main/wifi_security_runtime.c), [dekoder](../main/wifi_security_frame.c), [dzierżawa](../components/janos_wps/janos_radio_lease.c), [plan kanałów](../main/wifi_shield_channel.c), [testy sesji](../tests/test_wifi_security_runtime.py).

<a id="wps"></a>
## `wps_guard`

Monitor sprawdza, czy fragmenty obserwowanej wiadomości WPS są ze sobą zgodne. Nie uczestniczy w wymianie EAP i nie wysyła potwierdzeń fragmentów.

```text
wps_guard start
wps_guard start --only <indeks> [indeks ...]
wps_guard status
wps_guard stop
```

### Co rozpoznaje dekoder

`wps_guard_decode_fragment` otrzymuje zdekodowaną ramkę danych. Szuka jawnego EAPOL w wersji 1–3, a w nim EAP Request lub Response typu Expanded (254). Sprawdza identyfikator organizacji WFA, typ producenta 1, zgodność długości EAP i EAPOL oraz kod operacji WSC z zakresu 1–6.

Obie długości z pól EAPOL i EAP muszą być równe liczbie bajtów EAPOL pomniejszonej o 4 B nagłówka. W widoku rozpoczynającym się od EAPOL bajt 5 zawiera identyfikator EAP, bajt 16 kod operacji, a bajt 17 flagi WSC. Bit 0 oznacza dalsze fragmenty, bit 1 obecność całkowitej długości wiadomości. W drugim przypadku dwa kolejne bajty przechowują długość w kolejności sieciowej. Dane zaczynają się wtedy od pozycji 20, w pozostałych przypadkach od 18. Pozycje liczymy od zera.

### Jak kod liczy fragmenty

Kluczem jest trójka `(BSSID, stacja, kierunek)`. Odpowiedź AP nie zwiększa sumy danych wysłanych przez stację. Osiem wpisów przechowuje liczniki, czas i opis ostatniego fragmentu z niekryptograficznym skrótem danych. Kod nie składa pełnej wiadomości w pamięci.

| Sytuacja | Decyzja |
| --- | --- |
| Pierwszy fragment zapowiada następne | Musi podawać długość większą od bieżącej porcji i nie większą niż 4096 B. Kod zajmuje wolny wpis. |
| Ostatni fragment z tym samym EAP ID, operacją, flagami, deklaracją, rozmiarem i skrótem danych | Zwiększa licznik powtórzeń i odświeża czas. Suma bajtów i liczba fragmentów pozostają bez zmian. |
| Nowy fragment | Kod dodaje długość danych. Sprawdza konflikt identyfikatora EAP z inną zawartością, zmianę operacji i powtórzenie pola długości. |
| Ustawiona flaga dalszych fragmentów przy zerowej porcji | `empty_more_fragment` kończy sekwencję. |
| Suma przekracza deklarację | `observed_exceeds_declared` kończy sekwencję już przy przekroczeniu. |
| Ostatnia porcja | Jeśli jest deklaracja, suma musi być jej równa. Niedobór daje `final_length_mismatch`. Pojedyncza wiadomość bez deklaracji może zakończyć się poprawnie. |
| Brak aktywności | `wps_guard_expire` zwalnia wpis po **ponad** 5000 ms. Dokładnie 5000 ms jeszcze nie wystarcza. |

**Przykład.** Pierwsza porcja ma 80 B i zapowiada 200 B. Po jej identycznym powtórzeniu stan to 80 B, jeden fragment i jedno powtórzenie. Ostatnie 100 B daje 180 B, czyli brakuje 20 B. Kod zgłasza `final_length_mismatch` i czyści wpis. Przy ostatnich 120 B zwiększyłby licznik zakończonych wiadomości.

### Co trafia na UART

`[WPS_GUARD/1] EVENT` zawiera adresy, kierunek, kanał, RSSI, operację, liczby fragmentów i powtórzeń, obie długości, czas, powód i wagę. Zakończenie poprawnej wiadomości oraz retransmisja są widoczne w licznikach. Nie każda porcja tworzy wiersz `EVENT`.

- `ALERT` obejmuje m.in. błędne długości, `opcode_changed`, `eap_id_conflict` i `frame_truncated`.
- `WARN` obejmuje `session_timeout`, `session_capacity` i `invalid_envelope`. Brak miejsca zwiększa `CAPACITY_DROPS`.
- Po błędzie publikacji monitor zatrzymuje przetwarzanie do `stop`. W `status` warto zestawić błędy wyjścia i `RX_DROPS` z liczbą niepełnych wymian. Pominięta ramka może zmienić wynik lokalnego sumowania.

### Jak to przetestować

```sh
python3 -B -m unittest test_wps_guard_core test_wps_guard_wire
```

- W `test_real_fragment_sequence_and_retransmission` porównaj stan przed identycznym powtórzeniem i po nim. Powinien wzrosnąć licznik powtórzeń, bez zmiany sumy danych i bez nowego alertu.
- W teście granicy czasu ostatnia obserwacja przypada na 100 µs. Wywołanie `wps_guard_expire` przy 5 000 100 µs ma zwrócić 0, przy 5 000 101 µs ma zwrócić 1. To dwa kolejne odczyty tego samego stanu.
- Sprawdź też sekwencję o sumie dokładnie 4096 B. Prawidłowe zakończenie zwalnia wpis. W wariancie uciętym oczekuj `frame_truncated`.

**Próba radiowa.** Na własnym AP z WPS uruchom `wps_guard start --only 1`, a drugim klientem rozpocznij rejestrację WPS. `wps_guard status` powinien pokazać odebrane fragmenty lub zakończone wiadomości, jeśli ramki EAPOL trafiły na obserwowany kanał. Poprawna wymiana i identyczna retransmisja nie drukują osobnego `[WPS_GUARD/1]` z powodem błędu. Aby sprawdzić alert, generator testowych ramek musi nadać *jawny* EAPOL/WSC z niezgodną deklarowaną i końcową długością dla tego samego BSSID, stacji i kierunku. Wtedy oczekuj `[WPS_GUARD/1] ... REASON=final_length_mismatch SEVERITY=alert`; dla uciętej ramki oczekuj `REASON=frame_truncated`. Zwykła próba WPS nie gwarantuje wywołania tych błędów.

### Jak to ulepszyć

Zapamiętać przy otwarciu sekwencji licznik strat odbioru i numer zmiany kanału. Do raportu o niezgodnej długości dołączyć różnicę liczników. Dwie identyczne niepełne sekwencje powinny mieć ten sam powód, ale tylko ta z przerwą w odbiorze powinna mieć oznaczenie niepełnej obserwacji.

**Kod i testy.** [Obsługa komendy](../main/wps_guard.c), [dekoder i stan](../main/wps_guard_core.c), [mapa powodów UART](../main/wps_guard_wire.c), [testy sekwencji](../tests/wps_guard_core_test.c).

<a id="sae"></a>
## `sae_guard`

SAE to wymiana uwierzytelniająca używana w WPA3. Commit zawiera parametry wybranej grupy, a Confirm potwierdzenie wyliczone przez uczestnika. JanOS rozpoznaje strukturę tych wiadomości. Nie sprawdza poprawności kryptograficznej potwierdzenia.

```text
sae_guard start
sae_guard start --only <indeks> [indeks ...]
sae_guard status
sae_guard stop
```

### Od Authentication do obserwacji

`sae_guard_parse` ustala kierunek na podstawie adresów, pomija chronione ciało i sprawdza numer algorytmu 3. Pierwsze trzy liczby 16-bitowe w ciele Authentication zapisano młodszym bajtem najpierw. Oznaczają algorytm, numer transakcji i status.

- Transakcja 1 ze statusem 0, 126 (H2E) lub 127 (SAE-PK) niesie Commit. Po sześciu bajtach nagłówka występuje dwubajtowy numer grupy.
- Przy transakcji 1 status 76 oznacza żądanie tokenu anti-clogging. Kod oczekuje numeru grupy. Status 77 oznacza odrzucenie grupy. Oba przypadki są oddzielone od zwykłego Commit.
- Transakcja 2 ze statusem 0 oznacza Confirm. Inne niezerowe statusy po obsłużeniu wyjątków trafiają do statystyk niepowodzeń. Numer transakcji spoza 1–2 daje błąd formatu.

| Grupa | Skalar i element w Commit | Minimalne ciało Commit | Minimalne ciało Confirm po dopasowaniu grupy |
| --- | ---: | ---: | ---: |
| 19 | 32 + 64 B | 104 B | 40 B |
| 20 | 48 + 96 B | 152 B | 56 B |
| 21 | 66 + 132 B | 206 B | 72 B |

Długości ciała obejmują sześć bajtów Authentication, bez nagłówka MAC. Parser wymaga co najmniej 40 B dla poprawnego Confirm. Dopiero `observe_confirm` zna grupę z wcześniejszego Commit i może podnieść minimum. Nieznany numer grupy sam w sobie nie powoduje błędu.

### Dwa rodzaje stanu

`sae_guard_observe` przed oceną usuwa wpisy, których okno się skończyło. Okno trwa 10 s od utworzenia wpisu. Zdarzenie dokładnie na końcu należy już do kolejnego okna.

| Klucz i pojemność | Warunek w oknie | Wynik samodzielnego Guard |
| --- | --- | --- |
| 32 BSSID | 3 błędne ramki przypisane do AP, także od różnych stacji | `malformed`, alert |
| 32 trójki BSSID, stacja, kierunek | 8 Commit bez pasującego Confirm | `unconfirmed_commits`, ostrzeżenie |
| Ta sama trójka | 3 różne grupy w niezakończonej wymianie | `group_churn`, ostrzeżenie |

1. Commit zapisuje grupę, numer sekwencyjny i stan oczekiwania na Confirm. Ramka z bitem Retry i tą samą sekwencją oraz grupą co ostatni Commit zwiększa liczbę ponowień bez kolejnego Commit.
2. Confirm musi pasować również kierunkiem i nie może być starszy od ostatniej obserwacji pary. Bez oczekującej pary kod go pomija.
3. Poprawny Confirm zeruje liczbę prób, ponowień i zbiór grup tej wymiany. Informacja o już zgłoszonym progu pozostaje do końca okna. Jedna obserwacja może spełnić dwa warunki, dlatego rekord zawiera maskę powodów.

**Przykład.** Po Commit grupy 20 przychodzi Confirm z ciałem o długości 48 B. Przechodzi minimum ogólne 40 B, ale nie osiąga 56 B. Rdzeń dolicza błąd do BSSID. Jedna taka obserwacja nie osiąga progu trzech.

`[SAE_GUARD/1] EVENT` podaje kierunek, transakcję, status, grupę, kanał, RSSI, czas, liczniki i interpretację. `anti_clogging` i `status_failure` są informacyjne. `PAIR_DROPS` i `MALFORMED_DROPS` liczą odmowy przydziału w dwóch tablicach. Ich suma to `CAPACITY_DROPS`. Wysoka liczba niepotwierdzonych Commit może też wynikać z odbioru tylko jednej części wymiany.

### Jak to przetestować

```sh
python3 -B -m unittest test_sae_guard_parser test_sae_guard_core test_sae_guard_wire
```

1. Sprawdź w testach parsera rozpoznanie Commit i Confirm. W `test_all_known_group_confirm_minimums` porównaj długość minimalną dla każdej grupy z wartością o bajt mniejszą. Krótszy Confirm nie może zamknąć oczekującej wymiany.
2. W `test_unconfirmed_threshold_and_retries` sprawdź, czy ponowienie ostatniego Commit nie zwiększa liczby nowych prób.
3. W `test_simultaneous_thresholds_are_preserved_in_one_event` sprawdź maskę powodów. Jeden rekord musi zachować oba osiągnięte progi.

**Próba radiowa.** Na testowym AP WPA3 uruchom `sae_guard start --only 1`. Drugim klientem rozpocznij poprawne połączenie SAE i sprawdź `sae_guard status`: odbiór Commit i Confirm powinien podnieść liczniki, ale nie wymaga alertu. Do sprawdzenia progu użyj generatora ramek Authentication SAE, który nada osiem poprawnie zbudowanych Commit bez pasującego Confirm, z tego samego BSSID, stacji i kierunku w ciągu 10 s; nie ustawiaj `Retry` z tym samym numerem sekwencyjnym. Oczekuj `[SAE_GUARD/1] ... REASON=unconfirmed_commits`, z `COMMITS=8` i `SEVERITY=warn`. Trzy błędne ramki przypisane do BSSID w tym oknie powinny zamiast tego wywołać `REASON=malformed SEVERITY=alert`.

### Jak to ulepszyć

Rozdzielić w `status` trzy przypadki Confirm — dopasowany, bez wcześniejszego Commit i za krótki dla znanej grupy. Dodać test, w którym poprawny Confirm przychodzi po wygaśnięciu wpisu. Powinien zwiększyć licznik braku kontekstu bez zmiany liczby błędów formatu.

**Kod i testy.** [Komenda](../main/sae_guard.c), [parser](../main/sae_guard_parser.c), [obsługa okien](../main/sae_guard_core.c), [stałe](../main/sae_guard_core.h), [UART](../main/sae_guard_wire.c), [testy](../tests/sae_guard_core_test.c).

<a id="trust"></a>
## `wifi_trust`

Profil odniesienia (baseline) opisuje to, co AP ogłaszał w czasie zapisu. Kluczem jest BSSID. Zapis profilu nie uwierzytelnia fizycznego urządzenia.

```text
wifi_trust baseline capture [--seconds <5..120>] [--only <indeks> [indeks ...]]
wifi_trust baseline list
wifi_trust baseline clear
wifi_trust monitor [--only <indeks> [indeks ...]]
wifi_trust status
wifi_trust stop
```

### Budowanie jednego profilu

1. `baseline capture` domyślnie trwa 15 s. Zakres `--seconds` wynosi 5–120 s. Zarówno zapis, jak i monitorowanie bez `--only` pozostają na bieżącym kanale.
2. Dla każdego z maksymalnie 128 BSSID kod rozdziela dane z Beacon i Probe Response. Rozróżnia `unknown` (brak rozstrzygnięcia), `absent` (potwierdzony brak pola), `valid` i `invalid`. Ucięta reklama nie dostarcza pełnego profilu.
3. Gdy dostępne są oba źródła, `conflict_mask` zaznacza sprzeczne pola. Monitor raportuje nowo wykryte konflikty. Przy zapisie kod pomija wpisy z nadal ustawioną maską konfliktu.
4. `wifi_trust_builder_snapshot` przy jednym źródle kopiuje je wprost. Przy dwóch zgodnych wybiera nowsze według `observed_us`, przy remisie Beacon. Uzupełnia nieznane wartości z drugiego źródła.

### Kiedy monitor wypisze różnicę

Kod zachowuje poprzedni profil roboczy. Przy pierwszym spójnym profilu lub zmianie jego treści wywołuje `wifi_trust_diff` względem **zapisanej bazy**. Dwa porównania pełnią różne funkcje. Pierwsze ogranicza powtórzenia, drugie ustala treść raportu.

| Pole | Co sprawdza kod |
| --- | --- |
| BSSID i SSID | Brak BSSID w bazie daje `new_bssid`. Dla znanego adresu kod osobno porównuje nazwę sieci. |
| Privacy, AKM, szyfry | Porównuje znane wartości bitu Privacy i zestawy selektorów RSN/WPA. Sama zmiana kolejności selektorów nie zmienia zestawu. |
| PMF | Jeśli baza wymagała PMF, kod sprawdza utrzymanie wymogu. Jeśli wskazywała obsługę, sprawdza utrzymanie obsługi. Potwierdzony zanik RSN może oznaczać spadek. Nieznany RSN lub poprawny RSN bez pola capabilities nie wystarcza do tego wniosku. |
| RSNXE i Country | Sprawdza stan i bajty rozszerzenia RSN oraz trzy bajty kodu Country. |
| WPS | Osobno rozpoznaje pojawienie się włączonego WPS przy wcześniejszym braku i zmianę znanej wartości `setup_locked`. |
| Kanał | Zgłasza różnicę przy dwóch znanych, niezerowych kanałach. |

**Przykład.** W bazie AP wymagał PMF na kanale 6. Nowy spójny profil wskazuje obsługę opcjonalną i kanał 11. Jedna reklama może dać dwie różnice. Następna identyczna reklama nie zmienia profilu. Powrót do wartości z bazy usuwa różnice w kolejnym porównaniu. Monitor nie przepisuje bazy.

### Zapis i odczyt na SD

Plik `/sdcard/lab/wifi-trust/baseline-v1.jsonl` zawiera nagłówek wersji 1, od 0 do 128 wierszy AP uporządkowanych według BSSID i rekord końca. CRC32 obejmuje dokładne bajty wierszy AP z końcowym LF każdego wiersza. Rekord końca zawiera też liczbę AP. Dane binarne są zapisane szesnastkowo.

Funkcja `finalize_capture_locked` ustawia `pending_publish` tylko gdy `rx_drops`, `capacity_drops` i `output_failures` są równe zeru, a flaga `output_failed` jest wyłączona. Publikacja następuje po zakończeniu pomiaru i potwierdzonym zwolnieniu radia. Używa pliku roboczego, docelowego i kopii zapasowej, synchronizuje plik i wolumin. Przed odczytem, publikacją lub usuwaniem sprawdza, czy poprzednia operacja wymaga odzyskania. `storage_uncertain` oznacza, że nie udało się potwierdzić trwałego wyniku.

`baseline list` sprawdza zapis i wypisuje profile, `baseline clear` usuwa bazę, `stop` przerywa pomiar lub monitorowanie. Rekordy `[WIFI_TRUST/1] BASELINE`, `EVENT`, `STATUS` i `TERMINAL` rozdzielają treść profilu, różnicę, bieżące liczniki i końcowy wynik operacji.

### Jak to przetestować

```sh
python3 -B -m unittest test_wifi_trust_core test_wifi_trust_store test_wifi_trust_wire
```

1. Użyj testowej karty SD bez potrzebnej bazy. Udany `baseline capture` zastąpi dotychczasowy zapis. Po `scan_networks` dla własnego AP o indeksie 1 wykonaj `wifi_trust baseline capture --seconds 15 --only 1`. Poczekaj na `TERMINAL`, potem sprawdź `wifi_trust baseline list`.
2. Uruchom `wifi_trust monitor --only 1`. Przy stabilnej konfiguracji kolejne identyczne reklamy nie powinny powodować kolejnych różnic. Zakończ `wifi_trust stop`.
3. Na testowym AP zmień wyłącznie nazwę sieci. Ponów skan, odszukaj **ten sam BSSID** i rozpocznij monitorowanie z aktualnym indeksem, bez ponownego zapisu bazy. Oczekuj różnicy SSID. Jeśli zmienił się BSSID, test dotyczy już `new_bssid`.
4. Zatrzymaj monitor, przywróć ustawienia AP. Na pustej karcie testowej sprawdź `wifi_trust baseline clear` i `wifi_trust baseline list`. Usunięty profil nie powinien być już dostępny.

**Evil Twin z drugim AP.** Po zapisaniu bazy włącz drugi własny AP z identycznym SSID, lecz innym BSSID na kanale słuchanym przez JanOS. Uruchom `wifi_trust monitor` bez `--only`; dla nowego adresu oczekuj `[WIFI_TRUST/1] EVENT ... BSSID=<BSSID drugiego AP> ... REASON=new_bssid SEVERITY=info`. To sygnał nowego BSSID, nie potwierdzenie podszywania się. Powtórz z `wifi_trust monitor --only 1`: obcy BSSID nie powinien dać tego zdarzenia, ponieważ filtr przyjmuje tylko wybrany adres. Żeby sprawdzić zmianę profilu znanego AP, zmień SSID **bez zmiany jego BSSID**, zachowaj starą bazę i rozpocznij monitor dla aktualnego indeksu. Oczekuj `FIELD=ssid REASON=ssid_changed` z wartościami `BASE` i `CURRENT`; jeżeli AP zmienił BSSID, ten wariant testu nie zaszedł.

### Jak to ulepszyć

Dodać podgląd różnic przed zastąpieniem bazy. Pokazać osobno AP nowe, zmienione, pominięte przez konflikt i niewidziane w czasie pomiaru. Sprawdzić przypadek dwóch AP, gdy podczas kolejnego pomiaru dostępny jest tylko jeden. Użytkownik powinien móc zachować poprzedni profil drugiego AP.

**Kod i testy.** [Obsługa sesji](../main/wifi_trust.c), [łączenie i porównania](../main/wifi_trust_core.c), [magazyn](../main/wifi_trust_store.c), [UART](../main/wifi_trust_wire.c), [testy profili](../tests/wifi_trust_core_test.c).

<a id="deauth"></a>
## `deauth_detector` i `deauth_detector_v2`

DEAUTH oznacza wycofanie uwierzytelnienia, DISASSOC zakończenie skojarzenia. Obie są ramkami zarządzania. Ich odebranie nie potwierdza, że adresat zaakceptował komunikat ani że stracił połączenie.

```text
deauth_detector [<indeks> [indeks ...] | --only <indeks> [indeks ...]]
deauth_detector_v2 [<indeks> [indeks ...] | --only <indeks> [indeks ...]] [trace]
deauth_detector_v2 --only <indeks> [indeks ...] [trace] defence [pmkid-decoy]
stop
```

### Indeksy, filtr i kolejka

Same indeksy wybierają kanały. `--only` dodatkowo ogranicza obserwacje do skopiowanych BSSID. Jeśli AP A i B działają na kanale 6, wybranie indeksu A może dać również wpisy B. Z `--only` dla A wpis B nie przejdzie filtra. `[DETECTOR_WATCH]` pokazuje wybrane cele. Trwający lub niekompletny skan uniemożliwia użycie wymaganego zestawu wyników.

`deauth_detector_capture_packet` sprawdza stan sesji i długość odbioru. Maskuje pierwszy bajt przez `0xfc`. Wartość `0xc0` kieruje ramkę do obsługi DEAUTH, a `0xa0` w trybie szczegółowym lub Defence do DISASSOC. Obie ścieżki wymagają co najmniej 26 B bez FCS.

Przed wpisaniem do kolejki kod ponownie sprawdza generację i filtr BSSID. Kolejka mieści 24 rekordy. Przy zajętych 16 pozycjach przestaje przyjmować DEAUTH oraz pasywne rekordy szczegółowe DISASSOC. Pozostałe miejsca są dostępne m.in. dla CSA. Przepełnienie zwiększa liczniki strat.

### Co oznaczają pola V2

Starszy wariant wypisuje `[DEAUTH]` z kanałem, nazwą AP, BSSID i RSSI. V2 rozpoczyna od `[DETECTOR_INFO] format=deauth_v2`. Dla DEAUTH wypisuje najpierw `[DEAUTH_FORENSIC/1]`, potem `[DEAUTH_V2]`. Pasywny DISASSOC trafia do rekordu szczegółowego bez zwykłego wpisu DEAUTH i bez uruchomienia Trace.

| Pole | Źródło wartości w rekordzie szczegółowym |
| --- | --- |
| `FRAME`, `FC` | Rodzaj ramki i pełne 16-bitowe Frame Control z bajtów 0–1. |
| `DA`, `TX`, `BSSID` | Po sześć bajtów od pozycji 4, 10 i 16. Odbiorca, deklarowany nadajnik i identyfikator sieci. |
| `SEQ` | Słowo z bajtów 22–23 przesunięte o 4 bity w prawo. Pozostaje 12-bitowy numer sekwencyjny. |
| `RETRY`, `PROTECTED` | Flagi ponowienia i ochrony z Frame Control. |
| `REASON` | `bajt[24] + 256 × bajt[25]`. Dla chronionej ramki do pojedynczego odbiorcy kod wypisuje `-`, bo nie odczytuje jawnego powodu. |
| `CH`, `RSSI`, `TS_US` | Kanał i siła sygnału z odbiornika oraz lokalny czas monotoniczny w µs. RSSI spoza −127…0 daje `-`. |

**Przykład.** Sequence Control `0x1230` daje `SEQ=291`. Dwa rekordy z tym samym numerem i ustawionym `RETRY` w drugim są zgodne z ponowieniem. Adresy MAC pochodzą z nagłówka i mogą być podrobione. Sama numeracja nie potwierdza wspólnego fizycznego nadajnika.

### Jak to przetestować

```sh
python3 -B -m unittest test_deauth_detector_watch
```

Użyj symulowanego odbioru z testu hostowego. Nie trzeba wysyłać ramek rozłączających przez radio.

| Przypadek | Oczekiwany wynik |
| --- | --- |
| Starszy detektor, DEAUTH wybranego AP | Wiersz `[DEAUTH]`, bez rekordu szczegółowego V2. |
| Pasywny V2, ten sam DEAUTH | Najpierw `[DEAUTH_FORENSIC/1]`, potem `[DEAUTH_V2]`. |
| Pasywny V2, DISASSOC | Tylko rekord szczegółowy dla tej ramki. |
| Chroniony unicast | `REASON=-` zamiast liczby odczytanej z chronionego ciała. |
| Dwa BSSID na kanale 6, wybrano pierwszy | Same indeksy dopuszczają oba BSSID. `--only` pomija drugi. |

**Próba radiowa.** Na własnym AP o znanym BSSID i kanale uruchom `deauth_detector_v2 --only 1`. Zewnętrznym generatorem nadaj poprawnie zbudowaną ramkę DEAUTH z adresem BSSID tego AP i znanymi `TX`, `DA` oraz kodem powodu. W konsoli oczekuj najpierw `[DEAUTH_FORENSIC/1] FRAME=deauth` z tymi adresami, `CH`, `REASON`, `SEQ` i `PROTECTED=0`, potem `[DEAUTH_V2] CH: ... | BSSID: ... | TX: ... | DA: ... | REASON: ...`. Po osobnej ramce DISASSOC oczekuj rekordu szczegółowego `FRAME=disassoc`, bez zwykłego wpisu `[DEAUTH_V2]`. Powtórz z `deauth_detector --only 1`: powinien pojawić się `[DEAUTH] CH: ... | AP: ...`, bez formatu V2. Nadajnik na innym kanale lub z innym BSSID przy `--only` nie potwierdza działania filtra, dopóki nie zweryfikujesz odbioru.

### Jak to ulepszyć

Zachować bieżące wiersze i dodać w podsumowaniu oddzielne liczniki odebranych ramek, przypuszczalnych retransmisji i unikalnych zdarzeń. Przy grupowaniu uwzględnić typ, BSSID, TX, DA, SEQ, bit Retry i czas. Sprawdzić, że ten sam SEQ dla dwóch różnych odbiorców pozostaje dwiema obserwacjami.

**Kod i testy.** [Parser argumentów](../main/deauth_defence_cli.c), [wybór celów](../main/deauth_target_core.c), [odbiór i wydruk](../main/main.c) — `deauth_detector_capture_packet` i `deauth_detector_process_events`, [test filtra](../tests/test_deauth_detector_watch.py).

<a id="csa"></a>
## Jak kod rozpoznaje CSA i ECSA

CSA (Channel Switch Announcement) zapowiada zmianę kanału. ECSA (Extended CSA) dodatkowo podaje klasę operacyjną. Zwykła zmiana kanału przez administratora może skutkować takim ogłoszeniem. JanOS nie wymaga, aby zapowiedź się powtórzyła albo odliczanie doszło do zera.

### 1. Czy detektor dostał całą ramkę?

`csa_capture_length` obsługuje wejście obu detektorów. Wymaga `rx_state == 0` i `sig_len` od 28 do 4100 B włącznie. Oblicza `n = sig_len - 4` i sprawdza `dump_len >= n`. Jeśli sterownik zgłasza 104 B z FCS, parser potrzebuje 100 B danych MAC. Zrzut 99 B odpada, nawet jeśli w widocznej części występuje kompletne CSA.

Wspólny `csa_parse` pracuje na długości 24–4096 B. Sprawdza dolne cztery bity pierwszego bajtu, maskę `0xc7` drugiego bajtu i dolne cztery bity bajtu 22. Odrzuca m.in. niewłaściwy typ lub wersję, ustawione bity DS, More Fragments, Protected lub Order oraz niezerowy numer fragmentu.

### 2. Gdzie parser zaczyna czytać ogłoszenie?

Wszystkie przesunięcia liczymy od bajtu 0 nagłówka MAC. IE to element z jednobajtowym identyfikatorem, jednobajtową długością i wskazaną liczbą bajtów danych.

| Pierwszy bajt | Rozpoznana postać | Początek odczytu |
| --- | --- | --- |
| `0x80` | Beacon | IE od 36, po 24 B nagłówka MAC i 12 B pól stałych. |
| `0x50` | Probe Response | Ten sam układ od 36. |
| `0xd0` | Action, kategoria 0 i akcja 4 | Bajty 24–25 określają kategorię i akcję. Od 26 zaczyna się lista IE. |
| `0xd0` | Action, kategoria 4 i akcja 4 | Co najmniej 30 B. Bajty 26–29 zawierają kolejno tryb, klasę, kanał i licznik. Dalej mogą wystąpić IE. |

Druga postać Action dostarcza pełną zapowiedź już w polach stałych. Pierwsza wymaga znalezienia odpowiedniego IE. Inne kombinacje kategorii i akcji nie dają obserwacji.

### 3. Jak parser odczytuje i porównuje pola?

| ID | Długość danych | Kolejne bajty danych |
| --- | --- | --- |
| 0, SSID | 0–32 B | Nazwa sieci w Beacon lub Probe Response. Parser pomija SSID w Action. |
| 37, CSA | Dokładnie 3 B | `MODE`, `TO`, `COUNT` |
| 60, ECSA | Dokładnie 4 B | `MODE`, `CLASS`, `TO`, `COUNT` |

1. Pętla wymaga dwóch bajtów nagłówka IE. Następnie sprawdza, czy cała zadeklarowana zawartość mieści się w pozostałej części ramki. Nieznane elementy pomija zgodnie z długością.
2. Pierwsza zapowiedź ustawia wartości robocze. Kolejne muszą zgadzać się co do trybu, kanału i licznika. Jeżeli obie podają klasę, klasy również muszą być równe.
3. Zgodne ECSA uzupełnia klasę po CSA. Późniejsze zgodne CSA nie usuwa klasy. Reguła obejmuje także wartości z pól stałych Action.
4. Parser dochodzi do końca ramki. Sprzeczność, ucięty element na końcu lub brak zapowiedzi daje `false`. Dopiero po sukcesie zapisuje `csa_event_t` z adresami i metadanymi odbioru.

**Przykład.** CSA podaje tryb 1, kanał 36 i licznik 3. ECSA w tej samej ramce dodaje klasę 115 i powtarza pozostałe wartości. Powstaje jedna obserwacja z klasą 115. Gdy ECSA podaje licznik 2, kod odrzuca całą ramkę. Zmiana licznika między dwiema osobnymi ramkami jest dozwolona.

Parser przepisuje liczby z ogłoszenia. Nie sprawdza, czy kombinacja klasy i kanału jest dozwolona w danym kraju, czy `TO` różni się od `RX` ani czy odliczanie kolejnych ramek jest monotoniczne.

### 4. Dlaczego liczba wierszy różni się od liczby ogłoszeń?

**Detektory.** Po sprawdzeniu filtra i miejsca w kolejce `csa_rate_allow` porównuje BSSID, TX, RX, TO, MODE, obecność klasy i jej wartość. Klucz nie zawiera `COUNT`, RSSI, SSID ani sposobu dostarczenia ogłoszenia.

- Wpis dla tego samego klucza przechodzi ponownie po co najmniej 2000 ms od ostatniego dopuszczenia. Odrzucone powtórzenie nie przesuwa początku okresu.
- Tabela ma 16 miejsc. Kod szuka wolnego, następnie najstarszego. Jeżeli wszystkie wpisy są młodsze niż 2000 ms, nowy klucz zwiększa `capacity_dropped`. Zwykłe powtórzenie nie zwiększa tego licznika.
- Przy ogłoszeniach w chwilach 0, 500, 1999 i 2000 ms z tym samym kluczem przejdą pierwsze i czwarte. Brak pośrednich wartości `COUNT` w logu nie świadczy o przerwie w nadawaniu.

**Shield.** `security_shield_submit` próbuje rozpoznać kompletne ogłoszenie do 64 B już podczas odbioru. Dłuższy Beacon lub Probe Response przekazuje do zwykłej kolejki, gdzie ograniczeniem jest rozmiar kopii. Zadanie analizujące sprawdza zgodność BSSID. Obie drogi dają typ `CSA`, źródło `DEAUTH`, wagę `INFO` i liczbę 1.

Shield aktualizuje kampanię i AP Health przed ograniczeniem publikacji. Dla tego źródła stosuje osobne okno 10 s na cel i typ zdarzenia. Zmiana `TO` nie tworzy osobnego klucza publikacji Shield. Nie należy przenosić tu reguły 16 wpisów i 2 s z detektorów.

### 5. Jak czytać wynik?

Poniższy wiersz pochodzi z [testu formatera CSA](../tests/csa_detector_core_test.c).

```text
[CSA] RX: 6 | TO: 36 | BSSID: 06:AA:BB:CC:DD:EE | TX: 02:11:22:33:44:55 | RSSI: -51 | VIA: beacon | COUNT: 3 | MODE: 1 | CLASS: - | SSID: Test
```

| Pole | Znaczenie |
| --- | --- |
| `RX` / `TO` | Rzeczywisty kanał odbiornika / kanał zapowiadany w ramce. |
| `BSSID` / `TX` | Adres 3 / adres 2 nagłówka. Parser nie wymaga ich równości. |
| `RSSI` | Siła tej konkretnej odebranej ramki w dBm. |
| `VIA` | `beacon`, `probe` (odpowiedź Probe Response) lub `action`. |
| `COUNT` | Ogłoszone odliczanie w okresach Beacon. Kod nie przelicza go na sekundy. |
| `MODE` | Surowy bajt trybu zmiany. JanOS nie steruje na tej podstawie swoim radiem. |
| `CLASS` | Klasa operacyjna lub `-` przy braku pola. |
| `SSID` | Maksymalnie 32 bajty. Znaki spoza drukowalnego ASCII i pionowa kreska stają się `?`. Brak nazwy daje `<Unknown>`. Detektor może uzupełnić nazwę z pamięci po BSSID. |

`csa_format_line` przy zbyt małym buforze zwraca 0 i czyści początek wiersza. Samo CSA nie uruchamia Trace, odpowiedzi Defence ani strojenia na `TO`.

### Jak to przetestować

```sh
python3 -B -m unittest test_csa_detector
```

**Na hoście.** Sprawdź w `csa_detector_core_test.c` prawidłowe Beacon, Probe Response i Action, ucięcie końca, konflikt CSA z ECSA oraz granicę 1999/2000 ms. Zwróć uwagę na przypadek `TO=0`. Obecny parser akceptuje taką liczbę jako wartość pola. To nie jest zgoda na strojenie radia.

**Na własnym AP.** Zapisz BSSID i bieżący kanał. Po `scan_networks` uruchom `deauth_detector_v2 --only 1`, podstawiając właściwy indeks. Zmień kanał testowego AP w jego panelu administracyjnym. Porównaj `RX`, `TO` i BSSID z ustawieniami. Po `stop` wykonaj nowy `scan_networks` i porównaj kanał **tego samego BSSID**. Na końcu przywróć konfigurację.

Nie każdy AP ogłasza ręczną zmianę kanału. Może zrestartować radio. Gdy nie ma wpisu `[CSA]`, sprawdź niezależnym odbiornikiem, czy ogłoszenie rzeczywiście pojawiło się na starym kanale. Bez tego wynik testu odbioru jest nierozstrzygnięty.

**Próba z generatorem ramek.** Zamiast panelu AP nadaj na jego kanale poprawny Beacon, Probe Response lub Action z CSA (IE 37: tryb, nowy kanał, licznik) i BSSID wybranego AP. Przy `deauth_detector_v2 --only 1` oczekuj `[CSA] RX: <stary> | TO: <nowy> | BSSID: <cel> ... | VIA: beacon` (albo `probe`/`action`) oraz nadanych `COUNT` i `MODE`. Zgodne ECSA (IE 60) powinno uzupełnić `CLASS`; sprzeczne wartości w tej samej ramce nie powinny dać wpisu. Powtórzenie tego samego klucza w ciągu 2 s może być pominięte na UART. Wpis `[CSA]` potwierdza odbiór zapowiedzi, nie faktyczne przejście AP na nowy kanał.

### Jak to ulepszyć

**Pasywna weryfikacja zapowiedzianej zmiany kanału.** Obecnie JanOS tylko odczytuje ogłoszenie. Proponowany mechanizm powinien odpowiedzieć na pytanie, czy po zapowiedzianym czasie ten sam BSSID był widoczny na `TO`.

1. Dla wybranego BSSID zapisać `RX`, `TO`, klasę, czas odbioru, `COUNT` i ostatni znany interwał Beacon. Aktualizować oczekujące sprawdzenie przed ograniczeniem wydruku. Kolejne wartości odliczania powinny korygować termin jednej kontroli.
2. Oszacować termin z odliczania i interwału. Przy 100 TU jeden okres trwa 102,4 ms. Dla `COUNT=3` punktem odniesienia są około 307 ms. Uwzględnić czas do następnego Beacon. Dla `COUNT=0` rozpocząć sprawdzanie przy pierwszej dostępnej okazji. Jeśli brakuje interwału, oznaczyć czas jako przybliżony.
3. Sprawdzić, czy kanał jest obsługiwany i dozwolony przez bieżącą konfigurację radia. `TO=0`, `TO=RX`, nieobsługiwana klasa lub brak dostępu do radia powinny zakończyć kontrolę z podanym powodem. Nie stroić radia bezpośrednio w funkcji odbioru.
4. W zadaniu zarządzającym kanałami zapisać stan planu. Po spodziewanym przejściu słuchać na `TO` przez trzy interwały Beacon, potem wrócić na `RX` na porównywalny czas. Liczyć tylko świeże ramki z metadanymi właściwego kanału. Sprawdzić BSSID, profil zabezpieczeń i ciągłość zegara TSF, jeśli dane są dostępne. Nie wysyłać Probe Request.
5. Przywrócić plan także po błędzie strojenia lub `stop`. Zapisać rzeczywisty czas obserwacji obu kanałów i straty RX. Ograniczyć łączny czas dodatkowych kontroli, aby seria ogłoszeń nie wypierała zwykłego monitorowania.

| Po zapowiedzianym terminie | Proponowana interpretacja |
| --- | --- |
| Co najmniej dwa zgodne Beacony na `TO`, brak dalszych na `RX` przy pełnym pomiarze | Zaobserwowano przejście zgodne z zapowiedzią. |
| Kolejne Beacony tylko na `RX` mimo pełnego pomiaru `TO` | Zapowiedź niepotwierdzona. Możliwa zmiana odwołana, opóźniona lub fałszywa. |
| Ten sam BSSID nadal widoczny na obu kanałach lub sprzeczne profile | Obserwacje sprzeczne. Powtórzyć pomiar i porównać z dziennikiem AP. |
| Brak danych, krótki pomiar, utrata odbioru lub zajęte radio | Wynik nierozstrzygnięty. Podać przyczynę. |

**Test po wdrożeniu.** Odtworzyć cztery warianty z tabeli z symulowanym zegarem. Dodać przypadek obcego BSSID o tym samym SSID na `TO` i przerwanie podczas zmiany kanału. Obcy BSSID nie może potwierdzić przejścia, a po przerwaniu poprzednia sesja nie może ponownie przełączyć radia.

Nawet zgodne Beacony potwierdzają tylko obserwowane zachowanie. BSSID można skopiować, a pojedynczy odbiornik obserwuje kanały kolejno. Dlatego raport powinien oddzielać zgodność zmiany kanału od autentyczności nadawcy CSA.

**Kod i testy.** [Parser, limiter i format](../main/csa_detector_core.c), [typy i limity](../main/csa_detector_core.h), [odbiór](../main/main.c), [obie ścieżki Shield](../main/wifi_shield.c), [polityka publikacji](../main/wifi_shield_core.c), [test odbioru i zadania](../tests/test_csa_detector.py).

<a id="trace"></a>
## V2 — `trace` i `defence`

### Jak Trace wybiera kanał

1. W stanie `armed` pierwszy zaakceptowany DEAUTH ustala BSSID i rozpoczyna `confirming_bssid`. Pasywny Trace przeznacza 1000 ms na porównanie kanałów.
2. Dla 2,4 GHz `detector_trace_build_candidates_locked` bierze kanał pierwszej obserwacji i po dwa z każdej strony w granicach 1–14. Dla 5 GHz bierze sąsiadów z listy obsługiwanych kanałów. Liczy się pozycja na liście, więc numery nie muszą różnić się o jeden.
3. Dla tego BSSID każdy kandydat gromadzi liczbę ramek i sumę RSSI. `detector_trace_choose_channel_locked` odrzuca kandydatów bez obserwacji. Wygrywa największa liczba, potem większa suma RSSI, następnie kanał z wyniku skanu i wreszcie kanał pierwszego odbioru.
4. Po udanym strojeniu `locked_channel` oznacza wstrzymanie przeskoków. `lock_failed_channel` oznacza powrót do zmiany kanałów. Po 20 s bez zaakceptowanego DEAUTH obserwowanego BSSID kod wypisuje `released_channel` i ponownie uzbraja Trace.

**Przykład.** Kanał 5 zebrał dwie ramki o RSSI −60 i −62, kanał 6 dwie o RSSI −55 i −56. Suma −111 jest większa niż −122, więc wygrywa 6. Jedna ramka o RSSI −40 na kanale 7 nie wygrywa z dwiema na kanale 6.

Przy nieznanym SSID pasywny Trace przez 750 ms czeka na Beacon lub Probe Response. Jeśli nazwy nadal brakuje, raz na blokadę może uruchomić aktywny skan tego BSSID i kanału z czasem 20–60 ms. Taki skan może wysłać Probe Request. Nie zastępuje głównych wyników skanu.

### Jak odczytać stan Defence

`defence` wymaga `--only` i włącza szybki Trace. Gdy znany jest kanał celu ze skanu, kod ogranicza listę kandydatów do niego. Wyłącza też dodatkowe wyszukiwanie nazwy. Tryb może nadawać ramki wabika dla wybranego profilu WPA2-PSK/CCMP. `pmkid-decoy` jest osobną opcją eksperymentalną. Obserwacja zwykłego dołączania stacji może przypominać zdarzenie rozpoznawane przez ten moduł.

| Fragment `[DETECTOR_DEFENCE]` | Jak go czytać |
| --- | --- |
| `armed` | Przyjęto konfigurację. Nie oznacza wykonanej transmisji. |
| `trigger`, `decision`, `reason` | Rodzaj obserwacji, decyzja i jej powód. Zdarzenie może zakończyć się samą obserwacją. |
| `response_satisfied` | Stan wskazuje już wykonaną odpowiedź. Powtórzenia trafiają do podsumowania przy zwolnieniu blokady. |
| `stopped` | Końcowe liczniki obserwacji, lokalnych transmisji, błędów i strat. `idle` oznacza brak aktywności, `observed` samą obserwację, `responded` ukończoną lokalną odpowiedź. |

W aktywnym V2 powtórne wiersze `[DEAUTH_V2]` mogą być pominięte przy zachowaniu rekordu szczegółowego. Wynik `responded` nie potwierdza odbioru po drugiej stronie, zablokowania transmisji ani utrzymania połączenia.

### Jak to przetestować

```sh
python3 -B -m unittest test_deauth_detector_watch
```

Użyj testu `test_satisfied_defence_activity_refreshes_trace_idle_lease`. Pracuje z symulowanym zegarem i atrapą nadajnika, bez transmisji radiowej.

- **Trace.** Ostatnia uwzględniona aktywność przypada na 24,900 s od początku symulacji. W chwili 44,899 s blokada ma trwać. W chwili 44,900 s powinien pojawić się dokładnie jeden `released_channel` z `idle_ms=20000`.
- **Defence.** Sprawdź w tym samym przebiegu, że odnowienie czasu blokady nie zwiększa liczby wywołań atrapy nadajnika. Zwolnienie BSSID powinno nastąpić razem ze zwolnieniem kanału. Test `test_defence_rejects_unsafe_forms_and_rolls_back_failed_start` sprawdza też wycofanie nieudanego startu.

**Próba radiowa.** Po `scan_networks` uruchom `deauth_detector_v2 --only 1 trace` i wyślij własnym generatorem DEAUTH z BSSID celu na jego kanale. Oczekuj `[DEAUTH_FORENSIC/1]` oraz komunikatu Trace `locked_channel` po potwierdzeniu kanału. Po 20 s bez kolejnej zaakceptowanej ramki dla tego BSSID oczekuj `released_channel` z `idle_ms=20000`. Osobno, dla testowego AP WPA2-PSK/CCMP, uruchom wariant `trace defence`, potwierdź `[DETECTOR_DEFENCE] armed`, nadaj DEAUTH i odczytaj `[DETECTOR_DEFENCE] trigger=... decision=... reason=...`. `decision` zależy od ramki i stanu odpowiedzi; samo `armed` oraz odebrany DEAUTH nie gwarantują `responded`.

### Jak to ulepszyć

**Trace.** Przy wyborze kanału wypisać liczbę próbek, sumę RSSI i kryterium rozstrzygające remis. Dla przykładu z kanałami 5 i 6 raport powinien wskazać sumę RSSI.

**Defence.** Rozdzielić w końcowym raporcie decyzje, próby, lokalnie zakończone odpowiedzi i błędy. Przy błędzie atrapy nadajnika liczba prób powinna wzrosnąć bez dopisania sukcesu. Odbiór po drugiej stronie pozostawić jako nieznany.

**Kod.** [Trace i rozpoznawanie SSID](../main/main.c) — `detector_trace_observe_locked`, `detector_trace_choose_channel_locked` i `detector_ssid_resolver_*`, [decyzje](../main/deauth_defence_core.c), [stan i telemetria](../main/deauth_defence_runtime.c).

<a id="shield"></a>
## `wifi_shield`

Shield przetwarza kilka rodzajów obserwacji w jednej sesji radiowej. Każdy cel ma własną historię. Ten sam SSID na dwóch BSSID nie tworzy wspólnej kampanii.

```text
wifi_shield start
wifi_shield start --only <indeks> [indeks ...]
wifi_shield start --only <indeks> [indeks ...] --defence decoy-4way
wifi_shield start --only <indeks> [indeks ...] --defence decoy-4way --pmkid-decoy
wifi_shield start --only <indeks> [indeks ...] --defence decoy-4way --pmkid-decoy --multi-vector
wifi_shield start --only <indeks> [indeks ...] --protect-all
wifi_shield status
wifi_shield report
wifi_shield log status
wifi_shield stop
```

### Start i zakres monitorowania

`start` rezerwuje radio i skanuje. `start --only` najpierw pobiera cele z ukończonego skanu. Plan mieści do 64 celów. `[SHIELD/1] ARMED` podaje tryb i kanały, a `TARGET` pozwala sprawdzić, które BSSID faktycznie wybrano.

Domyślny monitoring nie wysyła surowych ramek odpowiedzi. `--defence decoy-4way` włącza odpowiedź Defence, `--pmkid-decoy` rozszerza ją o drugi wariant. `--multi-vector` wymaga obu opcji i pozwala na najwyżej jedną udaną odpowiedź każdego rodzaju w kampanii BSSID. `--protect-all` łączy te opcje z obserwacją WPS, SAE i Trust. Parser odrzuca łączenie skrótu z flagami szczegółowymi.

### Jak moduły przekazują wyniki do Shield

Zdarzenie zawiera m.in. źródło, typ, wagę, BSSID, kanał, czas, liczbę i długość okna. **Źródło i typ to różne pola.** Korelator rozróżnia źródła, a ogranicznik wydruku może rozróżniać typy w obrębie źródła.

| Moduł | Decyzja integracji |
| --- | --- |
| DEAUTH | DEAUTH i DISASSOC są alertami. CSA jest informacją z tego samego źródła. |
| WPS | Rozpoznany fragment daje aktywność. Wynik `WPS_GUARD_RETRANSMISSION` może od razu utworzyć dodatkowe ostrzeżenie `WPS_RETRY_BURST`. Nazwa nie oznacza osobnego progu liczby ponowień. Błędy sekwencji i `invalid_envelope` mogą dać alert anomalii. |
| SAE | Zwykła aktywność jest informacją. `malformed`, `unconfirmed_commits` i `group_churn` po osiągnięciu progów dają alert. Dwa ostatnie samodzielny Guard klasyfikuje łagodniej. |
| Trust | Gdy integracja jest włączona, spójny profil porównuje z pasującym BSSID w bazie. Brak takiego wpisu nie uruchamia tu zwykłego `new_bssid`. Konflikt lub wadliwa reklama mają osobne ścieżki. Liczba różnic trafia do `count` jednego zdarzenia `TRUST_DRIFT`. |
| PMKID | Po zaobserwowaniu sekwencji uwierzytelnienia i skojarzenia Shield przez 30 ms przechowuje kandydata. Pasująca wiadomość EAPOL M2 dla BSSID, stacji i kanału anuluje go z powodem `association_complete`. Bez potwierdzenia po terminie powstaje obserwacja wymagająca interpretacji. |

W ostatnim przypadku kod może po prostu nie odebrać M2. Okno 30 ms należy do integracji Shield. Nie należy go zakładać dla samodzielnego V2.

### Kolejność liczenia i publikacji

1. `shield_qualify_event_locked` przekazuje zdarzenie do kampanii. Wybrane typy aktualizują także AP Health. Kod przygotowuje zapis dziennika.
2. `wifi_shield_core_publishable` sprawdza poprawność i wybór BSSID. Dodaje `count` do licznika źródła, z nasyceniem na `UINT32_MAX`.
3. Dla DEAUTH, DISASSOC i CSA sprawdza okno 10 s osobno dla każdego celu i typu. Aktywność i powtórzenia WPS mają własną tabelę ograniczeń.
4. Dopiero alert dopuszczony do publikacji zwiększa `ALERTS` o jeden. Błąd późniejszego wyjścia może jeszcze uniemożliwić wydruk.

**Przykład.** Dwa CSA tego samego AP w odstępie 1 s mogą zwiększyć licznik źródła o dwa, dać jeden wiersz i zero alertów. Jeden `TRUST_DRIFT` z trzema różnicami może dodać trzy do licznika źródła i jeden do `ALERTS`.

### Kiedy zmienia się poziom kampanii

| Stan | Warunek |
| --- | --- |
| `quiet` | Brak bieżącej aktywności kampanii. |
| `watch` | Pojawiła się aktywność bez alertu. |
| `attack` | Pojawił się alert bez pasującego zdarzenia z innego źródła. |
| `critical` | Dwa różne źródła dla tego samego BSSID, odległość czasowa najwyżej 30 s i co najmniej jeden alert w tej parze. |

Korelator liczy wartość bezwzględną różnicy czasów, więc uwzględnia też dane dostarczone poza kolejnością. Przechowuje cztery najnowsze różne znaczniki czasu na źródło. Dla identycznego czasu łączy obserwacje i zachowuje informację, czy choć jedna była alertem. Gdy nie może zachować pełnej historii, ogranicza pewność oceny. W aktywnej kampanii poziom może tylko wzrosnąć. Po co najmniej 60 s bezczynności kampania się kończy. Maksimum sesji jest przechowywane oddzielnie.

**Przykład.** CSA o czasie 0 s daje `watch`. DEAUTH po 5 s daje `attack`, bo oba typy należą do źródła DEAUTH. Aktywność SAE po 35 s jest dokładnie 30 s od alertu DEAUTH i spełnia warunek `critical`. Taka korelacja nie ustala wspólnego sprawcy.

### Jak AP Health liczy parametry

- **Ciągłość.** W tej samej epoce zegara AP kod liczy `delta = (nowy_SEQ + 4096 − poprzedni_SEQ) mod 4096`. Dla 1–2047 dodaje `delta − 1` do `SEQ_GAPS`. Zero nic nie dodaje. Większy skok ogranicza pewność. Przejście 4095 → 1 daje jedną lukę. Inne ramki zarządzania także zużywają numery.
- **Odstępy.** Potrzebne są rosnące, dokładne czasy TSF z tej samej epoki, przy niezmienionym paśmie, kanale i interwale. Okres w µs to `interval_tu × 1024`. Jitter to odległość od najbliższej dodatniej wielokrotności okresu. Przy 100 TU i odstępie 205 000 µs najbliższe są dwa okresy, czyli 204 800 µs. Jitter wynosi 200 µs. Numer sekwencyjny nie wchodzi do tego rachunku.
- **Sygnał.** Kod przechowuje sumę, liczbę, minimum i maksimum RSSI. Przy co najmniej dwóch Beaconach średnia do −75 dBm włącznie lub rozstęp co najmniej 15 dB wpływa na rekomendację dotyczącą sygnału.
- **Sąsiedzi.** Wpis musi mieć co najmniej dwa Beacony, ostatnie RSSI co najmniej −75 dBm, to samo pasmo i różnicę czasów ostatnich obserwacji poniżej 30 s. Kod osobno zlicza wspólny kanał i w paśmie 2,4 GHz sąsiednie kanały oddalone o 1–4, z wyłączeniem kanału 14 z tej drugiej reguły.

### Raport, dziennik i koniec sesji

| Polecenie | Wynik |
| --- | --- |
| `wifi_shield status` | `[SHIELD/1] STATUS` z licznikami sesji. |
| `wifi_shield report` | `[SHIELD/2] CAMPAIGN`, `AP_HEALTH` i ewentualne `RECOMMENDATION`. Odczyt nie zeruje historii. |
| `wifi_shield log status` | Stan pliku, ścieżka, bajty, rekordy, kolejka i błędy zapisu w `/sdcard/lab/shield`. Brak SD daje `unavailable`, monitoring może trwać dalej. |
| `wifi_shield stop` | Zamyka odbiór i nadawanie, czeka na producentów zdarzeń, opróżnia publikację i przywraca radio. `TERMINAL` podaje wynik. |

Dziennik agreguje wybrane zdarzenia w oknach 1 s. To osobny mechanizm od ograniczania UART. Próbkowanie kanałów i straty odbioru, zdarzeń, wyjścia lub dziennika mogą obniżyć `CONFIDENCE`. Wysoki poziom kampanii może więc współistnieć z ograniczoną pewnością pomiaru.

### Jak to przetestować

```sh
python3 -B -m unittest test_wifi_shield_core test_wifi_shield_campaign test_wifi_shield_ap_health test_wifi_shield_wire test_wifi_shield_integration test_wifi_shield_wps
```

| Co sprawdzić | Przebieg i oczekiwany wynik |
| --- | --- |
| Cele i stan | Po `scan_networks` uruchom pasywne `wifi_shield start --only 1` dla własnego AP o indeksie 1. Porównaj `TARGET` z wynikiem skanu. `wifi_shield status` powinien opisywać bieżącą sesję. |
| Publikacja | W teście rdzenia porównaj licznik źródła i decyzję o publikacji dwóch CSA z tego samego BSSID w jednym oknie. Licznik rośnie dwukrotnie, `ALERTS` pozostaje bez zmian. |
| Kampania | Na hoście porównaj dwa niezależne przebiegi dla różnych źródeł z jednym alertem. Przy odstępie 30 000 000 µs para kwalifikuje się do `critical`, przy 30 000 001 µs już nie. Drugi przebieg musi zacząć się z pustą historią. |
| AP Health | W `wifi_shield_ap_health_test.c` sprawdź przypadek dwóch par z odchyleniami 0 i 1000 µs. Oczekuj maksimum 1000 µs i średniej 500 µs. |
| Raport | Odczytaj `wifi_shield report` dwa razy w jednej sesji. Raport nie powinien zerować liczników. Nowe Beacony mogą zwiększyć ich wartości. |
| Dziennik i koniec | Odczytaj `wifi_shield log status`, potem `wifi_shield stop`. W osobnym uruchomieniu bez zamontowanej karty SD sprawdź, czy niedostępność dziennika pozostawia działający monitor. |

**DEAUTH i Evil Twin z zewnątrz.** Uruchom `wifi_shield start --only 1` dla własnego AP i nadaj drugim urządzeniem DEAUTH z BSSID tego AP na jego kanale. Oczekuj `[SHIELD/1] ALERT SOURCE=deauth TYPE=deauth BSSID=<cel> ... SEVERITY=alert`; `wifi_shield status` powinien zwiększyć `DEAUTH` i `ALERTS`. Powtórzenie w ciągu 10 s może zwiększyć licznik źródła bez drugiego alertu na UART. Następnie w oddzielnej sesji włącz drugi AP z tym samym SSID, lecz innym BSSID. Przy `--only 1` nie oczekuj alertu Trust dla obcego BSSID: filtr Shield wybiera zapisany cel. Do próby `TYPE=security_drift` uruchom `wifi_shield start --only 1 --protect-all` i użyj kontrolowanej zmiany profilu reklam **wybranego BSSID** przy zgodnej bazie Trust; samo skopiowanie SSID nie wystarczy. `wifi_shield report` powinien pokazać kampanię celu, a `critical` wymaga jeszcze obserwacji z innego źródła dla tego samego BSSID w oknie 30 s.

**CSA.** Nadaj zewnętrznym generatorem poprawną zapowiedź CSA z BSSID celu. Oczekuj `[SHIELD/2] EVENT SOURCE=deauth TYPE=csa_announcement ... SEVERITY=info`; sam taki wpis nie zwiększa `ALERTS`. Shield ma dla CSA własne okno publikacji 10 s, więc nie porównuj liczby wierszy z liczbą nadanych Beaconów.

### Jak to ulepszyć

- **Kampanie.** Przy przejściu do `critical` zapisać dwa źródła, ich czasy i różnicę w ms. Użytkownik powinien móc odtworzyć decyzję nawet wtedy, gdy UART pominął powtórzenie.
- **AP Health.** Pokazać liczbę poprawnych par czasowych obok jittera i czas nasłuchu na każdym kanale. Przy braku par wyświetlić brak pomiaru zamiast wartości wyglądającej jak idealne 0 µs.
- **Raport i dziennik.** Dodać wspólny numer sesji oraz liczniki zdarzeń połączonych, pominiętych w UART i niezapisanych na SD. W teście niedostępnej karty stan kampanii powinien pozostać możliwy do odczytania.

**Kod i testy.** [CLI](../main/wifi_shield_cli.c), [integracja](../main/wifi_shield.c), [liczniki](../main/wifi_shield_core.c), [kampanie](../main/wifi_shield_campaign.c), [AP Health](../main/wifi_shield_ap_health.c), [dziennik](../main/wifi_shield_journal.c), [UART](../main/wifi_shield_wire.c), [testy korelacji](../tests/wifi_shield_campaign_test.c), [testy pomiarów](../tests/wifi_shield_ap_health_test.c).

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

| Skrót | Znaczenie w dokumencie |
| --- | --- |
| AP / STA | Punkt dostępowy / stacja kliencka. |
| SSID / BSSID | Nazwa sieci / sześciobajtowy identyfikator konkretnej sieci podstawowej. |
| RX / TX / DA | Odbiór / nadawanie / adres docelowy. W rekordzie ramki `TX` jest adresem deklarowanego nadajnika. |
| RSSI | Wskaźnik siły odebranego sygnału. −50 dBm to sygnał silniejszy od −70 dBm. |
| IE / FCS | Element informacyjny / końcowe pole kontrolne ramki. |
| WPS / WSC / EAPOL | Wi-Fi Protected Setup / Wi-Fi Simple Configuration / przenoszenie EAP w sieci lokalnej. |
| SAE / AKM | Simultaneous Authentication of Equals / mechanizm uwierzytelniania i zarządzania kluczami. |
| RSN / RSNXE / PMF | Informacje o zabezpieczeniach sieci / ich rozszerzenie / ochrona ramek zarządzania. |
| TSF / TU | Zegar synchronizacji AP / jednostka 1024 µs. Czas lokalny od uruchomienia JanOS ma inną podstawę. |
| BLE / NVS / UART | Bluetooth Low Energy / trwały magazyn ustawień / interfejs szeregowy konsoli. |
| OUI / ARP / DHCP | Prefiks organizacji w adresie MAC / odwzorowanie IPv4 na MAC / konfiguracja adresacji sieciowej. |

Testy hostowe sprawdzają m.in. dekodowanie bajtów, granice czasu, przepełnienia tablic, kolejność decyzji i format wierszy. Przykłady liczbowe pokazują działanie reguł. Poza wskazanym wierszem z testu CSA nie są zapisami pomiaru radiowego. Do oceny zachowania sterownika, pokrycia kanałów i rzeczywistego odbioru potrzebny jest pomiar na urządzeniu.
