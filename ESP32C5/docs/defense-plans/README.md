# Plany wykonania defensywy JanOS

Plan nadrzędny: [plan-naprawy-defensywa.md](../plan-naprawy-defensywa.md).
Punkt startowy: [plan-naprawy-status.md](../plan-naprawy-status.md), stan z 22 grudnia 2026.
Ten katalog rozbija etapy 1–5 na małe, samodzielne zadania. Nie zastępuje planu
nadrzędnego. Po każdym zadaniu należy zaktualizować status na podstawie kodu i
wyników weryfikacji, zanim zacznie się następne.

**Korekta punktu startowego:** przegląd wykazał, że dwa walidatory w
`wifi_security_runtime.c` przyjmują moduły najwyżej do
`WIFI_SECURITY_MODULE_DEAUTH_V2`, a `DEFENSE` ma następny numer. Statycznie
blokuje to `defense start`. D01 zaczyna się od poprawki i testu udanego startu;
status uwzględnia już tę blokadę.

| ID | Plan | Zależność | Etap nadrzędny |
| --- | --- | --- | --- |
| D01 | [Domknięcie sesji i globalnego stop](01-sesja-stop.md) | — | 1 |
| D01b | [Start bez skanu i pokrycie kanałów](01b-kanaly.md) | D01 | 1 |
| D02 | [Oddzielenie starego deauth od v2](02-deauth-legacy.md) | D01b | 2 |
| D03 | [Wyłączenie produktów i profilu Shield](03-shield-cleanup.md) | D02 | 2 |
| D03b | [Usunięcie AP Health, kampanii i dziennika](03b-shield-modules.md) | D03 | 2 |
| D04 | [Evil twin i zaufany baseline](04-evil-twin.md) | D03b | 3 |
| D05 | [CSA i sprawdzenie kanału docelowego](05-csa.md) | D03b | 3 |
| D06 | [Tempo SAE i anti-clogging](06-sae.md) | D03b | 3 |
| D07 | [Sekwencje WPS](07-wps.md) | D03b | 3 |
| D08 | [Niepełny PMKID](08-pmkid.md) | D03b | 3 |
| D09 | [Wabik za `--active`](09-decoy.md) | D01, D08 | 4 |
| D10 | [Decyzja o akcji wobec portalu](10-portal.md) | D04 | 4 |
| D10b | [Warunkowa akcja portalowa](10b-portal-akcja.md) | D10: decyzja „wykonać” | 4 |
| D11 | [Dokumentacja i kontrakt UART](11-dokumentacja-klienci.md) | D01, D01b, D02, D03, D03b, D04–D10; D10b jeśli zatwierdzony | 5 |
| D12 | [Migracja Tab5](12-tab5.md) | D11 | 5 / klient |
| D13 | [Migracja CardputerADV](13-cardputeradv.md) | D11 | 5 / klient |

Po D03b detektory D04–D08 są logicznie niezależne, ale wszystkie dotykają
`defense_core` i jego kontraktu. Przy pracy sekwencyjnej można je robić w
kolejności tabeli. D11 należy aktualizować także częściowo po każdym kroku,
aby status nie opisywał nieistniejących funkcji.
Jeżeli D10 kończy się decyzją „nie wykonywać”, odnotować zmianę zakresu
aktywnej akcji portalowej w planie nadrzędnym i statusie. W przeciwnym razie
ukończyć D10b przed zamknięciem etapu 4.

## Stałe reguły wykonania

- Zachować `deauth_detector` oraz osobne BLE follower, `client_isolation_audit`
  i `router_audit` zgodnie z planem nadrzędnym.
- Pasywne `defense start` nie może nadawać ani łączyć się z AP. `--active`
  pozostaje bez skutków, dopóki dany moduł nie przejdzie własnego planu.
- Błąd zatrzymania nie zwalnia lease ani pamięci pożyczonej przez callback lub
  worker. Ponowne `stop` musi móc dokończyć sprzątanie.
- Raportować osobno: testy hostowe, build firmware, urządzenie i transmisję RF.
  Sam wynik hostowy nie potwierdza pracy radia na ESP32-C5.
- Po każdym planie: przegląd diffu, `git diff --check`, odpowiednie testy
  hostowe i aktualizacja [statusu](../plan-naprawy-status.md). Build firmware
  i próby na urządzeniu są odrębnymi krokami. Bez automatycznego commitu,
  pushowania lub flashowania.

## Zmiana planu

Jeżeli wynik testu lub ograniczenie radia wymusi zmianę kolejności, wpisać
przyczynę i nową zależność do tej tabeli oraz statusu. Nie oznaczać planu jako
ukończonego, gdy działa tylko rdzeń bez wpięcia w sesję albo gdy istnieje tylko
test hostowy bez wymaganego builda.
