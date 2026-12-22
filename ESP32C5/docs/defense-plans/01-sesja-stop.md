# D01 — Domknięcie sesji `defense` i globalnego `stop`

**Etap:** 1. **Stan wejściowy:** `defense start/status/stop` istnieją, ale
`defense start` jest odrzucany przez oba walidatory w
`main/wifi_security_runtime.c`, bo enum `DEFENSE` jest po `DEAUTH_V2`.
Globalne `cmd_stop` nie woła `defense_stop()`; brak testu hostowego sesji.
**Zależność:** brak.

## Praca

1. Poszerzyć oba sprawdzenia zakresu modułów w `wifi_security_runtime_start`
   i `session_config_valid` o `WIFI_SECURITY_MODULE_DEFENSE`. Test musi
   przejść rzeczywistą ścieżkę startu sesji na fałszywych hookach.
2. Dodać `defense_stop(5000)` przed ogólnym zatrzymaniem runtime’u i przed
   bezpośrednim wyłączeniem promiscuous/callback radia w `cmd_stop`.
3. Sprawdzić kolejność cleanup dla startu w toku, działającej sesji i błędu
   worker join / przywrócenia kanału. Zachować możliwość ponownego `stop`.
4. Dodać test hostowy `defense_core` i test ścieżki start/stop z fałszywymi
   hookami; zaktualizować test rejestru konsoli, który nadal wymaga Shield.
5. Upewnić się, że `defense status` zgłasza stan i liczniki po zatrzymaniu.

## Weryfikacja i koniec

- Host: testy nowej sesji, `janos_console_admission` i rejestru konsoli.
- Komendy (dwa pierwsze pliki testowe są do utworzenia):

  ```powershell
  python tests/test_defense_core.py
  python tests/test_defense_session.py
  python tests/test_wifi_security_runtime.py
  python tests/test_janos_console_admission.py
  python tests/test_legacy_console_registry.py
  ```
- Kod: globalne `stop` nie dotyka zasobów radia przed zwolnieniem sesji
  `defense`; awaria cleanup pozostawia lease i daje się ponowić.
- Zaktualizować status planu z dokładnymi wynikami. Build firmware osobno.

**Cofnięcie:** przy regresji cofnąć zmianę kolejności `cmd_stop`, zachowując
test odtwarzający problem; nie uwalniać lease na ślepo.
