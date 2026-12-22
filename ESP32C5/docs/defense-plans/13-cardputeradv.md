# D13 — Migracja klienta CardputerADV na `defense`

**Etap:** 5, osobne repozytorium klienta. **Stan wejściowy:** firmware ma
kontrakt z D11, a CardputerADV może nadal polegać na wyjściu v2/Defence.
**Zależność:** D11. Pracować w repozytorium `M5MonsterC5-CardputerADV`, po
sprawdzeniu jego aktualnego brancha i lokalnych zmian.

## Praca

1. Wyszukać wywołania starych komend i parsowanie ich rekordów. Zastąpić je
`defense start/status/stop` tam, gdzie UI ma pokazywać wspólną sesję; zachować
osobną funkcję starego `deauth_detector`, jeżeli jest używana świadomie.
2. Dodać parser `[DEFENSE] ALERT|EVENT` i liczników status zgodny z D11.
   Nie przedstawiać `evil_twin_suspect` ani `pmkid_half_handshake` jako dowodu
   tożsamości sprawcy.
3. Obsłużyć busy, stop pending, brak obsługi komendy w starszym firmware i
   zniknięcie opcjonalnych rekordów forensics.

## Weryfikacja i koniec

- Host w repozytorium CardputerADV: istniejący test ekranu oraz nowy
  `test_defense_uart_contract.py` (do utworzenia).
- Komendy wykonywane z katalogu repozytorium CardputerADV:

  ```powershell
  python tests/test_deauth_detector_screen.py
  python tests/test_defense_uart_contract.py
  ```

- Test sprzętowy UART z właściwą wersją firmware jest osobnym dowodem.
  Bez automatycznego commitu/pusha.

**Cofnięcie:** pozostawić ekran nieaktywny dla niezgodnego firmware zamiast
wysyłać nieistniejącą komendę.
