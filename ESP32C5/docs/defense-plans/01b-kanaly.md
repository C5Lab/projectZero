# D01b — Start bez skanu i pokrycie kanałów

**Etap:** 1. **Stan wejściowy:** `defense start` wymaga niepustej migawki skanu,
a hopping obejmuje wyłącznie kanały zapisanych AP. Plan nadrzędny obiecuje
nasłuch wszystkich BSSID bez `--only`. **Zależność:** D01.

## Praca

1. Ustalić kontrakt: bez `--only` start działa bez wcześniejszego skanu i
   obejmuje dozwolone kanały wybranego kraju/pasma; `--only` nadal wymaga
   poprawnych indeksów z aktualnego skanu.
2. Zbudować listę kanałów z `wifi_channel_policy`, respektując ograniczenia
   ESP32-C5 i aktualną konfigurację kraju. Nie traktować starej listy skanów
   jako pełnego wykazu kanałów.
3. Dodać status pokrycia: liczba kanałów, czas dwell i informacja o błędach
   tune. Nasłuch wszystkich BSSID nie oznacza ciągłej obserwacji każdego
   kanału; alerty zależne od braku ramki muszą tę lukę uwzględniać.

## Weryfikacja i koniec

- Host: start bez skanu, `--only` bez skanu, dozwolone/niedozwolone kanały,
  błąd tune, stop podczas hoppingu i aktualizacja statusu.
- Komendy (`test_defense_channels.py` do utworzenia):

  ```powershell
  python tests/test_defense_session.py
  python tests/test_defense_channels.py
  python tests/test_wifi_channel_policy.py
  ```

- Build firmware osobno. Na urządzeniu sprawdzić, które kanały sterownik
  faktycznie pozwala monitorować; host nie jest dowodem pokrycia RF.

**Cofnięcie:** jeżeli nie można zagwarantować pełnego zestawu kanałów,
zostawić jawny zakres w `status` i skorygować obietnicę planu nadrzędnego.
