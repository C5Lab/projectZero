# D05 — CSA i pasywne sprawdzenie kanału docelowego

**Etap:** 3. **Stan wejściowy:** CSA daje tylko `EVENT csa`; po D01b hopping
obejmuje dozwolone kanały, lecz nie rezerwuje czasu nasłuchu po CSA.
**Zależność:** D03b.

## Praca

1. Dodać stan oczekującej obserwacji per BSSID: kanał źródłowy, `TO`, czas,
   beacon interval, termin i wynik.
2. Przyznać kanałowi `TO` okno nasłuchu w tym samym workerze bez dodatkowego
   zadania i bez blokowania zatrzymania sesji. Zapisać rzeczywisty czas nasłuchu.
3. Wyemitować `csa_redirect_empty` tylko po wystarczającym czasie nasłuchu i
   bez beacona celu. W razie strat RX, nieudanego tune lub braku czasu zwrócić
   wynik niepewny, a nie alert o pustym kanale.
4. Zachować informacyjny `EVENT csa` i limit duplikatów.

## Weryfikacja i koniec

- Host: beacon celu na `TO`, obcy BSSID na `TO`, brak celu, utrata RX,
  nieudany tune, ponowne CSA, wrap zegara, stop w trakcie obserwacji.
- Komendy (`test_defense_csa.py` do utworzenia):

  ```powershell
  python tests/test_csa_detector.py
  python tests/test_defense_csa.py
  python tests/test_defense_session.py
  ```
- Odrębny test sprzętowy jest potrzebny do potwierdzenia czasu przełączania
  kanału i faktycznych strat beaconów.

**Cofnięcie:** wyłączyć nowy werdykt pustego kanału, pozostawiając parser i
informacyjny event CSA.
