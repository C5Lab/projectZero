# D04 — Evil twin na podstawie zaufanego SSID

**Etap:** 3. **Stan wejściowy:** `defense` porównuje profile po BSSID i sam
zapisuje nowo widziany BSSID do pasywnego baseline. **Zależność:** D03b.

## Praca

1. Zdefiniować źródło zaufanych SSID/BSSID i politykę jego aktualizacji;
   pierwszy napotkany beacon nie może automatycznie uczynić rogue AP zaufanym.
2. Dodać ograniczony pamięciowo rdzeń normalizacji SSID: końcowe spacje,
   niewidoczne znaki Unicode i odległość edycyjną 1. Ustalić zachowanie dla
   bajtowego SSID, niepoprawnego UTF-8 i pustej nazwy.
3. Zmienić filtr `--only`: wybrane BSSID są sieciami chronionymi, ale beacony
   innych BSSID muszą dojść do porównania SSID. Inne detektory nadal filtrują
   zgodnie ze swoim zakresem.
4. Wpiąć `evil_twin_suspect` jako alert podejrzenia, bez aktywnego działania.

## Weryfikacja i koniec

- Host: spacja końcowa, U+200B, Levenshtein-1, identyczny SSID pod obcym
  BSSID, obcy SSID, niepoprawny UTF-8, `--only` i pełna tablica profili.
- Komendy (nowe testy do utworzenia):

  ```powershell
  python tests/test_evil_twin_core.py
  python tests/test_defense_session.py
  python tests/test_wifi_trust_core.py
  ```
- Alert nie oznacza potwierdzonej tożsamości AP. Build firmware osobno.

**Cofnięcie:** przy nadmiarze fałszywych alertów wyłączyć tylko źródło twin,
zostawiając pasywny trust diff.
