# D10b — Warunkowa, ograniczona akcja wobec portalu

**Etap:** 4. **Stan wejściowy:** D10 udokumentował na własnym AP wiarygodną
identyfikację celu, zgodę na aktywną próbę oraz bezpieczny powrót do sesji
radia. **Zależność:** pozytywna decyzja D10. Bez niej tego planu nie wykonywać.

## Praca

1. Dodać oddzielną ścieżkę aktywną, uzbrajaną wyłącznie przez `--active` i
   pozytywny warunek identyfikacji celu z D10. `evil_twin_suspect` sam w sobie
   nie wystarcza do uruchomienia żądań.
2. Ograniczyć czas, liczbę żądań i obciążenie radia; `stop` musi przerwać akcję
   i przywrócić pasywną sesję lub zatrzymać ją z zachowaniem lease przy błędzie.
3. Rozdzielić telemetrię wykrycia, decyzji, próby i wyniku. Nie drukować
   sukcesu na podstawie samego wysłania żądania.

## Weryfikacja i koniec

- Host: testy braku akcji bez `--active`, błędnej identyfikacji, limitów,
  przerwania i błędu powrotu do sesji. Testy wyłącznie wobec lokalnego serwera.
- Komendy (`test_defense_portal_action.py` do utworzenia):

  ```powershell
  python tests/test_evil_twin_core.py
  python tests/test_defense_portal_action.py
  python tests/test_defense_session.py
  ```

- Build i test na własnym AP są osobnymi dowodami. Status planu odróżnia
  prototyp hostowy od potwierdzonego działania na urządzeniu.

**Cofnięcie:** wyłączyć aktywną ścieżkę; pasywny `evil_twin_suspect` działa dalej.
