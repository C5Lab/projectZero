# D11 — Kontrakt UART, dokumentacja i klienci

**Etap:** 5. **Stan wejściowy:** dokumentacja opisuje stare komendy, a klienci
Tab5/Cardputer mogą ich nadal używać. **Zależność:** wyniki D01, D01b, D02,
D03, D03b i D04–D10 oraz D10b, jeżeli D10 zatwierdzi aktywną akcję portalową.

## Praca

1. Zaktualizować `komendy-defensywne-janos.md`: składnię `defense`, formaty
   ALERT/EVENT/status, zakres `--only`, pasywny tryb domyślny i faktycznie
   dostępne działania `--active`.
2. Przygotować konkretny kontrakt migracji klientów: komendy, wejścia,
   przykładowe linie odpowiedzi, błędy i reguły stop. Wykonanie jest w D12 i
   D13, w osobnych repozytoriach.
3. Zachować opis wyjątków: starego `deauth_detector`, BLE follower,
   `client_isolation_audit` i `router_audit`.
4. Zaktualizować status planu, listę testów i ograniczenia dowodu sprzętowego.

## Weryfikacja i koniec

- Każda udokumentowana komenda jest zarejestrowana, a przykład wyjścia pasuje
  do formatowania w kodzie; test dokumentacji/registry przechodzi.
- Kontrakt dla D12/D13 jest kompletny; nie deklarować działania klientów przed
  wykonaniem ich planów.
- Komendy (`test_defense_docs.py` do utworzenia):

  ```powershell
  python tests/test_defense_docs.py
  python tests/test_legacy_console_registry.py
  ```

**Cofnięcie:** poprawić opis do stanu faktycznego kodu; nie przywracać starych
komend wyłącznie dla zgodności z dokumentacją.
