# D03 — Wyłączenie produktów i profilu Shield

**Etap:** 2. **Stan wejściowy:** stare moduły nadal inicjują się w `main.c` i
kompilują w CMake; `wifi_security_runtime` nadal używa typów `wifi_shield`.
**Zależność:** D02. AP Health, kampania i dziennik są osobnym planem D03b.

## Praca

1. Odłączyć inicjalizację i stop `wifi_shield`, `wps_guard`, `sae_guard` i
   `wifi_trust` jako osobnych produktów; zachować ich rdzenie używane przez
   `defense`. Usunąć nieosiągalne haki ich profili z `main.c`.
2. Usunąć warstwę profilu Shield i jej tokeny, bez ruszania jeszcze AP Health,
   kampanii oraz dziennika SD. Przenieść typy potrzebne wspólnemu runtime’owi
   z nagłówków Shield do neutralnych nagłówków.
3. Zachować stan `QUARANTINED` na lease; usunąć jedynie jego duplikat w profilu.
4. Zaktualizować registry, admission i testy usuniętej powierzchni. Usunąć z
   CMake tylko źródła, które po tej zmianie są rzeczywiście nieużywane.

## Weryfikacja i koniec

- Host: testy runtime’u, rdzeni WPS/SAE/trust, admission i rejestru.
- Komendy:

  ```powershell
  python tests/test_wifi_security_runtime.py
  python tests/test_wps_guard_core.py
  python tests/test_sae_guard_core.py
  python tests/test_wifi_trust_core.py
  python tests/test_janos_console_admission.py
  python tests/test_legacy_console_registry.py
  ```
- Brak inicjalizacji i komend Shield; `defense` i stary `deauth_detector` nadal
  przechodzą testy. Build ESP-IDF jest odrębną bramką przed D03b.
- Przy nieudanym cleanup lease nadal blokuje nowego właściciela radia.

**Cofnięcie:** przy błędzie kompilacji odtworzyć tylko potrzebny typ lub adapter,
nie cały profil; zatrzymać usuwanie do czasu przejścia builda.
