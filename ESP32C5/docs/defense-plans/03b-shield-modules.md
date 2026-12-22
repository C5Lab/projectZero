# D03b — Usunięcie AP Health, kampanii i dziennika Shield

**Etap:** 2. **Stan wejściowy:** D03 odłączył produkty i profil Shield, lecz
AP Health, korelator kampanii, dziennik SD i ich adaptery mogą nadal istnieć
w kodzie oraz CMake. **Zależność:** D03 z przejściem testów i builda.

## Praca

1. Sprawdzić pozostałe odwołania do `wifi_shield_ap_health`,
   `wifi_shield_campaign`, `wifi_shield_journal` i adapterów w `main.c`.
2. Usunąć nieosiągalne ścieżki, pamięć statyczną, zadanie dziennika, typy i
   źródła CMake. Zachować wspólne rdzenie, w tym parser WSC potrzebny D07.
3. Zaktualizować lub usunąć testy dotyczące wyłącznie usuniętych produktów;
   testy wspólnego runtime’u i rdzeni detektorów muszą zostać.
4. Sprawdzić budżet pamięci po usunięciu dużych buforów i brak zdublowanego
   stanu `QUARANTINED` w profilu Shield; inne moduły mogą mieć własne stany.

## Weryfikacja i koniec

- Host: `defense` i stary `deauth_detector` nadal działają, a testy wspólnych
  rdzeni przechodzą; brak odwołań do usuniętych modułów.
- Komendy:

  ```powershell
  python tests/test_defense_session.py
  python tests/test_wifi_security_runtime.py
  python tests/test_wps_guard_core.py
  python tests/test_sae_guard_core.py
  rg -n 'wifi_shield_(ap_health|campaign|journal)' main
  ```

- Build ESP-IDF jest osobną bramką przed etapem 3; sprawdza linkowanie po
  zmianie CMake. Odnotować dokładnie zachowane i usunięte pliki.

**Cofnięcie:** przy brakującym symbolu przywrócić minimalną potrzebną
zależność i ustalić jej właściciela, zamiast przywracać cały produkt Shield.
