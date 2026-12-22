# D02 — Oddzielenie starego `deauth_detector` od v2

**Etap:** 2. **Stan wejściowy:** komenda v2 nie jest rejestrowana, ale jej
gałęzie i stan nadal są w `main.c`, szczególnie w
`cmd_deauth_detector_impl(..., details)`. **Zależność:** D01b.

## Praca

1. Zabezpieczyć hostowym testem kontrakt starej komendy: indeksy kanałów,
   `--only`, format wyjścia i globalne `stop`.
2. Wydzielić ścieżkę starego detektora, usunąć niedostępne gałęzie `details`/v2,
   profile consume, trace/forensics i nieużywany stan Defence.
3. Usunąć lease `JANOS_RADIO_OWNER_DEFENCE` tylko gdy żaden osiągalny kod go nie
   używa. Zachować lease `SECURITY_MONITOR` sesji `defense`.
4. Zmienić admission i testy: nie mogą oczekiwać startu niezarejestrowanej v2,
   lecz muszą nadal chronić stary `deauth_detector`.

## Weryfikacja i koniec

- Testy starej komendy, admission i `defense` przechodzą; brak osiągalnej
  ścieżki v2 ani jej osobnego stop.
- Komendy:

  ```powershell
  python tests/test_deauth_detector_watch.py
  python tests/test_janos_console_admission.py
  python tests/test_legacy_console_registry.py
  python tests/test_defense_session.py
  ```
- `deauth_detector` nadal startuje i zatrzymuje się według starego kontraktu.
- Diff nie usuwa kodu wspólnego z `defense` bez zastępstwa. Build osobno.

**Cofnięcie:** przy zmianie wyjścia starej komendy przywrócić jej ścieżkę z
testu kontraktu; nie przywracać rejestracji v2 jako obejścia.
