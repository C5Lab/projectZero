# D08 — EAPOL-M1 z PMKID bez M2

**Etap:** 3. **Stan wejściowy:** `pmkid_parse_frame()` już rozpoznaje PMKID w
EAPOL; `defense` nie śledzi pary M1/M2. **Zależność:** D03b.

## Praca

1. Wykorzystać publiczny parser `pmkid_parse_frame()` do identyfikacji PMKID;
   prywatne `parse_rsn()` służy RSN IE w ramkach asocjacji.
2. Zbudować ograniczony tracker pary (BSSID, STA, replay counter), walidować
   M1/M2 i wygaszać oczekiwanie po jawnym oknie czasowym.
3. Wystawić `pmkid_half_handshake` jako podejrzenie tylko, gdy sesja rzeczywiście
   nasłuchiwała właściwego kanału; przy stracie RX lub przerwie hoppingu wynik
   pozostaje niepewny.
4. Dopiero po porównaniu wyników i testów usunąć heurystykę
   `pmkid_probe_detector` z tej ścieżki.

## Weryfikacja i koniec

- Host: M1 z/bez PMKID, M2 w oknie i poza oknem, retransmisja M1, kilka STA,
  utrata RX i wygaśnięcie. Dodać wpięcie do `defense` i licznika `status`.
- Komendy (`test_defense_pmkid.py` do utworzenia):

  ```powershell
  python tests/test_pmkid.py
  python tests/test_pmkid_probe_detector.py
  python tests/test_defense_pmkid.py
  python tests/test_defense_session.py
  ```
- Build osobno; test hostowy nie dowodzi kompletnego przechwytu radiowego.

**Cofnięcie:** wyłączyć nowy alert i zachować dotychczasową ścieżkę pasywną.
