# D07 — Typy wiadomości WPS i powtarzane niepowodzenia

**Etap:** 3. **Stan wejściowy:** `defense` używa `wps_guard_core` dla koperty i
fragmentów EAPOL; `wifi_shield_wps` ma parser typu WSC. **Zależność:** D03b.

## Praca

1. Zachować potrzebny parser WSC po usunięciu produktu Shield; rdzeń ma
   składać fragmenty i rozróżniać M1–M8, ACK, NACK i DONE.
2. Dodać ograniczony tracker per (BSSID, STA) z czasem, kierunkiem i liczbą
   powtórzonych niepowodzeń. Wymagać kompletnej, poprawnej wiadomości.
3. Wystawić `wps_pin_brute` jako podejrzenie po powtarzanych NACK/M4.
   Zbadać, czy poprawnie złożone, odrębne sesje WSC ujawniają powtarzany nonce
   po odrzuceniu retransmisji. Tylko taki jawnie opisany sygnał może dać
   `wps_pixie_suspect`; sama sekwencja WSC nie dowodzi Pixie Dust.
4. Jeżeli sygnału nie da się wiarygodnie obserwować, jawnie zmienić zakres i
   nazwę alertu w planie nadrzędnym oraz statusie przed zamknięciem D07.

## Weryfikacja i koniec

- Host: M1–M4, NACK, retransmisja, fragmentacja, błędna długość, wielu STA,
  wygaśnięcie sesji, nonce w odrębnych sesjach i limit pamięci.
- Komendy (`test_defense_wps.py` do utworzenia):

  ```powershell
  python tests/test_wps_guard_core.py
  python tests/test_wifi_shield_wps.py
  python tests/test_defense_wps.py
  python tests/test_defense_session.py
  ```
- Dokumentacja rozdziela obserwację WSC od diagnozy podatności WPS.
  Build osobno.

**Cofnięcie:** pozostawić stare alerty koperty WPS i wyłączyć klasyfikację
sekwencji, jeżeli daje niepotwierdzone wyniki.
