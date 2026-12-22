# D10 — Decyzja o aktywnej akcji wobec portalu

**Etap:** 4. **Stan wejściowy:** `evil_twin_suspect` jest jedynie podejrzeniem
na podstawie SSID; połączenie STA może przerwać nasłuch promiscuous.
**Zależność:** D04.

## Praca

1. Sprawdzić na własnym AP, czy ESP32-C5 potrafi wykonać połączenie z portalem
   z gwarantowanym powrotem do sesji i odzyskaniem lease. Opisać wynik, nie
   zakładać współistnienia dwóch trybów radia.
2. Ustalić wiarygodne kryterium identyfikacji celu i zakres autoryzacji.
   Podobieństwo SSID nie jest potwierdzeniem rogue AP.
3. Zdefiniować limit czasu i liczby żądań oraz stop. Jeśli nie da się spełnić
   warunków identyfikacji i odzyskania sesji, pozostawić moduł wyłączony i
   opisać decyzję w planie nadrzędnym.

## Weryfikacja i koniec

- Rezultatem jest decyzja z dowodem z własnego sprzętu: wykonać osobny,
  ograniczony [D10b](10b-portal-akcja.md) albo usunąć punkt aktywnego portalu
  z planu nadrzędnego i statusu.
- Brak automatycznej akcji po samym `evil_twin_suspect`.
- Komendy do przeglądu kontraktu przed próbą sprzętową:

  ```powershell
  python tests/test_evil_twin_core.py
  python tests/test_defense_session.py
  rg -n 'esp_wifi_connect|esp_wifi_set_promiscuous|esp_http_client' main
  ```

**Cofnięcie:** żadne zmiany radiowe nie są wymagane; pasywny alert pozostaje.
