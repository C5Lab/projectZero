# D06 — Tempo SAE Commit i tokenów anti-clogging

**Etap:** 3. **Stan wejściowy:** istnieje `sae_guard_core`, ale `defense` nie
podaje osobnej metryki Commit/s. **Zależność:** D03b.

## Praca

1. Dodać do rdzenia ograniczony tracker okna czasowego per BSSID i kierunek
   ramek. Nazwać osobno Commit/s oraz tempo odpowiedzi anti-clogging.
2. Dobrać progi wraz z minimalną liczbą próbek, oknem i cooldownem; opisać
   zachowanie przy hoppingu i stratach RX.
3. Wpiąć alert `sae_commit_flood` i ostrożnie nazwany alert burzy tokenów.
   Nie twierdzić, że z samych ramek wynika potwierdzony DragonDrain.
4. Zachować przydatne obecne alerty malformed/group churn do czasu ich
   jawnego porównania z nowymi progami.

## Weryfikacja i koniec

- Host: normalna wymiana, wysoki Commit/s, retransmisje, kilka BSSID,
  nieciągły nasłuch, rollover licznika i cooldown.
- Komendy (`test_defense_sae.py` do utworzenia):

  ```powershell
  python tests/test_sae_guard_core.py
  python tests/test_defense_sae.py
  python tests/test_defense_session.py
  ```
- Liczniki `status` odpowiadają rzeczywiście wydanym alertom. Build osobno.

**Cofnięcie:** wyłączyć nowe progi bez usuwania istniejącego `sae_guard_core`.
