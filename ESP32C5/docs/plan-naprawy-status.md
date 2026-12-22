# Status planu naprawy warstwy defensywnej

Stan względem [plan-naprawy-defensywa.md](plan-naprawy-defensywa.md),
sprawdzony w drzewie źródłowym 22 grudnia 2026.

**Skrót:** wykonany jest prawie cały etap 1 (szkielet `defense`).
Etapy 2–5 nie ruszyły. Jest działająca pasywna sesja `defense` ze starymi
detektorami. Brakuje sprzątania starej infrastruktury, nowych detekcji,
kontr za `--active` i dokumentacji. Następny krok planu to etap 2.

## Etap 1 — zrobione

Komenda UART jest zarejestrowana:

```text
defense start [--only idx...] [--active]
defense status
defense stop
```

Siedzi na `wifi_security_runtime` (`WIFI_SECURITY_MODULE_DEFENSE`), z hoppingiem
kanałów, filtrem `--only` (`deauth_target_core`) i jednym callbackiem +
drukarzem `[DEFENSE] ALERT|EVENT SOURCE=… TYPE=…`.

Wpięte istniejące rdzenie:

| Źródło | Co działa teraz |
| --- | --- |
| deauth | prosty licznik tempa per BSSID → `deauth_flood` |
| CSA | sam parser → EVENT `csa` (bez weryfikacji pustego kanału) |
| WPS | stary `wps_guard` (fragmenty) → `wps_anomaly` / `wps_retry` |
| SAE | stary `sae_guard` → `sae_unconfirmed` / `sae_malformed` / `sae_group_churn` |
| trust | diff baseline → `trust_drift` |

Kod: [defense.c](../main/defense.c), [defense_core.c](../main/defense_core.c),
[defense.h](../main/defense.h), [defense_core.h](../main/defense_core.h),
klej platformowy w [main.c](../main/main.c). Admission traktuje `defense` jak
pozostałe komendy security (`janos_console_admission.c`).

## Etap 1 — niedokończone

Plan na końcu etapu 1 kazał **usunąć warstwę profilu**. Nie usunięto:
`wifi_shield` / `wps_guard` / `sae_guard` / `wifi_trust` nadal się initują
przy starcie, nadal są w CMake, nadal mają własne `stop` w globalnym `stop`.
`defense_stop()` **nie** jest wołane z `cmd_stop`.

`--active` jest parsowane, ale **bezwładne** — komentarz w kodzie:

```c
bool active; /* --active: arm counter-measures (Stage 1: parsed, inert). */
```

Brak testów hostowych `defense_*`. Admission/registry nadal oczekują starej
powierzchni (`wifi_shield`, `deauth_detector_v2`):
[test_legacy_console_registry.py](../tests/test_legacy_console_registry.py)
nadal asertuje rejestrację `wifi_shield`.

Stary `deauth_detector` zostaje — zgodnie z planem. `deauth_detector_v2` nie
jest już zarejestrowany w konsoli, ale ścieżka v2 w `main.c` żyje
(`cmd_deauth_detector_impl` z flagą `details`,
`deauth_detector_v2_profile_consume`, lease `JANOS_RADIO_OWNER_DEFENCE`).

## Etapy 2–5 — nie zrobione

| Etap | Status |
| --- | --- |
| **2** AP Health, kampania, dziennik SD, `QUARANTINED`, martwy kod defence, rozbicie `cmd_deauth_detector_impl` | nadal w drzewie (`wifi_shield_ap_health.c`, `wifi_shield_campaign.c`, `wifi_shield_journal.c`, `detector_defence_lease_generation`, …) |
| **3** nowe detektory | brak `evil_twin_core`, `csa_redirect_empty`, `sae_commit_flood`, `wps_pixie_suspect` / `wps_pin_brute`, `pmkid_half_handshake` |
| **4** kontry za `--active` | brak trackera kadencji i floodu formularza; `deauth_defence_core` nieodchudzony |
| **5** dokumentacja | [komendy-defensywne-janos.md](komendy-defensywne-janos.md) nadal opisuje `wps_guard` / `sae_guard` / Shield / v2 |

## Detektory (sekcja 4 planu)

| # | Detektor | Stan dziś względem planu |
| --- | --- | --- |
| 1 | Deauth / Disassoc | częściowo: kompaktowy licznik w sesji `defense`; ciężki `deauth_detector_v2` i forensyka nadal w `main.c` |
| 2 | CSA + pusty kanał | parser jest, weryfikacji `csa_redirect_empty` brak |
| 3 | Evil twin (fuzzy SSID) | brak (`evil_twin_core`, Levenshtein‑1, zero-width) |
| 4 | SAE flood / dragon drain | bez zmian: nadal `unconfirmed_commits`, brak `sae_commit_flood` i stormu anti-clogging |
| 5 | WPS pixie / PIN brute | brak (tylko koperta/fragmenty EAPOL, nie typ wiadomości WSC M1→M4) |
| 6 | Niepełny PMKID | brak (`pmkid_half_handshake` nie istnieje; heurystyka `pmkid_probe_detector` zostaje) |

## Co usunąć (sekcja 6) — nic nie usunięto

Nadal obecne:

- warstwa „profilu” Shield (`wifi_shield.c`, tokeny skanu/radia, mutex profilu)
- zdublowany `QUARANTINED` na lease i profilu
- AP Health (`wifi_shield_ap_health.c`)
- korelator kampanii (`wifi_shield_campaign.c`)
- dziennik SD (`wifi_shield_journal.c` + platforma w `main.c`)
- martwy kod defence: `detector_defence_lease_generation`,
  `detector_defence_restore_valid`, `JANOS_RADIO_OWNER_DEFENCE`,
  zaślepka `deauth_detector_v2_profile_consume`
- `cmd_deauth_detector_impl` (~650 linii, dwa produkty)

## Testy hostowe (sekcja 7)

Zachowane stare: `wps_guard_core`, `sae_guard_core`, `csa_detector`,
`client_isolation`, `router_audit`, `wifi_trust_core`.

Nowych z planu brak:

- `evil_twin_core`
- CSA pusty kanał
- SAE flood
- WPS pixie/brute
- PMKID half-handshake
- kadencja defence (deauth + PMKID → wabik)

Nie ma też żadnego `defense_core_test` / `defense_integration_test`.

## Konsola i klienci

Zarejestrowane: `defense`, stary `deauth_detector`.
Niezarejestrowane w konsoli, ale nadal kompilowane i initowane:
`wps_guard`, `sae_guard`, `wifi_trust`, `wifi_shield`.

Dokumentacja klientów UART (Tab5/Cardputer, skill `janos`) i
[komendy-defensywne-janos.md](komendy-defensywne-janos.md) nie znają
powierzchni `defense` — to ryzyko z sekcji 9 planu, nadal otwarte.
