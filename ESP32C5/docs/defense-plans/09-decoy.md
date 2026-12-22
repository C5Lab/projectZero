# D09 — Automatyczny wabik za `--active`

**Etap:** 4. **Stan wejściowy:** flaga `--active` jest parsowana, ale nie ma
skutku; istnieją `wpa_decoy` i stary `deauth_defence_core`. **Zależność:** D01,
D08.

## Praca

1. Wydzielić deterministyczny tracker kadencji deauth per BSSID oraz PMKID/M1
   tego samego celu. Pojedynczy deauth, gwałtowny jednorazowy burst i niepewna
   obserwacja M1 nie uzbrajają emisji.
2. Dodać jawny gate `--active`, limit emisji, cooldown i natychmiastowe
   wyłączenie przy `stop` lub utracie lease. Nie nadawać z callbacku RX.
3. Odchudzić stary `deauth_defence_core` po przeniesieniu potrzebnych reguł.
4. Ustalić, jakie ramki potrafi zbudować `wpa_decoy` i które są dopuszczalne
   dla bieżącego kanału oraz trybu sterownika.

## Weryfikacja i koniec

- Host: brak TX bez `--active`, pojedynczy deauth, burst, kadencja + PMKID,
  zły BSSID, cooldown, stop i błąd radia. Licznik TX ma odpowiadać próbom.
- Komendy (`test_defense_decoy.py` do utworzenia):

  ```powershell
  python tests/test_deauth_defence_core.py
  python tests/test_defense_pmkid.py
  python tests/test_defense_decoy.py
  python tests/test_defense_session.py
  ```
- Build i próby na własnym urządzeniu osobno, z osobnym potwierdzeniem TX.

**Cofnięcie:** wyłączyć gate emisji; pasywne detektory działają dalej.
