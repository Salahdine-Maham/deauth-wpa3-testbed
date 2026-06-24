# SAE-flood (§V.C) — résultat & limite méthodologique

> Mesuré le 2026-06-24. Cible = nœud green nYOI-004E (i.MX8M Mini, ARM, hostapd
> nl80211 + SAE, WPA3-SAE transition). Injecteur = Alfa AWUS036AXML (MT7921AU),
> monitor ch1. Télémétrie nœud via collecteur déporté `node_collector.sh`
> (cpu_busy% / load1 / thermal), corrélée par `sae_cpu_curve.py`.

## Dispositif
- `sae_flood.py` envoie des **SAE commit** (Auth algo=3, seq=1) avec une **MAC
  source spoofée distincte par trame** → l'AP doit allouer de l'état + faire la
  crypto par commit. Rampe de débit, mesure CPU/temp du nœud = courbe CPU=f(débit).
- Chemin rapide : pool de trames pré-sérialisées + N threads sur raw sockets
  AF_PACKET (le `sendp` scapy plafonnait à ~20 fps).

## Résultat — courbe propre (1 run, 1 baseline, 2026-06-24)
| débit visé | atteint | CPU nœud mean (idle 6,1 %) | load1 |
|-----------:|--------:|---------------------------:|------:|
| 1 fps      | 1,0     | 10,0 %                     | 0,3   |
| 5 fps      | 5,0     | 13,2 %                     | 0,5   |
| 10 fps     | 9,9     | 16,1 %                     | 0,7   |
| 20 fps     | 20,0    | **18,9 %**                 | 0,8   |
| 30 fps     | 30,0    | 17,3 %                     | 0,8   |
| 50 fps     | 49,8    | 17,7 %                     | 0,8   |
| 75 fps     | 74,9    | 18,3 %                     | 0,9   |

Le flood charge l'i.MX8M de **6 → ~18 % CPU (×3)** sur 1–20 fps, puis **sature à
~18 % de 20 à 75 fps** ; température plate (83–84 °C).

## Interprétation — l'AP ENCAISSE (H2), pas une simple limite d'injection (H1)
Entre 20 et 75 fps, les commits **réellement délivrés** passent de 608 à 1504 trames
(**×~4**) et le **CPU ne bouge pas** (~18 %). Si le facteur limitant était l'injection
(H1), le CPU croîtrait avec le débit atteint. Le plateau sur un range ×4 montre que
**l'AP borne son coût de traitement SAE** (anti-clogging / rate-limiting) → **un
SAE-commit flood naïf n'approche pas le DoS sur cet AP embarqué**.

## Limites du banc
- **Le MT7921AU plafonne l'injection SAE-commit à ~75–100 fps** : au-delà, le monitor
  vif décroche (« Network is down ») et ne se récupère pas en cours de run, même après
  reset monitor complet. Vérifié sur plusieurs runs (≤75 fps OK, ≥100/200 → 0 trame).
- On ne peut donc pas tester si un débit **très** supérieur (milliers de fps) finirait
  par briser l'anti-clogging. Mais **dans la plage atteignable, l'AP absorbe** — c'est
  le résultat à reporter.

## Conséquence pour l'article
- Reporter la courbe CPU=f(débit) sur **1–75 fps** (charge réelle 6→18 %, ×3).
- Énoncer le finding : **le coût CPU sature à ~18 % et ne croît pas avec le débit
  (20→75 fps), donc l'AP embarqué absorbe le SAE-commit flood naïf** (anti-clogging /
  rate-limiting) → **pas de seuil de DoS SAE atteint ; l'AP résiste**.
- Le claim « DoS persistant » repose donc sur la **partie CSA** (mesurée, robuste,
  deux vantages) ; côté SAE, le message honnête est la **résilience de l'AP** au flood
  simple, pas un DoS.
- Pistes pour aller au-delà (hors scope) : réflexion **par-MAC** du token (pool de MAC
  fixes) pour défaire l'anti-clogging à débit égal ; adaptateur **ath9k** / multi-cartes
  pour tester des débits >>100 fps.
