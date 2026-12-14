# Labeled release pairs

This directory holds the cohorts, labels and harness for [the labeled release pair protocol](../../docs/research/EVALUATION_PROTOCOL.md) (`douse-pairs-v1`). The protocol was committed before any pair was selected, and the labels were committed before Douse ran on any selected pair.

## Files

| File | What it is |
| --- | --- |
| `queries.txt` | The registry search queries that define the population |
| `population.tsv`, `population_queries.tsv` | The frozen search snapshot: 28,302 packages with downloads and dependents, and the 144 requests behind them |
| `excluded_names.txt` | Rule E1: the 450 packages already used to develop or calibrate Douse |
| `walk.tsv` | Every package visited in hash order, with its outcome and exclusion reason |
| `pairs.tsv` | The frozen benign cohort: 211 pairs with provenance, features, buckets, split and labels |
| `disagreements.tsv` | Label disagreements and adjudications (protocol section 4.2) |
| `select_pairs.py` | Builds the files above from registry metadata; downloads no tarball |
| `incident_candidates.tsv` | Historical compromised upgrades named by public incident reports (protocol section 5) |
| `incidents.tsv` | Every compromised upgrade candidate with its malware advisories, registry status, label and replay status |
| `devset_labels.tsv` | The development flow regression manifest's labels next to the advisory evidence for the same versions |
| `reconstructions.tsv` | The real version each replay reconstruction is named after, and whether an advisory covers it |
| `check_incidents.py` | Builds the three files above from advisories and registry metadata; requests no tarball |

## Reproducing the selection

```sh
python3 -I bench/pairs/select_pairs.py exclusions --repo .
python3 -I bench/pairs/select_pairs.py population
python3 -I bench/pairs/select_pairs.py walk
```

The search endpoint and download counts change daily, so `population` will not return the same snapshot twice. Given the committed `population.tsv` and `excluded_names.txt`, `walk` reproduces `pairs.tsv` as long as the selected releases are still listed; publish times and integrity values of published releases do not change.

## The cohort at a glance

The walk stopped at its cap of 2,500 packuments with every bucket full except `bundled`, which reached 4 of 20: bundled dependencies are rare in the population. 211 pairs: 166 held-out and 45 calibration; 117 patch, 64 minor and 30 major upgrades; 30 popular, 150 mid and 31 long-tail packages. No visited pair had a malware advisory, so rule E6 excluded nothing.

## Historical compromised upgrades

`check_incidents.py` combines `incident_candidates.tsv`, the 57 malicious rows of the development flow regression manifest and any rule E6 exclusion from the walk, then asks the npm bulk advisory endpoint about each exact version and reads which versions the registry still lists. Of 103 candidate upgrades, 81 are confirmed by a malware advisory, 2 are excluded because the advisory also covers the predecessor (protocol 5.2), and 20 are unconfirmed because the endpoint returned no malware advisory for that version. No tarball was requested, so every row is `unavailable here` for static replay; the development set's real artifacts are held offline and were last run at an older analyzer.

```sh
python3 -I bench/pairs/check_incidents.py --repo .
```
