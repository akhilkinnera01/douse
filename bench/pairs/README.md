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

## Reproducing the selection

```sh
python3 -I bench/pairs/select_pairs.py exclusions --repo .
python3 -I bench/pairs/select_pairs.py population
python3 -I bench/pairs/select_pairs.py walk
```

The search endpoint and download counts change daily, so `population` will not return the same snapshot twice. Given the committed `population.tsv` and `excluded_names.txt`, `walk` reproduces `pairs.tsv` as long as the selected releases are still listed; publish times and integrity values of published releases do not change.

## The cohort at a glance

The walk stopped at its cap of 2,500 packuments with every bucket full except `bundled`, which reached 4 of 20: bundled dependencies are rare in the population. 211 pairs: 166 held-out and 45 calibration; 117 patch, 64 minor and 30 major upgrades; 30 popular, 150 mid and 31 long-tail packages. No visited pair had a malware advisory, so rule E6 excluded nothing.
