# Inferred weakness types and affected products

Two small, separate components that fill gaps in brand-new CVEs. Both are published under `inferred/`, labelled as not official, and only where NVD or the CNA has not provided the data yet. Official data always wins.

## 1. Weakness type (CWE) estimate
- Model: multinomial logistic regression (scikit-learn) on the description (TF-IDF word 1-2-grams) and reference hostnames. 122 classes: the CWE ids that occur in at least 150 training CVEs. Rarer CWEs are never predicted.
- Training label: of the modelled CWEs a CVE lists, the rarest one in the training set (a specific CWE says more than a generic one).
- Output: up to three CWEs with probabilities (those at 10% or more), a calibrated confidence for the first one, and the terms that pointed to it.
- Calibration: isotonic, on the newest six months. Published only when the calibrated confidence is at least 0.60.
- Evaluation (rolling protocol: train up to 2025-06-30, calibrate on 2025-07 to 2025-12, test on 111,723 CVEs from 2026, test used once):

| Measure | Result |
|---|---|
| CVEs whose listed CWEs include a modelled class | 90.5% |
| First guess is one of the listed CWEs (top 1) | 70.9% (always guessing CWE-79: 10.7%) |
| One of the first three is listed (top 3) | 84.0% |
| Published (confidence 0.60 or more) | 56.9% of all CVEs |
| Top-1 right among those published | 85.9% (89.8% counting only CVEs with a modelled CWE) |

Calibration check on the test set (claimed vs observed): 0.55 vs 0.54, 0.65 vs 0.61, 0.76 vs 0.71, 0.86 vs 0.84, 0.97 vs 0.96.
- Limits: "right" means the guess is among the CWEs that NVD or the CNA listed, and those are themselves inconsistent. Descriptions that name the flaw ("SQL injection") are easy, vague ones are not. A CVE with several real weaknesses may be guessed only partly.

## 2. Affected products and versions, read from the description
- Not a model: patterns for the usual phrasings ("before 3.8.0", "5.0 through 5.4", "2.1 and earlier", "fixed in 4.2", "version 1.24.0") plus a dictionary of product names taken from NVD's own CPE data (11,250 names).
- Names that are mostly ordinary words ("access", "services", "open source") are dropped using their measured precision: a name is kept only if, when it appears in a description, it really is a product NVD lists for that CVE at least 60% of the time (rare multi-word names, which cannot be measured yet and rarely occur by chance, are kept).
- Everything returned is text that is literally in the description (a test checks this), so nothing can be invented. "Fixed in X" and "upgrade to X" are read as "before X".
- Evaluation (dictionary built from CVEs up to 2025-06-30; tested on 35,387 CVEs from 2026 that have NVD application CPE data, test used once):

| Measure | Result |
|---|---|
| CVEs for which the extractor returns something | 43.3% |
| Returned products that NVD also lists for that CVE (precision) | 92.1% |
| CVEs with a known NVD product where we named one correctly (recall) | 65.4% |
| Version bound identical to NVD's (same operator and number), among correct products | 67.4% |
| Version number appears among NVD's bounds for that product (any operator) | 76.5% |

- Limits: NVD often records a range differently from the prose (for example "through 10.0.8.12" is stored by NVD as "before 10.0.8.13"), which counts as a miss in the 67.4% although the text says the same. It does not recognise products that are not in the dictionary, handles one product per phrase, and does not understand "all versions", "except", or version lists with branches beyond simple patterns.

## Not done: a language model
A language model was considered for both tasks. For CWE the linear model is accurate, fast, explainable and calibrated, and a language model would have to beat that on the same held-out data to earn its place. For products, a generative model could invent names or versions that are not in the text, which the extractor structurally cannot. Nothing here rules out a model that only chooses among spans of the original text, but it has to beat these numbers first.

## Reproduce
`ml/prepare_cpe.py`, `ml/affected_eval.py` and `ml/train_affected.py` for the extractor; `ml/train_cwe.py --mode eval` then `--mode final` for CWE; `ml/estimate.py --data <data/v1>` writes `inferred/`.
