# Android botnet screening

The app ships one Random Forest model in `botnet_model.json`. It runs offline. Training scripts and supporting datasets are unnecessary for normal scans.

## Inputs and scope

The [ISCX-derived feature table](https://doi.org/10.6084/m9.figshare.14079581.v1) supplies the binary labels. Its 1,929 positives come from [UNB's 2010–2014 collection](https://www.unb.ca/cic/datasets/android-botnet.html). The other 4,873 rows represent clean apps. The table has no per-row dates, family IDs or APK hashes. Current botnet detection and separation from other malware remain unverified.

We use the 127 indicators mapped in [iscx.py](iscx.py) that the APK worker can extract and that have corresponding columns in [McNdroid](https://huggingface.co/datasets/IQSeC-Lab/McNdroid/tree/62894b773d427e9727e4552824f7a8c75361b962). They include 87 declared permissions, 30 intent actions and 10 API calls. The worker resolves DEX invoke instructions, with exact signatures for six graph-derived indicators. Historical pattern matching, filtered call graphs and direct DEX extraction can produce different values. The [McNdroid API definitions](https://github.com/IQSeC-Lab/McNdroid/tree/450f2b2f28d4f9832de37428ddb1e264377ff956/preprocessing) are normalized to DEX signatures. McNdroid is published under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

## Training and checks

We omit rows without indicators and return an inconclusive result for such uploads. The training set contains 1,927 positive rows and 3,941 clean rows. Two positive and 932 clean rows were excluded. The classifier uses 150 decision trees with seed 42. Each tree follows a binary feature split at every branch. The model averages the positive class probabilities of the reached leaves. The cutoff is chosen on 54,595 scored 2024 benign McNdroid apps to cap false alarms at 0.4%. No McNdroid samples enter the model fit.

Five-fold validation keeps identical input patterns together and recalculates the cutoff per fold. With split seed 42 it detected 1,626 of 1,927 positives (84.38%) and flagged 17 of 3,941 historical clean rows. Across split seeds 42, 13, 77, 123 and 2026, mean recall was 84.86%. The final model flagged 197 of 47,699 scored 2025 benign apps (0.41%). Another 311 were inconclusive. Earlier experiments also used this cohort. These are feature-table results. The local APK tests check extraction and delivery of reports.

## Rebuild

Run from the repository root with Python 3.12. The first run downloads checksum-verified feature files into the ignored instance directory. It downloads no APKs.

```powershell
.\.venv\Scripts\python -m pip install -r research/requirements.txt
.\.venv\Scripts\python -m research.train
.\.venv\Scripts\python -m unittest research.test_iscx research.test_graph research.test_data -v
```

The trainer stores the forest as JSON and verifies its scores against scikit-learn on all scored rows before replacing the deployed file. Use `--output PATH` to write a separate file instead. The dataset tests check the bundled model against the pinned data. Restart a running app to load a replacement.
