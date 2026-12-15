# APK Observatory

APK Observatory screens Android packages locally for patterns found in historical botnet samples. Upload an APK to see the verdict, inspect permissions and API calls, or review the privacy assessment and manifest. You can download a PDF, the decoded manifest or a CSV of your account’s predictions.

## Run on Windows

From the project directory with Python 3.12 installed, run the following PowerShell commands.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python app.py
```

Open **http://127.0.0.1:5000**. Existing accounts can sign in. New users can choose **Create an account**. The bundled classifier runs locally. The result page shows the verdict immediately. Expand the app details for supporting evidence.

## Scan and compare

Select or drop one or more APKs. The browser sends one file at a time and shows upload progress followed by processing stages. Leave the tab open until the batch finishes. Completed reports are saved to your account. A failed file does not stop the remaining scans. Without JavaScript the single-file form still works.

Search by file name, app name, package name or SHA-256. Choose **Compare** on a baseline report, then select a second scan. The comparison lists additions and removals from the baseline. Different package names and different models are called out. Previously unrecorded fields are marked unavailable. Upload the original file again to collect the expanded evidence.

### Reading the evidence

The overview shows up to three observed features that supported the verdict. The app measures how much each present feature changes the score when omitted individually. This local explanation is approximate because features can interact. No feature is proof of actual behavior. Package review notes, privacy findings and signature checks do not change the trained classifier.

The worker checks ZIP checksums and collects certificate fingerprints, referenced framework methods, selected SDK package prefixes, native library names and network literals from DEX strings. URLs are reduced to origins. No destination is contacted. Recognized standalone domains use a limited suffix list. Each network and library inventory stops at 200 entries. Short names and embedded code with a loader are hints of limited visibility. They can also come from ordinary builds.

For certificate verification install [Android SDK Build Tools](https://developer.android.com/tools/apksigner) and a Java runtime. On Windows the app checks the standard Android Studio runtime and local SDK locations. You can set `ANDROID_HOME` and `JAVA_HOME`. The server also accepts a native `apksigner` command on PATH. Verification can take up to 35 seconds. **Unavailable** indicates a missing tool or timeout. **Not verified** includes unsigned files and failed checks. A verified signature does not establish publisher trust.

### Privacy review

Open **Privacy** on a scan to see each type of sensitive data once. Expand a finding for the exact permission names, API references, applicable Android versions and a suggested check. The highest sensitivity shown describes the kind of data involved. It does not estimate the probability of abuse.

- **Permission only** means the manifest requests access and the scanner found no matching call in the available code.
- **API reference only** means a matching call appears without an applicable permission in the available manifest evidence. Some APIs need no permission.
- **Permission + API** means both appear in the same category. A library can supply the call. This does not establish a grant, execution or data transfer.
- **Version restricted** means the permission falls outside the applicable Android versions covered by the rules.

The engine considers [manifest limits](https://developer.android.com/guide/topics/manifest/uses-permission-element), [API 23 declarations](https://developer.android.com/guide/topics/manifest/uses-permission-sdk-23-element), [legacy storage](https://developer.android.com/about/versions/11/privacy/storage), [granular media permissions](https://developer.android.com/about/versions/13/behavior-changes-13) and [selected photo access](https://developer.android.com/about/versions/14/changes/partial-photo-video-access). The target SDK cannot identify the device OS. Rules cover selected APIs and version changes. Native code, dynamically loaded code and runtime behavior can remain unobserved.

SDK signatures and embedded addresses provide separate context. Older reports reuse saved evidence and may lack the latest signatures. Re-upload the APK to run the current extractor. The `GET /api/privacy_score?id=…` route returns `privacy_analysis` with version `privacy-evidence-v1`, findings, SDKs, network context and coverage limitations.

## Run with Docker

With Docker Compose installed and port 5000 free, run `docker compose up --build` in the project root. Open **http://127.0.0.1:5000**. The container binds the host port to loopback and stores its own accounts and reports in a named volume. It does not import the Windows database or upload folder. Use `docker compose down` to stop it and retain reports.

The container runs a single Gunicorn process with six request threads. A process-local queue admits up to four jobs and runs one parser at a time. Do not increase the worker process count without a shared queue. A restart drops unfinished work. The app logs structured scan events without filenames, APK contents or network literals. `GET /health` returns readiness after model loading.

## Implementation

| Component | Responsibility |
| --- | --- |
| `analyzer/__init__.py` and `auth.py` | Flask application factory, session protection, request limits and accounts |
| `analyzer/storage.py` and `core.py` | Size-limited intake, SHA-256 identification and static parsing in a child process |
| `database.py` | Existing user accounts and account-owned analysis snapshots in SQLite |
| `analyzer/routes.py` | Workspace, result views, JSON endpoints and exports |
| `analyzer/model.py` and `research/train.py` | Shared feature ordering, inference and reproducible training |
| `privacy_engine.py` | Static privacy findings, Android version limits and review guidance |
| `templates/` and `static/` | Server-rendered UI, local assets and JavaScript batch handling |

Each request accepts one APK up to 600 MiB, caps declared expanded archive content at 1,536 MiB and times out after 180 seconds. Each worker reads the package without installing it. New uploads are temporary. SQLite stores the extracted evidence, decoded XML, classifier version and verdict after successful extraction. Within one account, matching content, extractor and model versions reuse the analysis. A renamed copy receives a separate history entry without another parse. Different files with the same name have distinct IDs. A parser process runs with the operating-system permissions of the local app. Public multi-tenant deployment would need OS-level parser isolation and resource limits.

Existing HTTP paths support authenticated sessions. For asynchronous scans, POST to `/upload` with `view=queue` and poll the returned `status_url` while queued or running. Completed and failed statuses are retained in memory for 30 minutes. Only the submitting account can access them. The synchronous JSON upload endpoint accepts multipart field `apk` and returns the stable analysis URL. Use `?id=...` to select an exact record. Single-record routes also accept `?apk_name=...` and select the most recent matching record. POST requests require the session’s CSRF token, available in the page’s `csrf-token` meta element, as form field `_csrf` or header `X-CSRF-Token`.

## Botnet screening

The app runs one local [Random Forest model](research/botnet_model.json). Each APK is screened using declared permissions, intent actions and API calls found in DEX bytecode. Privacy findings use separate rules.

- **Possible botnet** means the APK resembles known botnet samples. Static analysis cannot confirm a live connection or an infected device.
- **No botnet match** means the classifier did not flag this APK. It may still contain other threats.
- **Inconclusive** means the scanner found no usable model indicators.

New uploads return `features.botnet_assessment`. Its `value` is 1, 0 or null respectively. Existing malware and legacy botnet results retain the labels recorded for their scan type. CSV and PDF exports preserve this distinction. The statistics API separates botnet counts from general malware counts.

See [training and verification](research/README.md) for the source data, limitations and rebuild command. Restart the server after a model update.

## Historical analyses

Archived botnet records retain their original labels in recent scans and exports. Re-upload an APK to generate a new prediction.

The earlier SQLite schema used a shared history with no account ownership. Starting the new app adds its snapshot table to the same database. Existing usernames and password hashes continue to work. Old APKs, predictions and records stay available in their original tables.

To copy selected historical results to an account whose ownership you know, substitute the username and original APK IDs below. The command can be run again. Imported records display the original verdict and model label. Re-uploading an available APK creates a current analysis with a hash and decoded manifest.

```powershell
.\.venv\Scripts\python -m flask --app app import-legacy --username YOUR_USERNAME --apk-id 1 --apk-id 2
```

## Verification

```powershell
.\.venv\Scripts\python -m unittest discover -s tests -v
```

The integration suite builds a minimal, unsigned APK in memory and uses temporary storage with its own SQLite database. It covers real APK parsing, duplicate uploads, filename collisions, account boundaries, form protection, size limits, model input ordering and exports.
