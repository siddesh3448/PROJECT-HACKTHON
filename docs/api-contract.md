# APK Rescue — API Contract

> **Core Safety Rules**
> 1. **Static analysis only:** The backend must **never** execute, install, emulate, or run code from an uploaded APK.
> 2. **Never return `"safe"`:** The API must never classify an APK as safe or clean. Lack of known indicators returns `"no_known_risk"`, which only means static checks did not find known risk signals.
> 3. **Safe-device workflow:** Users are expected to upload the suspicious APK from a separate, safe device.

## Endpoint: `POST /analyze`

Accepts a suspicious Android APK via `multipart/form-data`, performs static inspection, and returns a structured risk assessment with a prioritized recovery checklist.

### Request

- **Method:** `POST`
- **Path:** `/analyze`
- **Content-Type:** `multipart/form-data`

| Form Field | Type | Required | Constraints | Description |
| --- | --- | --- | --- | --- |
| `file` | binary | Yes | `.apk` extension / valid APK archive (ZIP containing `AndroidManifest.xml`), max 100 MB | The suspicious APK file to analyze statically. |

#### Example Request

```bash
curl -X POST http://localhost:8000/analyze \
  -F "file=@suspicious.apk;type=application/vnd.android.package-archive"
```

---

### Success Response — `200 OK`

- **Content-Type:** `application/json`

#### Top-Level Fields

| Field | Type | Nullable | Description |
| --- | --- | --- | --- |
| `sha256` | `string` | No | Lowercase 64-character hex SHA-256 digest of the uploaded APK bytes. |
| `app_name` | `string` | Yes | App label extracted from `AndroidManifest.xml` / resources, or `null` if unavailable. |
| `package` | `string` | Yes | Android package name (e.g., `com.example.app`), or `null` if unavailable. |
| `verdict` | `string` (enum) | No | One of: `"high_risk"`, `"caution"`, `"no_known_risk"`. **Never** `"safe"`. |
| `findings` | `Finding[]` | No | Static risk indicators ordered from highest to lowest severity. May be empty (`[]`) when `verdict` is `"no_known_risk"`. |
| `checklist` | `ChecklistItem[]` | No | Prioritized recovery steps ordered by `priority` ascending (`1` = most urgent). Even for `"no_known_risk"`, include baseline precautionary verification steps if appropriate. |

#### `verdict` Values

| Value | Meaning |
| --- | --- |
| `high_risk` | One or more critical/high-severity indicators found (e.g., accessibility abuse, SMS interception, dropper behavior, known malicious hash, deceptive overlay permissions). |
| `caution` | Suspicious or elevated-risk indicators found that warrant manual review and protective steps, but no definitive critical signal. |
| `no_known_risk` | Static analysis found no known malicious indicators or high-risk signatures. **Does not guarantee the APK is safe** (packed, obfuscated, dynamic-payload, or novel malware may evade static checks). |

#### `Finding` Object Schema

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `id` | `string` | Yes | Stable rule or indicator identifier (e.g., `PERM_ACCESSIBILITY_SERVICE`). |
| `severity` | `string` (enum) | Yes | `"critical"` \| `"high"` \| `"medium"` \| `"low"` \| `"info"`. |
| `category` | `string` (enum) | Yes | `"permission"` \| `"manifest"` \| `"network"` \| `"code_pattern"` \| `"signature"` \| `"certificate"` \| `"reputation"`. |
| `title` | `string` | Yes | Short, plain-language summary of the risk. |
| `description` | `string` | Yes | Explanation of why this matters to the user and what an attacker could do. |
| `evidence` | `string` | Yes | Exact static artifact supporting the finding (permission name, manifest flag, string/URL, certificate subject, or hash match). |

#### `ChecklistItem` Object Schema

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `priority` | `integer` | Yes | Positive integer ordering urgency (`1` = do immediately). |
| `level` | `string` (enum) | Yes | `"immediate"` \| `"high"` \| `"recommended"`. |
| `title` | `string` | Yes | Short action headline. |
| `action` | `string` | Yes | Clear, concrete instruction the user can follow on the affected device (or from a safe device for account changes). |
| `reason` | `string` | Yes | Plain-language link between this step and the detected risk(s). |

See [sample-response.json](sample-response.json) for a complete example payload.

---

### Error Responses

All error responses use a consistent JSON envelope:

```json
{
  "error": {
    "code": "string",
    "message": "string"
  }
}
```

| HTTP Status | `error.code` | When Returned | Example `error.message` |
| --- | --- | --- | --- |
| `400` | `missing_file` | Request does not include a `file` field or the upload is empty (0 bytes). | `Missing required multipart field 'file'.` |
| `400` | `invalid_apk` | Uploaded file is not a valid ZIP/APK archive or is missing `AndroidManifest.xml`. | `Uploaded file is not a valid APK archive.` |
| `400` | `corrupted_archive` | Archive headers/entries are malformed, truncated, or unsafe to parse (e.g., zip bomb guard triggered). | `APK archive is corrupted or could not be safely inspected.` |
| `413` | `file_too_large` | Uploaded file exceeds the configured maximum size limit (100 MB). | `File exceeds the maximum allowed size of 100 MB.` |
| `415` | `unsupported_media_type` | Request is not `multipart/form-data` or the uploaded file type/extension is unsupported. | `Expected multipart/form-data containing an .apk file.` |
| `422` | `analysis_failed` | File appears to be an APK, but `AndroidManifest.xml` or core metadata could not be statically parsed. | `Could not statically parse APK manifest.` |
| `429` | `rate_limited` | Client exceeded the upload rate limit. | `Too many analysis requests. Please try again later.` |
| `500` | `internal_error` | Unexpected server error during static analysis. | `An internal error occurred while analyzing the file.` |
| `504` | `analysis_timeout` | Static analysis exceeded the server's processing time budget. | `Static analysis timed out before completing.` |

---

### Security & Handling Requirements

- Treat every uploaded file as hostile, untrusted data.
- Never execute, load, or invoke code from the APK (no `adb install`, emulator execution, dynamic class loading, or untrusted native library loading).
- Enforce strict archive expansion limits (entry count, uncompressed size, compression ratio) to prevent zip bombs and path traversal.
- Compute `sha256` directly from the uploaded bytes before parsing.
- Delete temporary uploaded files immediately after analysis completes or fails.
- Never return `"safe"` as a verdict or claim a file is guaranteed harmless in any API field.
