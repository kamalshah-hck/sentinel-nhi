# Evidence bundle: download and verification

An audit report bundle is four files — `report.pdf`, `inventory.csv`,
`findings.csv`, and `evidence-manifest.json` — exported from the saved
snapshot with no AWS calls at export time:

```bash
python -m sentinel_nhi.report_bundle --output-dir ./exports --zip
# -> exports/sentinel-nhi-audit-<origin>-<last4>-<UTC date>/ + .zip
```

`<origin>` is `live`, `synthetic_demo`, or `unknown`, taken from
snapshot metadata only. A `synthetic_demo` bundle is a labelled
fixture, never live evidence; an `unknown` bundle must not be
presented as live either. The account ID is masked to `****last4`
everywhere in the bundle.

## Verify before you trust or forward a bundle

The manifest records the SHA-256 and size of the other three files.
Verify a bundle directory or the downloaded `.zip` directly (nothing
is extracted to disk):

```bash
python -m sentinel_nhi.report_bundle verify exports/<bundle>.zip
# OK exports/<bundle>.zip: 4 files verified (origin ..., project ****last4, ...)
# exit 0 = verified, 1 = tampered/missing/extra/malformed,
# exit 2 = usage or I/O error (e.g. file not found)
python -m sentinel_nhi.report_bundle verify exports/<bundle>.zip --json
```

Verification fails — naming every problem, without echoing file
contents or account IDs — when a file's hash or size differs from the
manifest, a bundle file is missing, an unexpected file is present,
the manifest is malformed, its origin/synthetic flags disagree, the
masked project is not in `****last4` form, or an unmasked 12-digit
account ID appears in the manifest or CSVs.

## Cover the manifest itself: external checksums

A manifest cannot carry its own hash, so someone who alters a file
*and* its manifest entry consistently passes internal verification.
Hashes are integrity evidence, not a signature. For a bundle that
leaves the machine that produced it, generate a `sha256sum`-format
sidecar covering all four files, and keep or transmit it separately
from the bundle:

```bash
# On the producing machine, right after export:
python -m sentinel_nhi.report_bundle checksums exports/<bundle>.zip \
  --output exports/<bundle>.sha256
# (refused inside the bundle directory, and never overwrites)

# After download, with the sidecar received by a separate route:
python -m sentinel_nhi.report_bundle verify exports/<bundle>.zip \
  --sha256sums exports/<bundle>.sha256
```

If the sidecar travels inside the same zip or message as the bundle,
it proves nothing — it can be altered together with the bundle. Send
it by a different channel, or record its hash somewhere the bundle
recipient can check independently.

## Download checklist

1. Export with `--zip`, then generate the `.sha256` sidecar.
2. Download/transfer the zip and the sidecar by separate routes.
3. Run `verify --sha256sums` on the downloaded copy; require exit 0.
4. Check the printed origin: only `live` is live evidence, and read
   the manifest's honesty notes for what the bundle does not prove.
5. Treat the bundle as sensitive even though account IDs are masked:
   it lists identity names, findings, and risk detail.
