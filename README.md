# rsd-updates

Public data files for the **RSD Hidden Camera Detector** Android app. Right now this is one file: the list of
stalkerware apps that the app's phone check looks for.

## Files

| File | What it is |
|---|---|
| `v1/indicators.bin` | The stalkerware list: tab-separated lines (package, family, kind, certificate SHA-1s) after a short header (`# version`, `# date`, `# count`), gzip-compressed and then XOR-masked with the key `RSD/indicators/v1`. |
| `v1/indicators.bin.sig` | An ECDSA P-256 / SHA-256 signature of `indicators.bin` (DER). The app accepts the list only if it verifies with the public key built into the app (`keys/list-public.pem`). |
| `v1/checked.txt` | The date of the last weekly check. |

The list is masked, not secret. A plain list of spyware package names inside an app can make antivirus apps
report the app itself as spyware; masked, scanners cannot match it. To read it:

```
python -I build_list.py --dump v1/indicators.bin
```

To check a signature by hand:

```
openssl dgst -sha256 -verify keys/list-public.pem -signature v1/indicators.bin.sig v1/indicators.bin
```

## How it is updated

Every Monday at 04:00 UTC, `.github/workflows/update.yml`:

1. downloads `ioc.yaml` and `watchware.yaml` from Echap's repository;
2. builds the list with `build_list.py`. A new file is published only when the list changed. A list with fewer
   than 400 packages, or with more than 20 % fewer packages than the published one, is refused and the run
   fails. A manual run can allow the drop;
3. signs it and checks the signature against `keys/list-public.pem`;
4. commits the result and `v1/checked.txt`.

The app downloads the two files at most once a week. It sends nothing about the user or the phone; GitHub
sees an ordinary download request.

## Source and licence

The data comes from [Stalkerware indicators](https://github.com/AssoEchap/stalkerware-indicators)
© Echap (Julien Voisin, Tek and contributors), licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). It is extracted, reformatted and masked here; Echap
does not endorse this app. The same terms apply to `v1/indicators.bin`.
