# scam-image-hashdb

Local image fingerprints for **human review** of recurring Hong Kong scam creatives.
This is a database and a portable Go CLI, not a classifier, an image hosting
service or an automatic blocklist. A relative forwarding a warning can share
the very same file as a fraudster.

**Bootstrap status:** the public registry starts empty. The CLI and private
collection work without any release. `compile` refuses an empty positive pack.
No synthetic examples, official anti-scam posters or private chats are seeded
as scams. No signing key or production feed is provided by this checkout.

### 廣東話快速上手

1. 安裝 Go 1.26+，喺本 repo 跑 `make check`。編譯出嚟嘅程式係 `bin/hashdb-cli`。
2. 喺 [scam-detection-jev](https://github.com/KLHA829/scam-detection-jev) 設定
   `IMAGE_HASH_BIN` 同 `IMAGE_HASH_INBOX` 嘅絕對路徑，再開 `IMAGE_HASH_COLLECT=1`。
   唔使先有資料庫、簽章或 GitHub token。
3. 手動將有權處理、無個人資料嘅圖片傳到自己 WhatsApp 自聊，十分鐘內
   **引用該圖**回覆 `收錄詐騙圖` 或 `收錄正常圖`。只會喺本機建立候選記錄。
4. 用 `bin/hashdb-cli submit -candidate <檔案路徑>` 預覽。**唔會自動上傳。**
   確認可公開後，先用預覽提供嘅 `-confirm-public` 代碼提交一筆公開 GitHub Issue。
   候選記錄唔等於正式收錄。唔好用私人收據、證件、對話截圖或求助者嘅相片。

**指紋唔等於匿名。** 有原圖嘅人可以認出相同檔案；PDQ 仲可以連繫近似嘅版本。
GitHub 亦會公開你嘅帳戶同提交時間。見 [私隱守則](PRIVACY.md)。

## Build and try it

Use Go 1.26+ (no CGO or system image codecs). Dependencies are pinned in
`go.mod` and `go.sum`. Only the initial dependency fetch requires network access.

```sh
go mod download
make check
bin/hashdb-cli version
bin/hashdb-cli hash /path/to/authorized-image.jpg
bin/hashdb-cli hash - < /path/to/authorized-image.png
bin/hashdb-cli validate
bin/hashdb-cli eval
```

Without Make: `CGO_ENABLED=0 go build -trimpath -o bin/hashdb-cli ./cmd/hashdb-cli`.
For an ARM64 Pi build on another machine, also set `GOOS=linux GOARCH=arm64`.
Use `go test ./cmd/hashdb-cli -run TestFromZeroToRevoked -v` for an entirely
offline synthetic drill, including an ephemeral test signer and a withdrawal.
Never reuse a test key or commit generated files.

## Boundaries

| Stage | Input → output | Trust decision |
|---|---|---|
| Capture | Selected file → SHA-256, PDQ, quality, dimensions | Private and local |
| Report | Reviewed candidate → explicit GitHub issue | Untrusted, not imported |
| Curate | Verified source → reviewed JSONL shard | Code-owner review and CI |
| Publish | Active records → signed manifest, gzip pack and revocations | Offline signer, protected release environment |
| Consume | Verified local store → exact / high / near / abstain | Shadow metrics only; no sender action |

Matching uses SHA-256 of the exact encoded bytes, then [PDQ-256](pkg/pdq/README.md)
on a full, oriented image. JPEG re-encoding may preserve similarity; cropping,
screenshots, substitutions and new scam designs can defeat visual matching.
The initial thresholds are **experimental**. A miss is not a safety verdict.

## Maintain and integrate

- [Contributor and review workflow](CONTRIBUTING.md) — sources, rights, submissions, corrections.
- [Data and wire contracts](docs/FORMAT.md) — schema, canonicalization, matching, consumer compatibility.
- [Release runbook](docs/OPERATIONS.md) — signing, offline install, updates, expiry and emergency controls.
- [Privacy and retention](PRIVACY.md) · [Security reports](SECURITY.md) · [Version history](CHANGELOG.md).

The PDQ port is distributed under its [upstream license](pkg/pdq/LICENSE).
Other dependencies retain their own licenses. Public visibility alone is not a
grant to redistribute third-party material. Check the applicable rights for
code, data and source material separately.
