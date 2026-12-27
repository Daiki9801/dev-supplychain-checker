# 残作業の対応手順書（2026-12-17）

この文書は、2026-12-15 の[全体更新計画](update-plan-20261215-ja.md)のうち、フェーズ 0〜3 を終えた時点で残っている作業の進め方をまとめたものである。各項目について、現状、判断が要る点（推奨と理由）、手順、確認方法、承認が要る操作、戻し方を書く。

- **事実**：リポジトリ、GitHub の記録、公式の一次情報で確認したこと
- **推測**：コードや記録を読んだうえでの判断で、実行して確かめていないこと
- **未確認**：二次情報だけ、または確認できなかったこと

この文書を読んだだけで作業は始まらない。通信、環境設定、Git の変更、実機の読み取りは、項目ごとに承認を得てから行う（[AGENTS.md](../AGENTS.md)）。

## 1. 現在の状態（2026-12-17、事実）

| 項目 | 状態 |
|---|---|
| main | `82a36a9`。フェーズ 0〜3（PR #12・#13・#14）を取り込み済み。main への push で動いた CI（`Scanner contract`）は成功 |
| スキャナーの版 | `0.1.28`（`Scan-DevSupplyChain.ps1` 29 行目。項目 J で 0.1.29 に上げる）。CHANGELOG の `[Unreleased]` に PR #10〜#14 の変更がたまっている |
| IOC データ 7 件 | すべて 2026-12-16 に照合済み。30 日で期限が切れるため、**2027-01-15 に stale になる** |
| HTTP2Shell の専用基準 | `lastReviewed=2026-11-16`、確認周期 7 日。**2026-11-24 から stale**（項目 C で更新。§4-C の状態を参照） |
| 公開判定 | IOC は current だが、HTTP2Shell の基準が stale のため、リリースの条件（§4-J）を満たしていない |
| 作業ブランチ | `claude/compassionate-bohr-wliy25` は、この手順書の PR のために main（`82a36a9`）から作り直した。PR がマージされると、ブランチの履歴は再び main と分かれるので、次の作業の前に §2.2 のとおり作り直す |
| ネットワーク許可リスト | 個人用の Default 環境に 6 ホスト（`www.aikido.dev`、`socket.dev`、`safedep.io`、`afine.com`、`cursor.com`、`www.stepsecurity.io`）を追加したまま |

## 2. 共通の手順

### 2.1 承認が要る操作

次の操作は、作業の途中でも、何を・なぜ・戻せるかを示して承認を得てから行う。

| 操作 | 例 |
|---|---|
| 外部への照会 | 公式ページや一次報告の閲覧、OSV などの公開データの取得 |
| 環境設定の変更 | ネットワーク許可リストへのホストの追加・削除 |
| Git の変更 | fetch、ブランチの作り直し、commit、push |
| GitHub の操作 | PR の作成、ready 化、マージ |
| 実機の読み取り | `-UserProfile`、`-MajorLocations`、`-EndpointTelemetry`、`NpmGlobal`・`NpmCache` |
| 規則の変更 | 重大度、確認周期など、スキャナーの約束事を変えること |

### 2.2 作業ブランチの作り直し

手元のブランチは main と履歴が分かれているので、このまま PR を作ると、取り込み済みの変更がもう一度差分に出る（推測：GitHub は分岐点からの差分を表示するため）。作業を始める前に、最新の main から作り直す。

```bash
git fetch origin main
```

```bash
git checkout -B claude/compassionate-bohr-wliy25 origin/main
```

- **承認：** リモートからの取得と、ブランチの付け替え。
- **戻し方：** 付け替え前のコミット `8cc4bf5` は `git reflog` に残る。内容は main と同じなので、失われるものはない。

### 2.3 検証のしかた

| 層 | 方法 | 限界 |
|---|---|---|
| 構文 | 全 `.ps1` の構文解析。5.1 で使えない書き方（`??`、`?.`、三項演算子、`&&`・`||`）がないことを確かめる | pwsh 7 での解析は、5.1 での解析と完全には同じでない |
| 合成データ | 変更に対応するテストを、`reports/` 配下の合成データだけで流す | クラウド環境の Linux では、Windows のパス区切りが前提の検出（ChainDrop の永続化、`.venv` の dist-info、ワークフローの文脈、自己参照の INFO 化）が動かない |
| 最終確認 | main 向けの draft PR で Windows の CI（`Scanner contract`）を動かす。リリース時は、利用者の PC で [Push前のPCテスト手順](pre-push-test-procedure-ja.md) を流す | 実機を対象にした走査は含めない |

リポジトリの自己検査（`-Path . -Checks Recommended`）は、Linux では既存の 3 件の WARN（`Test-IocMaintenance.ps1` と `Test-SecurityUpdate20261006.ps1` の痕跡）が出る。Windows では、パスとハッシュが一致すれば INFO になる設計である（README の v0.1.27 の説明）。これ以外の WARN・DANGER が出たら原因を調べる。

### 2.4 自己参照ハッシュの更新

次の 3 ファイルは、本体の `Test-VerifiedSelfTestMarkerReference` にハッシュが固定されている。編集したら、本体側のハッシュも同じコミットで更新する。

- `.github/workflows/validate.yml`
- `tests/Test-IocMaintenance.ps1`
- `tests/Test-SecurityUpdate20261006.ps1`

ハッシュは、BOM を除き、改行を LF にそろえた UTF-8 の SHA-256 である。次の計算は、2026-12-17 に現在の `validate.yml` で本体の固定値と一致することを確かめた（事実）。

```powershell
$bytes = [IO.File]::ReadAllBytes((Join-Path (Get-Location) '.github\workflows\validate.yml'))
$text = (New-Object Text.UTF8Encoding($false)).GetString($bytes)
if ($text.Length -gt 0 -and $text[0] -eq [char]0xFEFF) { $text = $text.Substring(1) }
$text = $text -replace "`r`n", "`n"
$sha = [Security.Cryptography.SHA256]::Create()
-join ($sha.ComputeHash((New-Object Text.UTF8Encoding($false)).GetBytes($text)) | ForEach-Object { $_.ToString('x2') })
```

本体側の場所は次で探す。

```bash
grep -n "validate.yml'=@{hash=" Scan-DevSupplyChain.ps1
```

新しいテストは、ハッシュ固定のテストファイルに足さず、別のファイルにして CI に 1 手順を加える（フェーズ 2・3 と同じ形）。

### 2.5 コミットからマージまで

1. 変更、検証の結果、残る問題を報告し、コミットと push の承認を得る。
2. 作業ブランチにコミットして push する。main には直接 push しない。
3. 承認を得て、main 向けの draft PR を作る（PR を作ると Windows の CI が動く）。
4. CI の結果を確かめ、承認を得て ready 化とマージを行う。
5. マージ後、main への push で動く CI の結果を確かめる。

## 3. 残作業の一覧と推奨の順番

| ID | 内容 | 種類 | 期限・緊急度 | 規模 |
|---|---|---|---|---|
| A | 手順書の記載ずれ 2 件 | 文書の修正 | **この手順書と同じ PR で対応済み** | 小 |
| B | コメント付き設定ファイル（JSONC）の扱いの確認 | 確認、必要なら規則の修正 | **対応済み（PR #16。5.1 が拒むことを CI で確認し、修正した）** | 小〜中 |
| C | HTTP2Shell 基準の更新と周期の見直し（フェーズ 4） | 照会、データ、方針 | **2026-12-17 に実施（30 日周期）** | 中 |
| D | trivy-action の収録判断（フェーズ 5） | 方針、照会、データ | 中 | 小〜中 |
| E | Qwen-TTS 名義のローダーと `floktokbok` の ID | 方針、照会、データ | 中 | 中 |
| F | AI Hulud 固有の痕跡（計画の 3-3） | 方針 | 低 | 小 |
| G | フェーズ 3 の制限への対応 | 任意 | 低 | 小 |
| H | 許可リストの 6 ホストの扱い | 環境設定 | 低 | 小 |
| I | 次回の IOC 定期レビュー | 照会、データ | **2027-01-15 が期限** | 大 |
| J | リリース v0.1.29（フェーズ 6） | 文書、Git | **2026-12-18 に版の更新を PR へ** | 中 |

**推奨の順番：** J → I（D・E・G の照会は I にまとめる）→ H。F は方針を記録するだけにする。A・B・C は対応済み。

**理由：**
- J の条件は「IOC 7 件が current」かつ「HTTP2Shell の基準が current」である。IOC は 2027-01-14 まで current（2027-01-15 から stale）なので、C を終えてから 1 月 14 日までにリリースすれば、IOC の再レビューを待たずに済む。
- D・E・G の照会は、照会先が I と重なるので、まとめると承認と通信の回数が減る。

## 4. 各項目の手順

### A. 手順書の記載ずれ 2 件

**状態：** この手順書と同じ PR で、次の手順 1・2 のとおり直した。以下は、直す前の記録である。

**直す前の現状（事実）：** `docs/pre-push-test-procedure-ja.md` に、次の 2 か所のずれがあった。

| 行 | 今の記述 | 実際 |
|---|---|---|
| 117 | 「必須10 JSON（7 IOC、fixture manifest、2つの証拠記録）」 | 同じ手順書のコードでは 12 件（証拠記録が 4 つ）。README は twelve と書いている |
| 134 | `Test-Http2ShellAudit.ps1` は「専用基準がcurrentなら終了0、stale等なら終了1」「他の予期しない警告も許容しません」 | フェーズ 0 の修正後は、IOC データの期限切れの WARN も、`iocData.staleCount` と同じ数なら許容する。終了 1 は、専用基準か IOC データのどちらかが stale のとき |

**手順：**
1. 117 行目を「必須12 JSON（7 IOC、fixture manifest、4つの証拠記録）」に直す。
2. 134 行目を、次の趣旨に直す。「lockfile ケースは、専用基準と IOC データ 7 件の鮮度に合わせて結果を確かめる。専用基準が stale 等なら `HTTP2SHELL_BASELINE_REVIEW_REQUIRED` の WARN を 1 件、IOC データが期限切れなら `iocData.staleCount` と同じ数の期限切れ WARN を求め、どちらもなければ終了 0。基準の確認日を延長してテストを通すことはせず、それ以外の警告は許容しない。」
3. `git diff --check` を確かめる。

- **承認：** コミットと push、PR（この手順書の PR で承認済み）。
- **戻し方：** コミットを revert する。

### B. コメント付き設定ファイル（JSONC）の扱いの確認

**状態（2026-12-17）：** 利用者の判断で、確認と修正（案 1）を 1 つの PR（#16）で行った。

- **確認の結果（事実）：** PR #16 の Windows の CI で、`tests/Test-JsoncSettings.ps1` が `Strict ConvertFrom-Json rejects comments and trailing commas: True (PowerShell 5.1.26100.33822)` と出力した。Windows PowerShell 5.1 の厳密な読み取りは、コメントと末尾のカンマを拒む。下の「推測」は正しかった。
- **修正の結果（事実）：** 同じ CI で、テストは 6 走査・60 件の確認に合格した。コメント付きの合成ファイル 5 種は、コメントを除いた再読み取り（`scanStats.jsonCommentFallbackParses`）で最後まで読まれ、検出も保たれた。コメントを除いても読めない `tasks.json` は、従来どおり重要な読み取り失敗として記録された。

対象は、`tasks.json`、`devcontainer.json`、Claude と Gemini の設定、JSON/JSONC の MCP 設定（`.vscode/mcp.json` など）である。以下は、着手前に書いた手順である。

**現状：**
- **事実：** 既存の `Scan-VscodeFolderOpenPersistence`（`Scan-DevSupplyChain.ps1` 9788 行付近）は、`.vscode/tasks.json` を `ConvertFrom-Json` で読み、失敗すると「重要な候補の読み取り失敗」として記録する。その場合、走査は不完全（`scanComplete=false`）になる。
- **推測：** VS Code が作る `tasks.json` のひな形にはコメントがある。Windows PowerShell 5.1 の `ConvertFrom-Json` はコメントを読めない可能性があり、そうなると、ふつうのリポジトリでも走査が不完全になる。
- **未確認：** 5.1 で本当に失敗するか。Linux の pwsh 7 はコメントを読めるので、クラウド環境では確かめられない。
- **関連：** Gemini CLI の設定もコメントを許す可能性がある（未確認）。フェーズ 3 の規則は、`"hooks"` を含む場合だけ不完全として記録する。

**手順 1（確認）：** 利用者の PC の Windows PowerShell 5.1 で、リポジトリ内の合成データだけを使って確かめる。実機の設定は読まない。

```powershell
$root = Join-Path (Get-Location) ('reports\jsonc-check-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path (Join-Path $root '.vscode') | Out-Null
$tasks = @'
{
  // synthetic comment, as in the VS Code template
  "version": "2.0.0",
  "tasks": [
    { "label": "build", "type": "shell", "command": "echo build" }
  ]
}
'@
[IO.File]::WriteAllText((Join-Path $root '.vscode\tasks.json'), $tasks, (New-Object Text.UTF8Encoding($false)))
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Scan-DevSupplyChain.ps1 -Path $root -Checks HooksAndTasks -JsonOut "$root.json" -TextOut "$root.txt" -Quiet -NoColor
$r = Get-Content -LiteralPath "$root.json" -Raw -Encoding UTF8 | ConvertFrom-Json
$r | Select-Object scanComplete, completionStatus
$r.coverage.candidateFailures | Select-Object kind, failureType, critical
```

`kind=vscode-task`、`failureType=parse-error` が出れば、推測が正しいことになる。クラウド環境で確かめたい場合は、同じ形のテストを足した draft PR で CI を動かす方法もある（commit・push・PR の承認が要る）。

**判断（失敗した場合）：**
- **案 1（推奨）：** `tasks.json`（と Gemini の設定）に限って、文字列の中を壊さずに `//`・`/* */` のコメントと末尾のカンマを除いてから読む関数を足す。ふつうのリポジトリで走査が不完全になるのを避けるためである。読めない場合は、今と同じく不完全として記録する。
- **案 2：** 今のままにして、マニュアルに「コメント付きの設定は不完全になる」と書く。変更は小さいが、利用者の確認の手間が残る。

**手順 2（案 1 の場合）：** 本体に関数を足す。コメント付き・末尾カンマ付き・文字列内の `//` を含む合成データで、検出と完了状態を確かめるテストを新しく作り、CI に加える（§2.4 のハッシュ更新を含む）。

- **承認：** 規則の変更、コミット・push・PR。
- **戻し方：** コミットを revert する。

### C. HTTP2Shell 基準の更新と周期の見直し（フェーズ 4）

**状態（2026-12-17）：** 利用者の判断で確認周期を 30 日にし、許可リストに 4 ホストを加えて照会した。Electron 25 版と .NET 11.0.1 を加え、`lastReviewed=2026-12-17`（2027-01-17 UTC から stale）とした。結果と範囲は [12 月 17 日の記録](http2shell-20261217-ja.md) を参照。前回より前の 43.x・44.x の版の扱いと、Git for Windows を版で判定する規則は、別の判断として残っている。以下は、着手前に書いた手順である。

**現状：**
- **事実：** 専用基準は `lastReviewed=2026-11-16`、`reviewAfterDays=7`（`Get-Http2ShellBaseline`、4598 行付近）。Electron の照合表は 45.3.3 と 44.11.3 まで（4687〜4689 行付近）。
- **未確認（計画時の二次情報）：** その後に 45.6.0・45.6.1・45.7.0、44.12.2・43.9.2 などが出ている。今の作りでは、照合表にない版は「不明」（CAUTION）になり、「修正済み」と誤ることはない。
- **未確認：** .NET 11.0.1 は見つかっていない。Git for Windows が同梱の brotli を 2.56.0(4) で直したという情報は、一次情報で確かめられていない。

**判断：確認周期**
- **案 1（推奨）：** 30 日にして、IOC の定期レビューと同じ時期に確かめる。
  - 7 日周期は、期限切れが 3 週間以上続いており、運用として回っていない（事実）。
  - 照合表にない版は「不明」になるので、周期を延ばしても「修正済み」と誤る危険は増えない（推測）。
- **案 2：** 7 日のまま保つ。リリースは、確認から 7 日以内に行う必要がある。

どちらにするかは、スキャナーの約束事を変えるので利用者が決める。

**手順：**
1. **照会の承認を得る。** 照会先の候補は次のとおり（照会先は承認時に確定する）。
   - Electron の公開リリース一覧（`releases.electronjs.org` は許可リストの外。代わりに github.com の `electron/electron` のリリースページ）
   - Chromium の `third_party/brotli/README.chromium`
   - .NET の公式リリースノート
   - Git for Windows のリリースノート
2. **Electron の版を対応づける。** 既存の方法で、版、Chromium の版、Chromium が取り込んだ brotli の版を 1 版ずつたどる。修正済みと確かめられた版だけを照合表に加える。
3. **.NET と Git for Windows を確かめる。** 新しい一次情報がなければ、「未解決」のまま保つ。Git for Windows を版で判定する案は、規則の変更になるので別に承認を得る。
4. **データを更新する。**
   - `Get-Http2ShellBaseline`：`lastReviewed`。案 1 の場合は `reviewAfterDays` も直す。
   - `Get-Http2ShellVersionAssessment`：Electron の照合表と、`H2S-ELECTRON-LINK` の参照先。
5. **テストを直す。**
   - `tests/Test-Http2ShellAudit.ps1`：64〜69 行の日付の境界、97 行付近の Electron の版。
   - `tests/Test-NodeSecurity20261116.ps1`：132 行の `lastReviewed` の固定値。
6. **記録と文書を更新する。**
   - 根拠の記録：`docs/http2shell-YYYYMMDD-ja.md` と根拠の JSON。悪性のホスト名を書く場合は `[.]` で区切る。
   - `docs/http2shell-audit-ja.md`、README の HTTP2Shell の段落、CHANGELOG。
7. **検証する。** `Test-Http2ShellAudit.ps1` と `Test-NodeSecurity20261116.ps1`、自己検査、Windows の CI。

- **承認：** 照会、周期の判断（方針）、場合により許可リストへのホストの追加、コミット・push・PR。
- **戻し方：** コミットを revert する。許可リストは同じ画面で外せる。

### D. trivy-action の収録判断（フェーズ 5）

**状態（2026-12-27）：** 反映した。結果は[追加の記録](ioc-additions-20261227-ja.md)にある。以下は、着手前に書いた手順である。

**現状：**
- **事実：** `iocs/known-actions.json` に trivy の項目はない。
- **未確認（計画時の調査）：** trivy-action と setup-trivy が 2026-03-19〜20 に侵害され（CVE-2026-33634、GHSA-69fq-xp46-6x23）、77 個のタグのうち 76 個がすり替えられた。これまでの Actions の照合期間（2026-10-07 以降）より前の事件なので、見落としの可能性がある。

**判断：**
- **さかのぼって入れるか：** 入れる（推奨）。古いワークフローは、タグのまま固定されていることが多いためである。
- **範囲：** GitHub Actions の 2 つ（trivy-action、setup-trivy）に限る（推奨）。バイナリの配布や npm への派生（CanisterWorm など）は、照合できる正確な痕跡を一次情報で確かめるまで入れない。

**手順：**
1. 照会の承認を得る。GHSA の公告（github.com）と Aqua の公告。`www.aquasec.com` は許可リストの外である。
2. 悪性のコミット SHA と、すり替えられたタグを、1 件ずつ一次情報で確かめる。
3. `known-actions.json` に加える。
   - 悪性のコミット（後から変わらない識別子）は DANGER とする。
   - 当時のタグは WARN とし、「当時の記録。今の参照先は未確認」と書く（既存の codfish と同じ形）。
4. 新しいテストで、合成ワークフローの 3 つの形を確かめる。テストは CI に加える（§2.4）。
   - 悪性のコミットを使う形は DANGER になる。
   - 当時のタグを使う形は WARN になる。
   - 修正済みの参照を使う形は何も出ない。
5. 照会の記録を残す。

- **承認：** 範囲の判断、照会、コミット・push・PR。I（1 月のレビュー）にまとめてよい。

### E. Qwen-TTS 名義のローダーと `floktokbok` の ID

**状態（2026-12-27）：** 反映した。結果は[追加の記録](ioc-additions-20261227-ja.md)にある。以下は、着手前に書いた手順である。

#### E-1. Qwen-TTS 名義のローダー（100 件超）

**現状（フェーズ 2 の照会で OSV の記録から確認、事実）：** 2026-10-21〜11-27 に、Qwen-TTS に似せた名前を含む、URL から別のコードを取り込む PyPI パッケージが 100 件を超えて公表された。OSV の MAL レコードがある。今回は収録していない。

**判断：**
- **案 1（推奨）：** OSV の MAL レコードで、取り下げられていない名前と版の組だけを、まとめて `known-packages.json` に加える。既存の 2,309 組と同じ方法で、照合の手順が確立しているためである。
- **案 2：** 一次報告が名指ししたものだけに絞る。
- **案 3：** 収録しない。振る舞いの検出に任せる。

**手順（案 1）：**
1. 照会の承認を得る（フェーズ 2 と同じ OSV の公開データ）。
2. 名前と正確な版を抽出し、取り下げの有無を確かめる。
3. データに加える。
4. 合成の `.dist-info/METADATA` で、正確な版が DANGER になり、隣の版が何も出ないことを確かめるテストを足す。
5. 根拠の JSON に件数と取得日を残す。

#### E-2. `floktokbok.autoimport` の ID

**現状（事実）：**
- `known-extensions.json` と本体の内蔵データ（3425 行付近）に、`floktokbok.autoimport`（全版 DANGER）がある。
- 2026-12-16 に直接読んだ AFINE の IOC 一覧では、`floktokbok.autoimport-smart-tool` となっていた。
- 古い ID は、初期の設計文書（`docs/dev-supplychain-ioc-checker-dependency-free-design-v0.1.2.md`）の一覧にある。`known-extensions.json` の注記は「内蔵データから引き継いだ」だけで、一次情報の記録は見当たらない。
- **推測：** 拡張機能の ID は完全一致で照合しているので、`-smart-tool` は今は検出されない（コードで確かめる）。

**判断：**
- **案 1（推奨）：** `floktokbok.autoimport-smart-tool` を、出典つきで JSON と内蔵データの両方に加え、古い ID は残す。確かめた ID で検出できるようにしつつ、古い ID の出典が不明なまま消すことは避けるためである。
- **案 2：** 古い ID を置き換える。

**手順：**
1. AFINE の一覧（許可リストにある）を読み直して、ID を確かめる。
2. 照合のしかたをコードで確かめる。
3. JSON と内蔵データを両方更新する。
4. 合成の拡張機能のメタデータで、新しい ID が DANGER になることを確かめる。

- **承認：** 照会、データの変更、コミット・push・PR。どちらも I にまとめてよい。

### F. AI Hulud 固有の痕跡（計画の 3-3）

**現状：**
- AIR の一次報告にある、ワークフローの `deploy-pipeline-action` やローダーのハッシュ（59 種類）は、`www.air.security` が許可リストの外のため取得していない（事実）。
- 実機側の `~/.cheopis/` は、利用者プロファイルを読む範囲になる。

**判断（推奨）：**
- **ハッシュは入れない。** 攻撃ごとに変わるので、フェーズ 3 の振る舞いの検出のほうが長く効く（推測）。
- **`~/.cheopis/` は実装しない。** マニュアルの「手動で確かめること」に書く案にとどめる。実機の範囲の規則を増やすことになり、検証も実機の承認が要るためである。
- **再検討の条件：** 同じ手口がまた報告されたら、ワークフローの文字列の痕跡を、実行される文脈に限った WARN として入れることを検討する。

- **承認：** 方針の確認だけ。実装する場合は、照会（許可リストの追加）と規則の変更。

### G. フェーズ 3 の制限への対応（任意）

**状態（2026-12-27）：** Claude Code のフックの書式を公式リポジトリの資料で確かめ、前提と一致した。`args` に書いたスクリプトを報告しないことが新しく分かり（[追加の記録](ioc-additions-20261227-ja.md)）、同じ日に報告するように直した（[フェーズ 3 の記録](agent-autorun-hooks-20261216-ja.md)の §3.1）。

[フェーズ 3 の記録](agent-autorun-hooks-20261216-ja.md)の §5 に書いた制限のうち、対応の候補は次のとおり。

| 制限 | 推奨 |
|---|---|
| Claude Code のフックの書式を、公式文書で確かめていない（未確認） | I の照会に含めて、公式文書で確かめる（照会先は許可リストの外の可能性がある） |
| Gemini の `hooks.disabled` に名前があるフックも報告する | 記録だけ。誤って報告しても CAUTION か WARN で、見落としにはならない |
| `matcher` を評価しない | 記録だけ。どの条件でも動きうるものとして扱うほうが安全なため |
| 利用者単位の設定では、相対パスの基準がずれうる | 記録だけ。利用者プロファイルを読む範囲の承認が要るため |

### H. 許可リストの 6 ホスト

**現状（事実）：**
- フェーズ 2 の照会のために、個人用の Default 環境の許可リストへ 6 ホストを追加した。
- この設定は、このリポジトリ以外のセッションにも効く。
- `socket.dev` は、サイト側の確認画面（403）で読めなかった。

**判断：**
- **推奨：** `socket.dev` は効果がなかったので外す。残りの 5 つは I（1 月のレビュー）で使うので、I が終わるまで残し、その後に外すかを決める。
- **別案：** 6 つとも今外し、I の前に必要なものだけ追加し直す。設定の範囲は最小になるが、承認の回数が増える。

**手順：** クラウド環境の設定画面で「Allowed domains」から外す。または承認を得て、Claude が環境設定の変更を申請する（承認の画面が出る）。

- **戻し方：** 同じ画面で追加し直す。

### I. 次回の IOC 定期レビュー（2027-01-15 期限）

**現状（事実）：** 7 件すべてが 2026-12-16 に照合済みで、2027-01-15 に stale になる。stale になっても、CI は日付だけを理由に失敗しない（フェーズ 0 の修正）。ただし、リリースの条件は満たさなくなる。

**手順：** [12 月 16 日の記録](ioc-maintenance-20261216-ja.md)と同じ方法で行う。1 月 8 日ごろに始めると、期限までに PR と CI を終えられる（推測）。

1. 照会の承認を得る。照会先は、OSV、npm の公開メタデータ、既存の台帳にある一次報告、nodejs.org の公式勧告。D・E・G の照会もここにまとめる。
2. 一般 IOC 6 件を全件照合し、取り下げや版の削除を反映する。
3. Node.js の新しい公式勧告を確かめる。あれば、フェーズ 1 と同じ形で反映する。
4. 新しい候補は、一次情報で正確な版やハッシュを確かめてから加える。
5. 照合が終わってから、`lastUpdated`・`lastReviewed` を更新する。日付だけを進めることはしない。
6. 記録 `docs/ioc-maintenance-2027MMDD-ja.md` と根拠の JSON を作る。
   - 悪性のホスト名は `[.]` で区切る。
   - 根拠の JSON を足したら、手順書と CI の必須 JSON の一覧も直す。
7. テスト、自己検査、Windows の CI で確かめる。

- **承認：** 照会、コミット・push・PR・マージ。
- **戻し方：** コミットを revert する。

### J. リリース v0.1.29（フェーズ 6）

**状態（2026-12-23）：** 版を 0.1.29 に上げた PR（#18）に続き、BAT の使い勝手（#21）と、画面・日本語表示・TXT の要約（#22）もマージ済み。どちらも v0.1.29 に含める。CHANGELOG の日付は公開予定日（2026-12-25）に合わせた。公開日が変わるときは、ZIP を作る前に日付を直す。残りは、日本語の Windows での見た目の確認、新しい main からの ZIP・`SHA256SUMS.txt`・リリース本文の作成と照合、利用者の PC での下書きの作成、利用者による公開である。利用者の PC での手順 4（§2〜§4、§7〜§9）を行うかどうかは利用者が判断し、行わない場合はリリース本文にそう書く。以下は、着手前に書いた手順である。

**前提：** C が終わっていること。リリース時点で次がすべて成り立つこと。

| 条件 | 確かめ方 |
|---|---|
| 走査が完了している | `Recommended` の合成走査で `scanComplete=true`、`completionStatus=complete` |
| IOC がすべて current | `iocData.currentCount=7`、`iocData.releaseReady=true` |
| HTTP2Shell の基準が current | `http2ShellAssessment.baselineStatus=current` |

**時期：** IOC は 2027-01-14 まで current で、2027-01-15 から stale になる（確認日 + 30 日を過ぎた時点で stale）。HTTP2Shell の基準は 2027-01-16（UTC）まで current（30 日周期）である。この期間内に出すか、I の後に出す。

**手順：**
1. 版を上げる。
   - `Scan-DevSupplyChain.ps1` 29 行目の `$script:ScannerVersion` を `0.1.29` にする。
   - README 7 行目の「Current scanner version」を直し、冒頭の段落に v0.1.29 の要約を書く。
2. CHANGELOG の `[Unreleased]` を `[0.1.29] - YYYY-MM-DD` にし、Added・Changed などの見出しに分ける（0.1.28 と同じ形）。
3. `iocs/README.md`、利用者向けマニュアル（日本語・英語）、[Push前のPCテスト手順](pre-push-test-procedure-ja.md)の数値と日付を確かめる。図解マニュアルは v0.1.27 を説明しており、それより古い画像には「過去の版」の表示がある（README の記述）。
4. 利用者の PC の Windows PowerShell 5.1 で、Push前のPCテスト手順の §2〜§4 と §7〜§9 を流す。実機を読む §6 は、承認がない限り行わない。
5. §2.5 の流れで PR を作ってマージする。v0.1.28 は、タグ `v0.1.28`（`aa90711`）の GitHub リリースとして 2026-11-16 に公開され、配布 ZIP と `SHA256SUMS.txt` が添付されている（事実）。v0.1.29 も同じ形で公開する。ZIP は対象コミットから `git -c core.autocrlf=false -c core.eol=lf archive --format=zip` で作り、中身をコミットと照合してから添付する。`.gitattributes` の `*.bat text eol=crlf` により、ZIP 内の `run-checker.bat` だけは CRLF になる（コミット内は LF）。照合では、BAT は改行をそろえて一致すること、かつ CRLF であることを確かめる。cmd.exe は LF 改行の BAT でラベルを見つけ損なうことがあるためである。この規則がない間、この作り方の ZIP では BAT が LF のままだった（v0.1.28 の公開 ZIP は同じ方法で作り直しても一致せず、BAT の改行は未確認）。

- **承認：** コミット・push・PR・マージ。タグやリリースを作る場合はその操作も。

## 5. 記録だけする項目

全体更新計画の §7 から引き継ぐ。今は対応しない。

| 項目 | 内容 |
|---|---|
| `tests/Test-SecurityUpdate20261006.ps1` | 日付が変わる瞬間に、まれに失敗する可能性がある（推測。ハッシュ固定の対象） |
| `run-checker.bat` | 対応済み。`.gitattributes` の `*.bat text eol=crlf`（#21）で、作業コピーと配布 ZIP は CRLF になる |
| `.github/dependabot.yml` | CI で Action を使っていないので、実際には何も更新しない |
| CI の Git | Git for Windows 2.56.1 の修正は、特定のコミットを 1 つ取得するだけの CI には、直接の影響が小さい（推測） |
| Linux での検証の限界 | §2.3 のとおり、Windows のパスが前提の検出はクラウド環境で動かない。最終確認は Windows で行う |

## 6. 予定の目安

| 時期 | 作業 |
|---|---|
| 12 月 17 日 | C（実施済み） |
| 12 月 25 日ごろ（遅くとも 1 月 5 日） | J（v0.1.29） |
| 1 月 8 日ごろ〜15 日 | I（D・E・G の照会を含む） |
| I の後 | H（残すホストの判断） |
