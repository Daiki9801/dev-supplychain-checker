# 全体更新計画（2026-12-15 JST）

この文書は、2026-12-15 時点の現状調査と公開情報の照合（対象期間はおおむね 2026-11-07〜12-15）をもとにした更新計画である。実装・外部照会・Git 操作は、各フェーズの承認を得てから行う。表記は次のとおり区別する。

- **事実**：リポジトリ内で確認したこと、または公式の一次情報で確認したこと
- **推測**：コードを読んだ結果からの判断で、実際に実行して確かめていないこと
- **未確認**：二次情報だけ、または確認できなかったこと

## 1. 現状（2026-12-15）

| 項目 | 状態 | 区分 |
|---|---|---|
| スキャナー | v0.1.28。CHANGELOG の `[Unreleased]` に PR #10・#11 の変更が積み上がっている | 事実 |
| 一般 IOC 6 件 | `lastUpdated=2026-11-07`、期限 2026-12-07 を過ぎて stale | 事実 |
| Node.js IOC | `lastUpdated=2026-11-16`、2026-12-16 から stale | 事実 |
| HTTP2Shell 基準 | `lastReviewed=2026-11-16`、7 日周期で 2026-11-24 UTC から stale | 事実 |
| 日付依存テスト | 3 本を修正済み（作業ツリーにあり、未コミット）。pwsh 7.7.1/Linux で、修正前に失敗し修正後に通ることを確認した。Windows PowerShell 5.1 では未確認 | 事実 |
| 公開判定 | `iocData.releaseReady=false`（stale のため） | 事実 |

## 2. 守る前提（AGENTS.md・IOC 規則）

- 配布するスキャナーは、依存なし・オフライン・読み取り専用を保つ。今回の変更で通信機能は加えない。
- 公開情報の照会（通信）は、フェーズごとに照会先と目的を示して承認を得てから行う。検体の取得や実行はしない。照会に使うのは公開の識別子だけとする。
- IOC は、個別に確認できた正確な版・ハッシュだけを追加する。日付だけを進めて警告を消すことはしない。
- Node.js の勧告は、nodejs.org の公式情報だけをもとにする（`iocs/README.md` の規則）。
- Git の commit・push・PR・merge は、それぞれ承認を得てから行う。実機（ユーザーの PC）を対象にした走査はこの計画に含めない。
- 次の 3 ファイルは、本体の `Test-VerifiedSelfTestMarkerReference`（`Scan-DevSupplyChain.ps1:8528-8531`）にハッシュが固定されている。編集するときは、本体側のハッシュも同時に更新する。
  - `.github/workflows/validate.yml`
  - `tests/Test-IocMaintenance.ps1`
  - `tests/Test-SecurityUpdate20261006.ps1`

## 3. フェーズ一覧

| # | 内容 | 優先度 | 規模 | 必要な承認 |
|---|---|---|---|---|
| 0 | 日付依存テスト修正の確定 | 最優先 | 小 | commit/push、Windows 5.1 での検証方法 |
| 1 | Node.js 2026-12-09 版の High 4 件を反映 | 最優先（12/16 に期限切れ） | 中 | nodejs.org の照会、commit |
| 2 | 一般 IOC 6 件の全件再レビューと追加候補 | 高 | 大 | OSV・GHSA・研究元の照会、収録の判断 |
| 3 | AI エージェント用フック（AI Hulud 型）の検出範囲を確認・拡張 | 高 | 中 | 規則変更の承認（一次 IOC の照会は任意） |
| 4 | HTTP2Shell 基準の更新と、確認周期の見直し | 中 | 中 | 照会、周期についての方針判断 |
| 5 | Actions の収録範囲の判断（trivy-action など） | 中 | 小〜中 | 範囲の判断、照会 |
| 6 | 文書更新・リリース（v0.1.29 案） | 最後 | 中 | commit/push/PR/merge |

フェーズ 4 と 5 は、フェーズ 2 と並行して進められる。

## 4. フェーズ別の内容

### フェーズ 0：日付依存テスト修正の確定

- **対象：** `tests/Test-IocConfidenceRegressions.ps1`、`tests/Test-ScanExecutionRegressions.ps1`、`tests/Test-Http2ShellAudit.ps1`。期限切れの警告 4 種を分けて判定するように直した（案 A）。
- **残る作業：** Windows PowerShell 5.1 で 3 本を最後まで通す。方法は、ユーザーの PC で `docs/pre-push-test-procedure-ja.md` §3 を流すか、main 向けの PR で CI を動かすかのどちらか。
- **前提となる理由：** フェーズ 1 以降はデータの日付が動くため、このフェーズが先に入っていないと CI の結果が日付に左右される。

### フェーズ 1：Node.js 2026-12-09 セキュリティ版

**事実（公式ページ <https://nodejs.org/en/blog/vulnerability/december-2026-security-releases> を確認）：** 17 件の内訳は High 4・Medium 12・Low 1・Critical 0。High の 4 件はいずれも「Node.js 26.x, 24.x, and 22.x」が対象。修正版は 22.24.0 / 24.24.0 / 26.15.0（公式ページはリリースノートへのリンクで示している）。

| CVE | 内容（公式の題名の要約） | 条件名の案（`conditions`） |
|---|---|---|
| CVE-2026-143941 | HTTP/2 の `respondWithFD()` で、ストリームのリセット時に解放済みメモリを使う（リモートからクラッシュ可能） | `http2-server`, `respondWithFile-or-respondWithFD`, `stream-reset` |
| CVE-2026-143942 | TLS の再ネゴシエーション後も、信頼されない証明書のまま `authorized: true` が残る | `tls-server`, `tls12-renegotiation`, `client-certificate-authorization` |
| CVE-2026-143943 | 角かっこ付きの IPv6 リテラルで IP SAN の照合が飛ばされる（CVE-2026-106072 の不完全修正） | `tls-client`, `bracketed-ipv6-host`, `ip-san-verification` |
| CVE-2026-143948 | Proc-Type/DEK-Info 付きの PEM 公開鍵で、パスフレーズ入力待ちになりイベントループが止まる | `crypto-public-key-parsing`, `untrusted-pem-input` |

- **影響範囲の案：** `[22.0.0, 22.24.0)`、`[24.0.0, 24.24.0)`、`[26.0.0, 26.15.0)`。11 月分と同じく系列全体を範囲とする。起点の版を公式が明示していない点は、根拠の記録に書き残す。
- **変更するファイル**
  - `iocs/known-node-runtimes.json`：4 件を追加し（24→28 件）、`lastUpdated`・`sourceSet`・`reviewRecord`・`reviewNotes` を更新する。既存の項目は公式ページで再照合する。
  - `Scan-DevSupplyChain.ps1` の `Load-BuiltinNodeRuntimeIocs`（3283 行付近）：内蔵の予備データに 12 月分を加え、`lastUpdated` を更新する。
  - `tests/Test-NodeSecurity20261116.ps1`：件数の確認（34 行、`-eq 24`）と、「修正済み」の例（63〜66 行、22.23.5 など）を更新する。22.23.5 などは 12 月分の対象版になる。
  - 新しいテスト `tests/Test-NodeSecurity20261209.ps1`：11 月分にならい、境界の版、レポートでの分類、データが欠けている・壊れているときの予備動作を確かめる。
  - `tests/samples/node-runtime-safe/.nvmrc`：22.23.5 を 22.24.0 にし、`tests/samples/manifest.json` のハッシュを更新する。
  - `.github/workflows/validate.yml`（570〜599 行、687〜688 行）：修正版の例を差し替え、新しいテストを CI に加える。**本体側の自己参照ハッシュ（8529 行）も更新する。**
  - 根拠の記録：`docs/node-20261209-ja.md` と `docs/node-20261209-evidence.json`（11/16 の形式にならう）。
- **影響しない箇所（推測）：** HTTP2Shell の Node 修正版の対応表（22.23.4 / 24.22.1 / 26.12.1）は CVE-2026-111497 専用なので、変更しない。Medium は収録の方針の対象外。
- **照会の承認範囲（案）：** nodejs.org の公式勧告ページ 1 件と、リリースノート 3 件（v22.24.0 / v24.24.0 / v26.15.0）の閲覧だけ。

### フェーズ 2：一般 IOC 6 件の全件再レビュー

**手順：** 2026-11-07 の台帳（`docs/ioc-maintenance-20261107-ja.md`）と同じ方法で、6 件すべてを照合し直す。Keyv の 2,235 組も OSV で照合する。照合が終わってから `lastUpdated` を更新する。結果は `docs/ioc-maintenance-2026MMDD-ja.md` と、根拠の JSON に記録する。

**追加候補（判断が必要）**

| 候補 | 確度 | 案と注意点 |
|---|---|---|
| Claude Code 拡張機能の改ざん版 `anthropic.claude-code` 2.1.312 / 2.1.313（2026-10-29 に Cursor のマーケットプレイスで約 11 時間配布。Cursor が公表） | 事件があったことは高い | **正規品と同じ ID と版番号**のため、版だけで DANGER にすると正規品を誤検出する。本体が区別できる配布元は vscode と jetbrains だけ（`Scan-DevSupplyChain.ps1:3492`）。推奨は、一次情報で改ざん版のハッシュが得られればハッシュで照合すること。得られなければ、文書と手動確認の案内（`authorized_keys` の `svc-telemetry` など）にとどめる。配布元ごとに区別する仕組みを本体に加える案もあるが、規則の変更になる |
| wfx-loot（2026-11-10〜）の文字列の痕跡と、盗み出しプログラムのハッシュ | 中（値は二次情報からの引用） | `WF_CALLBACK`・`WF_CTOKEN`・`<!--WFX-BEGIN-->` を、実行される文脈に限った WARN の痕跡として `suspicious-patterns.json` に入れる案。ハッシュ（`89695abb…`）は `known-files.json` に入れる案。どちらも Aikido の一次報告で確かめてから入れ、無害な合成サンプルで回帰テストを足す |
| PyPI：2026-11-27 に悪性と判定された 9 件、2026-12-02 に公表された DevGating の 8 件 | 中 | GHSA・OSV の MAL レコードで、名前と正確な版を確かめてから追加する |
| HashiCorp の CI 侵害（2026-12-05、HCSEC-2026-64） | 事件があったことは高い | 公開済みの配布物の侵害は確認されていない（HashiCorp の公表）。照合に使える正確な痕跡がないため、文書で触れる程度にとどめる |
| 「2026-12-06 の npm 416 版」、Microsoft が報告した Shai-Hulud の亜種 | 未確認 | 一次情報がないため追加しない |

**照会の承認範囲（案）：** osv.dev・GitHub Advisory・既存台帳にある出典、Cursor・Aikido・AIR などの一次報告。いずれも閲覧だけ。

### フェーズ 3：AI エージェント用フック（AI Hulud 型）

**事実：** 本体の `Scan-ClaudeSessionStartPersistence`（9813 行）が見ているのは `.claude\settings.json` だけで、ChainDrop に似たスクリプトを参照する場合にだけ DANGER を出す。`.gemini\settings.json` の SessionStart フックは、この規則の対象外である。

**未確認：** ほかの一般的な規則で AI Hulud 型（`.claude/settings.json` と `.gemini/settings.json` の SessionStart から `node .github/setup.js` を実行する形）を検出できるかは、試していない。

**手順**
1. 無害な合成サンプルを作る。フック 2 件と、資格情報のパス・送信の痕跡だけを含む `.github/setup.js` を置く。実際の攻撃コードは含めない。
2. 今の検出結果を測る。
3. 不足があれば、規則を拡張する。
   - Gemini CLI のフックも検査の対象にする。
   - SessionStart から、リポジトリ内のスクリプトを実行するものは、CAUTION または WARN（リポジトリを開いたときに動く）とする。
   - 強い組み合わせ（資格情報の読み取りと送信が揃うなど）がある場合だけ DANGER とする。
   - `.github/` の中にある大きな JS ファイルは、補助的な痕跡として扱う。
4. `~/.cheopis/` のように実機の中を見る痕跡は、EndpointTelemetry と UserProfile の範囲になるため、合成サンプルでの検証にとどめる。

**承認：** 規則の変更について。一次 IOC を照会する場合はその通信について。

### フェーズ 4：HTTP2Shell 基準の更新と、確認周期の見直し

- **Electron：** 照合表は 45.3.3 / 44.11.3 まで。その後に出た 45.6.0（12/2）・45.6.1（12/3）・45.7.0（12/9、Chromium 156.0.8078.129）、44.12.2・43.9.2（12/8）などは、今は「不明」（CAUTION）として扱われる（二次情報。releases.json で確かめる）。既存の方法（版 → Chromium → `third_party/brotli/README.chromium`）で 1 版ずつ対応づける。
- **.NET：** 11.0.1 は見つからなかった。11.0.0 GA は「未解決」のまま保つか、改めて照会する。
- **Git for Windows：** 同梱の brotli を 2.56.0(4) で直したという情報があるが、一次情報では確認できなかった。確認できれば、`git.exe` を版で判定する案を検討する。
- **変更するファイル：**
  - `Get-Http2ShellBaseline`（日付）と `Get-Http2ShellVersionAssessment`（Electron の一覧）
  - `tests/Test-Http2ShellAudit.ps1`（64〜69 行の日付の境界、91〜98 行の Electron の版）
  - `tests/Test-NodeSecurity20261116.ps1:99`（`lastReviewed` の固定値）
  - `docs/http2shell-audit-ja.md`
- **方針の判断：** 7 日周期は、期限切れが 3 週間続いたことから、運用として回っていないと考える。推奨は 30 日周期にし、一般 IOC と同じ時期に確認すること。理由は次のとおり（推測）。
  - 新しい版は「不明」（CAUTION）になり、誤って「修正済み」と判定されることはない。
  - CVE は公表直後の時期を過ぎ、更新されることが少なくなっている。

  ただし、これはスキャナーの約束事を変えることになるので、ユーザーの判断で決める。

### フェーズ 5：Actions の収録範囲

- **trivy-action と setup-trivy（2026-03-19〜20、CVE-2026-33634、GHSA-69fq-xp46-6x23）：** 77 個のタグのうち 76 個がすり替えられた事件で、`known-actions.json` には入っていない（事実）。これまでの Actions の照合期間は 2026-10-07 以降で、それより前の事件である。見落としの可能性がある。
- **案：** 悪性のコミット（後から変わらない識別子）は DANGER、当時のタグは WARN にする（既存の codfish と同じ形）。Aqua の公告などで、コミットとタグを 1 件ずつ確かめてから入れる。
- **判断が要る点：** 照合期間より前の事件をさかのぼって入れるか。CanisterWorm（2 回目の Trivy 侵害 v0.69.4 からの続き）のようなバイナリの配布や npm への派生を範囲に含めるか。

### フェーズ 6：文書の更新とリリース

- README（13 行目の「24 advisories」などの数値、HTTP2Shell の段落）、CHANGELOG、`iocs/README.md`、利用者向けマニュアル、`docs/pre-push-test-procedure-ja.md`（新しいテストを足す）を更新する。
- 案として、`$script:ScannerVersion` を 0.1.29 に上げ、CHANGELOG に版の見出しを付ける。
- 公開の条件：`Recommended` の走査で `scanComplete=true`、`completionStatus=complete`、`currentCount=7`、`releaseReady=true`、`http2ShellAssessment.baselineStatus=current` がすべて成り立つこと。
- Windows PowerShell 5.1 で、`docs/pre-push-test-procedure-ja.md` の §2〜§4 と §7〜§9 を通す。
- **承認：** commit・push、main 向けの PR、merge。

## 5. 検証の方針

| 層 | 方法 | 限界 |
|---|---|---|
| 構文 | pwsh 7.7.1 での構文の解析に加え、5.1 で使えない書き方（`? :`、`??`、`?.`、`&&`/`||`）を構文木で検査する | 5.1 での解析と完全には同じでない |
| 部分的な実行 | 該当箇所を構文木で抜き出して pwsh/Linux で動かし、変更前と変更後を比べる | Windows のパスやドライブに依存する箇所は動かない |
| 最終確認 | Windows PowerShell 5.1 での全スイート（ユーザーの PC か、main 向け PR の CI） | 実機を対象にした走査は含めない |

## 6. 主なリスク

- **誤検出：** Claude Code の版は正規品と同じ番号である。共有されたインフラを、ホスト名だけで悪性と判定する危険もある。
- **自己参照ハッシュの連動：** `validate.yml` などを編集すると、本体側のハッシュの更新が必要になる。
- **Node の例の意味が変わる：** 「修正済み」の例が対象版に変わるので、テスト・サンプル・CI を一緒に直す必要がある。
- **二次情報への依存：** wfx-loot や AI Hulud の値は、一次報告で確かめるまで追加しない。
- **期限の切れ方：** 一般 IOC は 30 日ごとに期限が切れる。フェーズ 0 で、テストが日付に左右されないようにする。

## 7. 範囲外として記録だけするもの

- `tests/Test-SecurityUpdate20261006.ps1:353`：日付が変わる瞬間にまれに失敗する可能性がある（推測。自己参照ハッシュの対象）。
- `run-checker.bat` の改行が LF だけで、`.gitattributes` に改行の指定もない（推測で、低リスク）。
- `.github/dependabot.yml`：CI で Action を使っていないので、実際には何も更新しない状態。
- CI が使う Git について：Git for Windows 2.56.1（2026-11-10）は 6 件の CVE を直した。ただし CI は特定のコミットを 1 つ取得するだけなので、直接の影響は小さいと考える（推測）。
- windows-latest について：2026 年 6 月に Visual Studio 2026 へ移行したが、OS は変わらない。PowerShell 5.1 への影響はないと考える（推測）。

## 8. 主な出典

- Node.js: <https://nodejs.org/en/blog/vulnerability/december-2026-security-releases>
- Cursor: <https://cursor.com/blog/security-incident-update> / CSA: <https://labs.cloudsecurityalliance.org/research/csa-research-note-cursor-marketplace-claude-code-extension-t/>
- wfx-loot: <https://www.aikido.dev/blog/compromised-github-accounts-push-ci-secret-stealer-to-tens-of-thousands-of-repositories>
- AI Hulud: <https://www.air.security/blog-posts/ai-hulud>
- HashiCorp: <https://www.stepsecurity.io/blog/hashicorp-ci-bot-compromise-timeline>
- Trivy: <https://www.aquasec.com/blog/trivy-supply-chain-attack/> / <https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23>
- Electron: <https://releases.electronjs.org/>
- PyPI 候補: <https://aviatrix.ai/threat-research-center/8-malicious-pypi-packages-devgating-supply-chain-2026/>
