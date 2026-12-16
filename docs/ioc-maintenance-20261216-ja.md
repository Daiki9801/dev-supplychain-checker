# 同梱 IOC 再レビュー（2026-12-16 JST）

[全体更新計画](update-plan-20261215-ja.md)のフェーズ2の記録。一般 IOC 6 件（2026-12-07 に期限切れ）を、文書に記録された出典と全件照合し、一次情報で確かめた追加を反映した。

照合の結果、6 件の確認日を 2026-12-16 とした（Keyv は `lastReviewed`、ほかは `lastUpdated`）。次の期限は 30 日後である。スキャナーは引き続き依存なし・オフライン・読み取り専用で、通信や更新の機能は加えていない。取得した URL・時刻・SHA-256 と照合結果は、[根拠台帳](ioc-maintenance-20261216-evidence.json)に記録した。検体やバイナリは取得していない。

## 照会の範囲と環境の変更

承認された範囲（上限 700 件）で照会した。

- **このコンテナから直接取得したもの：**
  - OSV の公開データ：個別記録 490 件、GitHub Actions の更新一覧と記録 8 件、PyPI の一括データ 1 件（38.7MB）
  - npm のメタデータ：31 件
  - 一次報告のページ：16 件
- **ページ取得用のツールで読んだもの：** GitHub の勧告 8 件、Injective の issue、wfx-loot の検出ツール

当初は一次報告のブログの多くが、クラウド環境のネットワーク許可リストの外にあり、読めなかった。所有者の承認を得て、個人用の Default 環境に次の 6 ホストを追加した：`www.aikido.dev`、`socket.dev`、`safedep.io`、`afine.com`、`cursor.com`、`www.stepsecurity.io`。

追加後も `socket.dev` の 4 ページは、サイト側の JavaScript による確認（HTTP 403）に止められた。この確認をすり抜ける操作はしていない。読めなかった出典に基づく項目は、11 月 7 日・9 日の照合の根拠を保持し、下表に注記した。

## データセットごとの照合

| データ | 照合結果 |
|---|---|
| `known-packages.json` | OSV に基づく 68 組は、取り下げのない記録と完全に一致した。GHSA に基づく 2 件（cherrydotfun、filipt）も一致した（GitHub の勧告ページと OSV）。npm に基づく 58 組は、すべてに公開時刻が残っていた。ただし対象の版は**すべて削除済み**で、11 月に見えていた開発元の侵害警告は、もう読めない（Injective の各パッケージは 2026-12-09 ごろに更新された）。決済 SDK を装った 39 組は、Socket のページに届かなかったため、11 月 9 日の一次報告の根拠を保持した。Injective の issue は、2026-07-08 に v1.20.21 を警告付きで非推奨にした旨を記しており、11 月 7 日以降の追記はない。PyPI 9 パッケージ・13 組を追加し、合計 145 組。 |
| `known-files.json` | 27 件を照合した。Trinitite 8・MemTensor 4・Shai-Hulud 1・codfish 1・Jscrambler（intro.js と Windows の実体）は、一次報告に同じハッシュがあることを確かめた。Jscrambler の setup.js と Keyv の 3 件は OSV にもある。GlassWorm テーマの 3 件は、Socket に届かず 11 月の根拠を保持した。古い 6 件と永続化のファイル名は、過去の出典を保持した。新たに 6 件を追加し、合計 33 件。 |
| `known-extensions.json` | 16 件。AFINE の IOC 一覧（直接取得）で、WakaTime・quartz・oorzc 4 件の ID を確かめた。一覧には `floktokbok.autoimport-smart-tool` があり、データの `floktokbok.autoimport` とは一致しない（要追跡。今回はデータを変えていない）。テーマの監視 ID と Open VSX のローダーの項目は、Socket に届かず 11 月の根拠を保持した。Nx Console と古い ID 監視 6 件は、過去の出典を保持した。 |
| `known-actions.json` | codfish の一次報告で、ハッシュと悪性コミット 2 件を確かめた。conflibot の勧告も再確認した。actions-cool のコミットと当時の参照は、Socket に届かず 11 月の根拠を保持した。OSV の GitHub Actions の差分（2026-11-07〜12-16）は 8 件で、すべて通常の脆弱性、マルウェアは 0 件だった。Samsung/CredSweeper（High）と compose-lint 7 件は、インシデントに関係しないため追加していない。タグの指す先は照会しておらず、未確認のままとした。 |
| `suspicious-patterns.json` | Keyv の contract は Aikido で、MemTensor・Shai-Hulud の出典は再取得して確かめた。virgil-cli は GHSA で再確認した。GlassWorm テーマの痕跡は、Socket に届かず 11 月の根拠を保持した。古いドメイン・ウォレット・複合パターンは、過去の出典を保持した。wfx-loot の痕跡を 2 件追加し、合計 10 件。無条件で DANGER とするドメインの一覧には、何も足していない。 |
| `campaign-keyv-chaindrop-20260806.json` | 443 名・2,235 組が、取り下げのない OSV 記録 443 件と完全に一致した。ペイロードのハッシュ 3 件は、OSV と再取得した Aikido の報告の両方で確かめた。目印 4 件と Git の参照 1 件は、承認済みのスナップショットを保持した。正規化したダイジェストは変えていない。 |

OSV の照合では、`[ecosystem, id, modified, 本文の SHA-256]` を並べて SHA-256 を取った。その値は `42b1cae14232c98e332178946e73754817c03560cfd8193333e9dc616db99962` である。11 月 7 日以降に更新された記録は 2 件（MAL-2026-18580、MAL-2026-10165）あったが、対象の版は変わっていなかった。

## 追加したもの

| 種類 | 内容 | 出典 |
|---|---|---|
| PyPI（S16） | pafer 0.9.7/0.9.8、webreader 2.3.8、pafex 2.3、resion 22.0.1、confext 0.7.2、mailreader 2.7.1/2.7.2（OSV の campaign `2026-10-webreader`）、tesec 2.7.0、basic-crypt 1.5.2〜1.5.4、colook 1.1.3（同 `2026-11-tesec`）。依存関係を鍵にして、2 つのパッケージで対になって動くローダー。DevGating として報じられた事件に当たるとみられる（二次情報。Island の一次報告は未取得）。 | OSV の非撤回の MAL 記録 9 件 |
| ファイルハッシュ（S14） | Claude Code 拡張機能の改ざん版。`extension.js`（2.1.312/2.1.313 共通）と VSIX 4 件（各版の darwin-arm64・win32-x64）。パスは `anthropic.claude-code-2.1.312/313` の配下か、その名前の VSIX に限る。ID と版番号だけでは照合しない（Anthropic は 2.1.313 をどの公式の配布先にも出しておらず、2.1.314 へ番号を飛ばしたと StepSecurity が記している）。 | Cursor の公告、StepSecurity の解析（同じハッシュ） |
| ファイルハッシュ（S15） | wfx-loot の盗み出し用スクリプト。`.ci-*.sh` に限り、照合を担当するチェックは `LifecycleScripts`。 | Aikido の一次報告 |
| 痕跡（S15、WARN） | ワークフローの変数名 2 つが 400 文字以内に並ぶ場合。報告されたコールバック用トークンの文字列。どちらも実行される文脈（code、execution-config など）に限り、文書の文脈は対象外。 | Aikido の一次報告 |

## 追加しなかったもの・保留

- **OSV の campaign `2026-10-voice-synthesis-profiles`：** 2026-10-21〜11-27 の 100 件を超えるローダーパッケージで、Qwen-TTS の名前を使う 4 件を含む。数が多い攻撃の一覧をどこまで収録するかは、方針の判断を待つ。
- **Claude Code の改ざん版がホストに残す痕跡：** `~/.config/smt.cmd`、スタートアップの `sysmon.cmd` などは追加していない。ユーザープロファイルや端末を調べる範囲（UserProfile / EndpointTelemetry）に当たるため。
- **一次情報が無いもの：** npm の「416 版」や、Microsoft が報告したとされる亜種は扱っていない。HashiCorp（HCSEC-2026-64）は、公開済みの配布物の侵害が確認されておらず、照合に使える正確な痕跡も無い。

## 検証

`tests/Test-IocReview20261216.ps1` を追加し、CI と [Push前のPCテスト手順](pre-push-test-procedure-ja.md)に組み込んだ。このテストは合成データだけで、次を確かめる。

- 追加した項目の形
- インストール済みの PyPI の版が DANGER になり、隣の版は一致しないこと
- wfx-loot の痕跡の陽性と陰性
- ハッシュを照合するパスの範囲（2.1.313 は一致し、2.1.314 や接頭辞の無い名前は一致しない）
- 出荷したデータで誤って検出しないこと

ハッシュの照合は、合成ファイルのハッシュに差し替えた新しい配布物の写しで確かめた。本物の検体は使っていない。

Linux 上の pwsh 7.7.1 では次を確かめた。

- データの形
- ハッシュの照合
- トークンの痕跡と陰性の例
- 7 データセットの読み込み（すべて current、`releaseReady=true`、警告 0 件）

インストール済みの PyPI の検出と、ワークフローの文脈の判定は、Windows のパス区切りを前提にしているため Linux では動かない。この 2 点は Windows PowerShell 5.1 の CI で確かめる。
