# 保守用の道具

リリースと検証の作業で使う道具です。スキャナーの利用には要りません。配布 ZIP にも入りません（`.gitattributes` の `tools/** export-ignore`）。

| ファイル | すること | 通信 |
|---|---|---|
| `run-tests-linux.sh` | Linux の PowerShell 7 で、全テストを 4 並列で動かす。前回の記録と比べられる | なし |
| `pinned-hashes.py` | スキャナーに固定したハッシュ 3 件と、BOM の有無を確かめる | なし |
| `build-release.py` | コミットから配布 ZIP と `SHA256SUMS.txt` を作り、中身をコミットと照合する | なし |
| `smoke-release.py` | ZIP のスキャナーを合成データで動かす。データが期限切れになったときの表示も確かめる | なし |
| `check-release.py` | GitHub のリリース（下書き・公開後）を、手元のファイルと照合する。読み取りだけ | **あり（`gh`）** |

必要なもの：Python 3.9 以降、Git。テストと動作確認には PowerShell（`pwsh` が見つからないときは、環境変数 `PWSH` に場所を設定する）。

どれも、実際の PC の情報を読む検査は行いません。出力は `reports/` の下（Git の対象外）に置きます。通信を伴う `check-release.py` は、[AGENTS.md](../../AGENTS.md) のとおり、承認を得てから使います。

## 使い方

`validate.yml` などを変えたあと：

```bash
python3 tools/maintainer/pinned-hashes.py
```

全テスト。2 つ目の引数に変更前の記録を渡すと、結果の違いを示します。

```bash
bash tools/maintainer/run-tests-linux.sh reports/after reports/before
```

v0.1.29 の時点では、18 本のうち 12 本が Linux と Windows の違いで失敗します。失敗の数だけでなく、変更前と同じかを見ます。最終の判断は Windows の CI で行います。

リリースのとき：

```bash
python3 tools/maintainer/build-release.py <コミット> reports/release-<版>
```

```bash
python3 tools/maintainer/smoke-release.py reports/release-<版>/<ZIP の名前>
```

```bash
python3 tools/maintainer/check-release.py v<版> <完全な SHA> reports/release-<版> <本文のファイル>
```

`check-release.py` は、下書きの保存後と公開後の 2 回使います。リリースの作成と公開は、利用者が GitHub の画面で行います。
