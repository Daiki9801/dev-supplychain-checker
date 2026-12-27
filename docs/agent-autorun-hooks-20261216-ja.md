# AIエージェントのフックと folderOpen タスクの検出（2026-12-16）

この文書は、AI Hulud 型の手口（リポジトリに置いた設定で、AIエージェントやエディターにリポジトリ内のスクリプトを自動実行させる）への検出追加の記録である。区分は次のとおり。

- **事実**：公式文書またはリポジトリ内で確認したこと、合成データで実行して確かめたこと
- **推測**：コードを読んだ結果からの判断で、実行して確かめていないこと
- **未確認**：確認できなかったこと

## 1. 追加した検出

| 分類 | 対象 | 検査 |
|---|---|---|
| `AI_AGENT_AUTORUN_HOOK` | `.claude/settings.json`、`.claude/settings.local.json`、`.gemini/settings.json` の `hooks` | `AiMcp` |
| `WORKSPACE_HOOK_FOLDEROPEN_SCRIPT` | `.vscode/tasks.json` の `runOptions.runOn: folderOpen` | `HooksAndTasks` |

フックやタスクのコマンドが、走査対象フォルダー内のスクリプト（`.js`、`.mjs`、`.cjs`、`.ts`、`.py`、`.ps1`、`.cmd`、`.bat`、`.sh`）を呼ぶ場合に報告する。スクリプトは静的に読むだけで実行しない。レポートにスクリプト本文は写さない。

| 重大度 | 条件 |
|---|---|
| CAUTION | フォルダー内のスクリプトを自動で呼ぶ（それ以外の理由なし） |
| WARN | `.github/` の下で `workflows/` 以外にある／`.claude`・`.gemini`・`.vscode`・`.husky` 以外の隠しフォルダーにある／1 MBを超える／ClaudeとGeminiの両方に登録されている |
| DANGER | スクリプトに外部取得と実行の組合せ、認証情報の読取と送信、既知の検体ハッシュのいずれかがある |

`Evidence` には、エージェント、イベント名、起動条件（`on-session-start`、`on-every-prompt`、`on-tool-use`、`on-folder-open`、`on-agent-event`）、スクリプトの相対パス、サイズ、理由を書く。

既存の ChainDrop 検出（`NPM_CHAINDROP_CLAUDE_SESSIONSTART_PERSISTENCE`、`NPM_CHAINDROP_VSCODE_FOLDEROPEN_PERSISTENCE`）が同じスクリプトを解決して報告する場合は、新しい分類では報告しない。既存の検出が解決しない起動方法（例：`deno run`）は、新しい分類で報告する。

Gemini 設定または `.claude/settings.local.json` を JSON として読めず、本文に `"hooks"` がある場合は、走査を不完全（重要な候補の取りこぼし）として記録する。`"hooks"` がない設定の読み取り失敗は記録しない。`.claude/settings.json` の読み取り失敗は、既存の検出が記録している。

## 2. 根拠

**事実（Gemini CLI 公式文書）：** 2026-12-16 に github.com の `google-gemini/gemini-cli` リポジトリの `docs/hooks/index.md`、`docs/hooks/reference.md`、`docs/hooks/best-practices.md` を読んだ。参照したコミットは記録していない。

- 設定の場所：プロジェクトの `.gemini/settings.json`、利用者の `~/.gemini/settings.json`、システムの `/etc/gemini-cli/settings.json`。
- 書式：最上位の `hooks` の下にイベント名ごとの配列を置き、各要素は `matcher`、`sequential`、`hooks`（`type: "command"`、`command`、`name`、`timeout`、`description`）を持つ。無効化には `hooks.disabled` を使う。
- イベント：`SessionStart`、`BeforeAgent`、`AfterAgent`、`BeforeModel`、`BeforeToolSelection`、`AfterModel`、`BeforeTool`、`AfterTool`、`SessionEnd`、`PreCompress`、`Notification`。
- プロジェクトのフックは指紋で管理され、新しいフックや変更されたフックは初回実行の前に警告が出る。この検査はその警告に頼らない。

**事実（Claude Code、2026-12-27 に追記）：** 12 月 16 日の時点では未確認だった書式を、公式リポジトリの資料で確かめた（[記録](ioc-additions-20261227-ja.md)）。文書サイト（`code.claude.com`）は許可リストの外のため読んでいない。

- `SessionStart`、`UserPromptSubmit`、`Stop`、`SubagentStop`、`PreToolUse`、`PostToolUse` のイベント名と、`hooks` → イベント名 → `matcher`・`hooks`（`type: "command"`、`command`）の書式は、この検査の前提と一致した。
- Claude Code 2.1.139 で、引数を `args` の配列に分けて書く形が加わった。この検査は `command` だけを読むため、スクリプト名が `args` にあるフックを報告しない（合成データで確認）。§5 の制限に加えた。

## 3. 変更前後

**事実：** 変更前（main 358d00c）に、Linux 上の pwsh 7.7.1 と合成データで測った結果は次のとおり。

| 合成データ | 変更前 |
|---|---|
| ClaudeとGeminiの `SessionStart` が `.github/setup.js`（無害）を呼ぶ | 報告なし |
| 同じ形で 1 MB を超えるスクリプト | 報告なし |
| 同じ形で認証情報を送るスクリプト | スクリプト自体への一般的な DANGER だけ（フックとの結び付きは報告されない） |
| `folderOpen` タスクが無害なスクリプトを呼ぶ | 報告なし |

変更後の結果は `tests/Test-AgentAutorunHooks.ps1` の合格条件として固定した。上の4件はそれぞれ WARN、WARN（`large-script`）、DANGER、CAUTION になる。

**事実：** 重複を避ける条件を一時的に旧版（スクリプトが ChainDrop 型かどうかだけで判断する版）に戻した複製で `deno run` の合成データを走査したところ、新しい分類も既存の ChainDrop 分類も出ず、スクリプト自体への一般的な DANGER だけが残った。現在の条件では新しい分類の DANGER になる。

## 4. 確認方法と結果

`tests/Test-AgentAutorunHooks.ps1` を追加し、CI と [Push前のPCテスト手順](pre-push-test-procedure-ja.md) に組み込んだ。合成データは `reports/` 配下に作り、攻撃に似た文字列は実行時に組み立てる。

**事実：** Linux 上の pwsh 7.7.1 で 17 走査、127 件の確認が合格した。

**未確認：** Windows PowerShell 5.1 での合格は、GitHub の必須チェック（Windows）でまだ確かめていない。Linux では、既存の ChainDrop 検出が Windows 形式のパス前提のため動かない。重複を避ける部分のうち「既存の検出が出る側」は、Windows でしか確かめられない。テストは、どちらの環境でも「2つの分類のうちちょうど1つが出る」ことを確認する形にしてある。

## 5. 制限

- フォルダー内の相対パスで、上の拡張子のスクリプトを直接または一般的な起動コマンド（`node`、`bun`、`deno run`、`python`、`sh`、`bash`、`powershell`、`pwsh`、`cmd` など）で呼ぶ場合だけを解決する。インラインのコード、パッケージ実行コマンド、絶対パス、`..` を含むパス、走査対象外のファイルは解決しない。
- Claude Code のフックで、スクリプト名を `args` の配列に書いた場合は報告しない（2026-12-27 に確認。例：`command` が `node`、`args` がスクリプトのパス）。
- `matcher` は評価しない。どの条件でも動きうるものとして扱う。
- Gemini の `hooks.disabled` に名前があるフックも報告する（**推測**：無効化済みのフックを報告することがある）。
- 利用者単位の設定（`~/.claude/settings.json`、`~/.gemini/settings.json`）は、利用者プロファイルの範囲を選んだときだけ読む。そのとき相対パスは `.claude`／`.gemini` を含むフォルダーを基準に解決するため、エージェントが実際に動く作業フォルダーとずれることがある（**推測**）。
- Gemini のシステム設定（`/etc/gemini-cli/settings.json`）に当たる Windows 上の場所は確認しておらず、読まない（**未確認**）。
- コメント付きの設定は、Windows PowerShell 5.1 の JSON 読み取りで失敗する可能性がある（**推測**）。`hooks` を含む場合は走査を不完全として記録する。
- 計画の 3-3（AIR の IOC、`~/.cheopis`）は今回行っていない。
