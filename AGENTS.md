# Agent 工作指引

給所有在這個專案工作的 AI agent（Claude Code、Codex 等）與協作者。語言偏好見 [CLAUDE.md](CLAUDE.md)。

## 專案一句話

LLM-FuzzGen 用 LLM 產生 fuzz target 與 seed，讓 OSS-Fuzz 專案突破 fuzzing 停滯後仍走不到的分支（blocker）。目前正在重構 **Blocker Solver**：在 `blocker_process/agentic/` 建新架構，並保留舊版可切換。

## 每份文件回答一種問題

| 問題 | 文件 | 什麼時候更新 |
| --- | --- | --- |
| 這個功能要做到什麼？ | [specs/](specs/001-blocker-case-outcome/spec.md) | 需求釐清或改變時 |
| 做了什麼？什麼還沒驗證或被卡住？ | [docs/tasks.md](docs/tasks.md) | task 狀態改變時 |
| 接下來該做什麼？ | [docs/planning.md](docs/planning.md) | 一輪結束，或有新證據推翻假設時 |
| 做完後發現什麼可以改善？ | [docs/refactoring.md](docs/refactoring.md) | 實作或 review 時看到就記 |
| 名詞、規則、行為是什麼？ | [docs/domain_spec.md](docs/domain_spec.md) | 領域規則改變時 |
| 元件怎麼分、資料怎麼流？ | [docs/architecture.md](docs/architecture.md) | 邊界或介面改變時 |
| 為什麼這樣選？什麼還沒定案？ | [docs/decisions/](docs/decisions/README.md) | 做出或推翻決策時 |
| 憑什麼這樣說？ | [docs/evidence/](docs/evidence/README.md) | 查證過原始資料、得到結論時 |
| 這張 task 的細節？ | `docs/tasks/` | 只在 task 進行期間存在 |
| 使用者最初的構想？ | [docs/reference/](docs/reference/blocker_solver_overview_20261130.md) | 不修改，只當原始依據 |

**一個事實只寫在一個地方，其他文件用連結或編號引用。** 以 Park 為例：`domain_spec` 定義 Park 是什麼，`tasks` 記錄做到哪裡，`planning` 評估要不要先做，`refactoring` 記錄做完後發現的問題。

每份 spec 都要遵守的原則在 [constitution](.specify/memory/constitution.md)。需求用 Spec Kit 釐清（`/speckit-specify`、`/speckit-clarify`），使用者確認後才規劃，見 [ADR-0006](docs/decisions/0006-adopt-spec-kit.md)。

`TODO_MD/` 是 2026 年 5～7 月的歷史筆記，部分內容已過時。可以查，但引用前要對照目前的程式碼，確認後把結論寫進 evidence。

## 工作循環

1. **了解現況**：讀 `tasks.md`；動到領域行為時再讀 `domain_spec.md` 對應段落。不必每次讀完全部文件。
2. **選 task**：使用者指定的優先。沒有指定時，依 `planning.md` 的建議提出 1～3 個選項與理由，由使用者決定。
3. **先寫會失敗的測試**，測試名稱帶 INV 或 B 編號，再實作到通過。
4. **驗證**：跑相關測試與整個 `unitest/`。沒跑的就寫「未驗證」，不要寫完成。
5. **收尾**：更新 `tasks.md`；看到的改善機會寫進 `refactoring.md`；結論有原始資料支持就寫 evidence；假設被推翻就更新 `planning.md`。

使用者問「做了什麼」「接下來做什麼」「可以改善什麼」時，從對應文件回答，並用 git log 與測試結果核對。文件和現況不一致時，以現況為準並修正文件。

## 不能自行決定，要先問

- 改變 `domain_spec.md` 的名詞、不變量或結局定義
- 把 `decisions/` 裡「提議」的項目改成「已接受」
- 修改舊 solver 的行為，它是實驗對照組（見 architecture R3）
- 執行會花錢或佔用機器很久的事：真實 LLM 呼叫、完整 fuzzing 實驗、固定案例組評測
- 刪除 `experiments/`、`ground_truth/`、corpus 或任何實驗資料
- 改變驗收標準，或把 `--blocker-engine` 的預設值改成 `agentic`

## 不能做

- 以 LLM 的說法當作成功。成功只看 coverage（INV-2）
- 為了讓測試通過而跳過、刪除或放寬測試
- 沒有出處就寫數字。推測要標明是推測
- 把 log 或原始輸出整段貼進文件

## 常用指令

```bash
pip install -r requirements.txt pytest
```

```bash
python -m pytest unitest
```

需要 Docker 與 GCP 憑證的指令見 [README.md](README.md) 的「正常執行」。

## 維護這套文件

這套機制是工具，不是規定。覺得某份文件礙事就改它。

- 規則改變時直接改這份 `AGENTS.md`，commit 訊息寫原因
- 每輪結束檢查一次：有沒有兩處寫同一件事？有沒有連續兩輪都沒人用的段落？有就合併或刪除
- `tasks/` 的規格在 task 完成後刪除，結論留在 evidence，過程留在 git
- 已完成的 task 在 `tasks.md` 只留最近兩輪，更早的刪除
- 編號一旦使用就不重複使用：`T` task、`S` spike、`D` 未定案問題、`ADR` 決策、`EV` 證據、`RF` 改善、`INV` 不變量、`B` 情境、`R` 相依規則
