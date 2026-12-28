# LLM-FuzzGen Constitution

只放每份 spec 都必須遵守的原則。操作細節見 [AGENTS.md](../../AGENTS.md)，領域規則見
[domain_spec.md](../../docs/domain_spec.md)，這裡不重複。

## Core Principles

### I. 成功只由 coverage 判定

任何元件都 MUST NOT 以 LLM 的說法當作成功。只有 coverage 顯示 blocked side 被執行，才算翻轉。

### II. 舊版是對照組

重構期間 MUST 能切回舊版，且 MUST NOT 改變舊 solver 的行為。理由：沒有穩定的對照組，就無法證明新版比較好。

### III. 先寫測試

新行為 MUST 先有會失敗的測試，再實作到通過。MUST NOT 為了通過而跳過、刪除或放寬測試。

### IV. 結論要有出處

文件中的數字 MUST 附出處，推測 MUST 標明是推測。沒有驗證過的事 MUST 寫「未驗證」。

### V. 一次只驗證一個假設

每份 spec MUST 能獨立展示與驗收，並列出不做的事。需要實驗才能回答的問題 MUST 先做 spike，
不能用討論代替答案。

## 額外限制

- 花錢或長時間佔用機器的工作（真實 LLM 呼叫、完整 fuzzing、固定案例組評測）MUST 先取得同意。
- MUST NOT 刪除實驗資料、標註或 corpus。

## 開發流程

`specify → clarify` 完成並由使用者確認後，才進入 `plan`。進行狀態只記在
[docs/tasks.md](../../docs/tasks.md)。

## Governance

- 與其他文件衝突時，以本文件為準，並修正另一份。
- 修改 MUST 由使用者同意，commit 訊息寫明原因。
- 版本：移除或改變原則升 MAJOR，新增原則升 MINOR，文字修正升 PATCH。
- 每份 plan 與每次 review 都 MUST 檢查是否符合上述原則。

**Version**: 0.1.0 | **Ratified**: TODO(RATIFICATION_DATE): 草案，待使用者確認 | **Last Amended**: 2026-12-28
