# ADR-0005 Gate 拿不準就放行，LLM 不能單獨歸檔

狀態：提議　日期：2026-12-26（「拿不準一律放行」出自原規格，已由使用者決定）

## 背景

- LLM triage 在 9 個 libpcap 案例上重複三次，第一層判斷只有 4～5 個與人工一致，有 3 個案例每次都錯
- lcms 實驗中 3 個 `Inconclusive` 案例因為放行，最後全部解開

兩者出處見 [EV-002](../evidence/EV-002-triage-history.md)。

## 決策

- Gate 出錯、逾時、無法解析或證據不足時一律放行（INV-5）
- LLM 單獨判斷不可解時只能 `Parked`。`Archived` 需要規則命中，或 Reviewer 獨立同意（INV-6）
- 正式阻擋前先用 shadow mode 收集資料

## 後果

- 會多花一些預算在不可解的 blocker 上
- 誤判可以挽回，因為 `Parked` 之後能再喚醒

## 沒選的做法

- **LLM 高信心時直接歸檔**：歷史上錯誤的判斷也帶著高信心
