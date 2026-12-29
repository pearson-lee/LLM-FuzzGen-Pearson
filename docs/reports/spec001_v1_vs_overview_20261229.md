# Blocker Solver 第一版（Spec 001）與架構總覽差異報告

- **日期**：2026-12-29
- **比較對象**：[架構改版總覽][ov]（11/30，以下稱「總覽」）與導入 Spec Kit 後的[第一版規格][spec]（12/28，以下稱「第一版」）
- **目前狀態**：規格、技術決策、任務拆解已完成；**程式尚未開始**（79 項任務完成 0 項）

## 1. 重點摘要

- **範圍收斂**：總覽是完整的七階段架構；第一版只驗證一個假設：「**單一主 agent 能否靠多輪回饋改 harness 來解開 blocker**」。
- **角色改變**：分類不再是流程入口，改由主 agent 在求解途中依**執行證據**判定輸入相關／無關。
- **保留舊版**：現有的 dependent／independent solver 不移除，作為判定後的接手者，也是實驗對照組（以 `fix/solver-pipeline` 分支為準）。
- **技術從簡**：採用 LangChain／LangGraph v1 的 agent，但暫不採用 MCP、流程圖編排、長期記憶與自動摘要。

## 2. 為什麼導入 Spec Kit

- **原因**：總覽仍有多項未定議題（停滯判斷、記憶、SymCC 時機等），先釐清需求再寫程式。
- **流程**：constitution → specify → clarify → plan → tasks，每一步都留下可追溯的文件。
- **產出**：5 項原則、40 條功能需求、13 題釐清、16 項技術決策（D1～D16）、79 項任務。
- **5 項原則**：成功只由 coverage 判定；舊版是對照組；先寫測試；結論要有出處；一次只驗證一個假設。

## 3. 與總覽的主要差異

| 項目 | 總覽 | 第一版 | 改變原因 |
| --- | --- | --- | --- |
| 進場篩選 | Gate（規則＋1 次 LLM） | 無，選中的 blocker 直接進主 agent | 先驗證 agent 本身 |
| 輸入相關／無關 | 由 Gate 事先決定路線 | 主 agent 隨時可判定，須附執行證據 | 事先分類拿不到求解中的證據 |
| 現有兩個 solver | 由新流程取代 | 保留，判定後接手 | 沿用既有處理階段，去留後續再定 |
| 先試輸入 | SeedPrecheck 決定 | 主 agent 自行呼叫 seed_probe | 縮小範圍 |
| 主 agent 的執行工具 | 無 | 開放 `run_inputs`、`gdb_eval` | 判定需要實測結果 |
| 寫回前審查 | Reviewer | 通過四項檢查即寫回，另作人工檢視 | Reviewer 優先度低 |
| blocker 結局 | Promote／Park／Archive | 解開、交接、不可解主張、未解開、中斷 | Park／Archive 延後 |
| 驗收 | token ≤ 1.1 倍、時間不增、成功 ≥ 158/353 | 24 個案例新舊版對照；原標準留給整體改版 | 先確認可行性 |

## 4. 第一版新增的要求

- **判定要有證據**：說明分支條件的值從何而來，並引用至少一項在**原本 harness** 上的執行結果；不足就退回，讓 agent 繼續。
- **交接從原本的 harness 開始**：主 agent 改過的版本只留作紀錄，避免影響現有 solver。
- **停止條件明確化**：最多 40 次 LLM 呼叫，或連續 3 次提交沒有進步；記為未解開，不交接。
- **新舊版可切換**：`--blocker-engine {legacy,agentic}`，預設舊版。
- **成功歸因**：`solved_by` 標明由主 agent、seed_probe 或現有 solver 解開。
- **用量紀錄**：token、耗時、每次提交停在哪一項檢查。
- **seed 寫回規則**：原本 harness 有效就只寫 seed；只在新 harness 有效時，兩者一起寫回。
- **異常處理**：執行當掉視為檢查不通過；中斷則清除候選且不寫回。

## 5. 第一版流程

1. **Selector**（不變）選出 blocker；已翻轉或分支行沒執行的不啟動 agent。
2. **主 agent** 收到 8k tokens 以內的初始資料，其餘用工具查詢。
3. **修改與試驗**：改 harness，或呼叫 **seed_probe 子 agent** 批次產生輸入。
4. **Verifier**（程式）依序檢查：編譯 → 語意 → 執行健全性 → coverage 翻轉；失敗原因回傳主 agent，回到步驟 3。
5. **結束**，為下列其中之一：
   - **解開**：由程式寫回 harness 或 seed。
   - **交接**：輸入相關 → dependent solver；輸入無關 → independent solver。
   - **不可解主張**：只記錄理由，不歸檔。
   - **未解開**：達到上限或停滯。
   - **中斷**：清理後記錄，之後可重新選中。

## 6. 技術採用與理由

**採用**

- **LangChain／LangGraph v1**：直接提供 agent 迴圈、呼叫上限與舊輸出清除，不必自行實作。
- **單一主 agent＋一個子 agent**：分析與修改不因交接遺失資訊；多 agent 對話成本高，效果不一定更好。
- **Local tools（25 個）**：每個工具是可單獨測試的純函式，依角色分配權限；日後可再包成 MCP。
- **單一 blocker 內的記憶**：對話歷史＋筆記；跨次只讀過去的紀錄。
- **Flash 等級模型，新舊版相同**：確保比較公平；型號由小實驗決定。
- **本機 JSONL 紀錄**：可長期留存，且不把程式碼送到外部。
- **seed_probe 排序**：先比路徑進度，再比分支數值差距；多數輸入都能走到分支行，只看路徑分不出高下。
- **SymCC 條件式使用**：只限數值或 magic 比對，且 seed_probe 試過一輪沒有進步時。

**暫不採用**

- **MCP server**：第一版不需要獨立行程，會增加管理成本。
- **以 LangGraph 圖編排外層流程**：目前只有一個分流點，一般函式較易測試。
- **從 checkpoint 接續執行**：正在執行的工具會重跑，且 build 狀態不可靠；checkpoint 只供除錯。
- **自動摘要**：可能遺漏判定所需的證據。
- **LangSmith**：會外傳 prompt 與程式碼，預設關閉。
- **Agent skill**：先從紀錄找出常見卡點，再決定要寫什麼。

## 7. 範圍

**第一版要做**

- 主 agent、seed_probe 子 agent、25 個工具（只讀 9、執行 6、寫入 4、內部 6）
- Verifier、寫回、交接、新舊版切換與紀錄
- 24 個案例的對照試驗

**第一版不做**（延後，仍屬本次改版；延後與否待最後確認）

- Gate、SeedPrecheck、Reviewer
- Park／Archive、喚醒機制、失敗經驗自動回饋

**整個改版都不動**

- Fuzzing 流程、覆蓋率報告更新、Selector、build 方式與輸出目錄

## 8. 執行順序與驗收

- **順序**：保護舊版 → 切換骨架 → 最小主 agent → 補齊工具與 seed_probe → 24 案例試驗。
- **先做三個小實驗**，避免方向錯誤才發現：
  - **S1**：新套件與模型能否正常呼叫。
  - **S2**：build 與批次執行的速度。
  - **S3**：最小主 agent 能否完整跑完 1 個真實 blocker；**此時決定是否繼續**。
- **試驗案例**：8 個專案各取 1 個歷史成功、1 個輸入相關失敗、1 個輸入無關失敗。
- **通過標準**：25 個工具都通過單獨檢查；所有成功都有 coverage 佐證；24 案紀錄完整，且新版成功數不低於舊版。
- **解讀限制**：每版只跑一次，結果只代表可行性，不足以宣稱新版較好。

## 9. 風險與待討論

**風險**

- **build 時間**：每個候選要編譯整個專案兩次，可能是多輪修正的瓶頸。
- **harness 作弊**：沒有 Reviewer，現有規則抓不到直接設定內部狀態的作法，須人工檢視。
- **效果歸因**：新版可能靠現有 solver 達標，須以 `solved_by` 分開統計。

**對照組已決定：以 `fix/solver-pipeline` 為舊版**（12/29）

- **理由**：該分支已包含 solver 修正與紀錄功能，較能代表現行能力，避免新版只贏過較舊的實作。
- **影響**：第一版須改以該分支為開發基礎；規格目前依 `main` 撰寫，紀錄格式與測試基準要同步修訂。

**該分支的實測結果帶來的影響**（尚未納入第一版規格）

- **模型**：[11 月紀錄][plan1109]顯示 `gemini-2.5-*` 已下架，但目前預設仍是 `gemini-2.5-flash`，須先更換。
- **SymCC**：[目前沒有任何由 SymCC 翻轉的成功案例][dep1124]，是否值得列入第一版工具可再評估。
- **單純增加輪數效益有限**：可讀的輸入無關失敗案例（68 個）中，91% 是「走到分支但條件不滿足」（[同一份紀錄][plan1109]）。因此重點應是回饋**條件變數的實際值**，這也支持開放 `gdb_eval`（本報告的推論）。
- **紀錄功能重疊**：該分支已實作 `solved_by` 與階段耗時，第一版應沿用並擴充；兩邊的 `solved_by` 分類方式不同，須先統一。token 用量仍需新增。

**想請教授討論**

1. 第一版延後 Gate 與 Reviewer 是否合適？
2. 24 個案例各跑一次，作為可行性驗證是否足夠？
3. SymCC 要保留在第一版，還是等有成功證據後再加入？

## 附註：歷史基準

- 158/353 來自 7～8 月的 8 次實驗，全部使用 `gemini-2.5-pro`；158 個成功中有 157 個來自修改 harness。
- 第一版改用 Flash 等級模型，對照組也已更新，所以**不能直接與 158/353 比較**，24 個案例的舊版會重新執行。

[ov]: https://github.com/pearson-lee/LLM-FuzzGen-Pearson/blob/ab58613c38fc42cfc7c55fb98adaadc490f4a53b/docs/reference/blocker_solver_overview_20261130.md
[spec]: https://github.com/pearson-lee/LLM-FuzzGen-Pearson/tree/ab58613c38fc42cfc7c55fb98adaadc490f4a53b/specs/001-blocker-case-outcome
[plan1109]: https://github.com/pearson-lee/LLM-FuzzGen-Pearson/blob/8bcb2895d3a61a01189859b8160c7ca0c11f3f9d/backlog/solver/1109/plan_and_tbd.md
[dep1124]: https://github.com/pearson-lee/LLM-FuzzGen-Pearson/blob/8bcb2895d3a61a01189859b8160c7ca0c11f3f9d/backlog/solver/1124/dependent_success_evidence.md
