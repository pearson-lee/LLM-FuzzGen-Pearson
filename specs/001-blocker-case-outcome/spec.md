# Feature Specification: Blocker Solver 主 agent 與工具（第一版）

**Feature Branch**: `claude/bold-mayer-p6blty`

**Created**: 2026-12-28

**Status**: Draft，已完成 2026-12-28 的 clarify；其餘見「待釐清」

**Input**: 兩個來源，衝突時以較新的使用者說明為準：

1. 《Blocker Solver 架構改版總覽》（[原文](../../docs/reference/blocker_solver_overview_20261130.md)）
2. 使用者 2026-12-28 說明第一版範圍：「第一版主要是 agent 試驗及建立，應完成總覽所述工具，且包含主 agent 多輪回饋分析及改變 harness 並呼叫 tools；而主 agent 執行到一個階段時可以隨時發現足夠證據即可表達該為輸入相關或無關，之後到目前原程式之後的處理階段即可。目前需釐清的是該使用的 agent 調用、記憶等工具採用，也已將相關議題提出於總覽，且在之後規劃階段討論。」

## 來源標記

每條需求都標明來源，方便判斷可信程度：

- **[原 L…]**：總覽已確定，數字是行號
- **[使用者]**：使用者在總覽之後的說明
- **[推]**：由上述內容合理推導，尚未逐條確認
- Agent 的新建議不寫成需求，集中在「Agent 建議」一節

## Clarifications

### Session 2026-12-28

- Q: 主 agent 判定輸入無關後，由誰繼續改 harness？ → A: 交給現有的 independent solver（判定輸入相關時，交給現有的 dependent solver）
- Q: 第一版沒有 Reviewer 時，主 agent 翻轉的 harness 可以直接寫回嗎？ → A: 通過編譯、語意、執行健全性與 coverage 檢查就寫回，並保留 harness 與紀錄供之後審查
- Q: 第一版試驗用什麼標準算通過？ → A: 先用一組選定的 blocker 試驗，新舊版各跑一次，逐案比較；三項標準保留為整體改版的驗收
- Q: `seed_probe`、`submit_infeasibility_claim`、`lessons` 在第一版要做到什麼程度？ → A: `seed_probe` 連同子 agent 做完整；`submit_infeasibility_claim` 只記錄主張與理由並結束求解，不歸檔；`lessons` 只讀取過去的求解紀錄，不做自動回饋
- Q: 主 agent 可以自己執行輸入、查看程式執行時的數值嗎？ → A: 只開放 `run_inputs` 與 `gdb_eval` 兩個觀察用的執行類工具，其餘由 seed_probe 子 agent 使用
- Q: 主 agent 要有什麼證據，系統才接受它判定輸入相關或無關？ → A: 說明分支條件的值從哪裡來，並附上至少一項實際執行結果；缺少任一項就退回，讓主 agent 繼續
- Q: 主 agent 改過 harness 但沒翻轉就交接時，現有 solver 從哪一份 harness 開始？ → A: 一律用原本的 harness，判定也以它為準；主 agent 改過的版本只保留在紀錄中
- Q: 第一版試驗用幾個 blocker、怎麼挑，達到什麼結果算通過？ → A: 24 個，8 個專案各選 1 個歷史成功、1 個輸入相關的失敗、1 個輸入無關的失敗；每個案例都有完整紀錄，且新版成功數不低於舊版
- Q: 主 agent 達到上限，仍沒有翻轉、判定或不可解主張時，怎麼結束？ → A: 記為未解開並結束，不交給現有 solver
- Q: 紀錄是否要標明每個成功是誰解開的？ → A: 要，分成主 agent、seed_probe 子 agent 與現有 solver
- Q: 新版是否保留現有的 triage 與分類？ → A: 不跑，選中的 blocker 直接進主 agent
- Q: seed 翻轉後怎麼寫回？ → A: 在原本的 harness 上能翻轉就只寫回 seed；只在改過的 harness 上有效時，harness 先通過全部檢查，再和 seed 一起寫回
- Q: 已翻轉或分支行沒執行、執行當掉、中途被中斷時怎麼處理？ → A: 依序為不啟動主 agent；算沒通過執行健全性檢查並回傳原因；不寫回、清掉候選並記為中斷

### Session 2026-12-30

- Q: 主 agent 的初始資料要不要限制在 8k tokens 以內？ → A: 先不設；發現異常或幻覺再討論。不代表可以無限使用，用量要記錄，需要時由人工查看

## 範圍

### 第一版包含 [使用者]

- 總覽「工具一覽」（L153–200）的全部工具
- 主 agent：分析 blocker、修改 harness、呼叫工具、依回饋多輪修正
- seed_probe 子 agent：由主 agent 呼叫，批次產生並試驗輸入
- 主 agent 隨時可以判定輸入相關或輸入無關，之後交給現有程式處理
- 新舊版可以用指令切換（使用者 2026-12-26 的要求）

### 屬於本次改版，但第一版說明沒有提到

下列都在總覽內，**沒有被排除**。暫列為後續版本，是否如此待使用者確認。

| 功能 | 總覽 | 與第一版的關係 |
| --- | --- | --- |
| Gate（規則＋1 次 LLM） | L66–73 | 第一版沒有 Gate，選中的 blocker 直接進主 agent（FR-036） |
| SeedPrecheck | L75–83 | 第一版只由主 agent 決定何時試輸入 |
| Reviewer | L106–110 | 總覽標註「優先低」。第一版的不可解主張只記錄，不審查 |
| Park／Archive、喚醒、經驗回饋 | L112–118 | 第一版的 `lessons` 只讀取過去的求解紀錄 |
| SymCC 改為有條件使用 | L214、L228 | 工具在第一版，使用時機未定 |

### 本次改版不包含 [原 L28–33]

fuzzing 流程、覆蓋率報告的更新方式、Selector、解 blocker 時暫停 fuzzing、build 方式與輸出目錄、寫回方式。

### 與總覽的差異

總覽 L31 要換掉「triage → classify → dependent／independent」兩條路。依使用者對第一版的說明，第一版保留分類之後的現有處理階段，由主 agent 取代 triage 與分類。兩條路的去留在後續版本處理。

總覽要求 harness 寫回前先經過 Reviewer（L57、L59）。第一版沒有 Reviewer，改為通過檢查就寫回（FR-020）；加入 Reviewer 後再恢復總覽的作法。

總覽沒有給主 agent 執行類工具（L88、L171）。第一版由主 agent 判定輸入相關或無關，需要實際執行的證據，因此開放 `run_inputs` 與 `gdb_eval`（FR-030）。

## User Scenarios & Testing *(mandatory)*

使用者有兩種：**研究者**執行實驗並解讀結果；**開發者**建立與調整 agent。
編號只供引用，不代表實作順序，順序在規劃階段決定。

### User Story 1 - 主 agent 依回饋多輪修改 harness (Priority: P1，第一版)

主 agent 分析一個 blocker，自行查詢需要的資料，提出修改後的 harness，收到驗證結果後再修正，直到翻轉、沒有進展或達到上限。

**Why this priority**: 這是第一版要試驗的核心。158 個歷史成功中有 157 個來自改 harness，而現行流程最多只能試 3 輪 × 4 次編譯，分析理由也沒有傳給求解階段（L11–15）。

**Independent Test**: 對一個 blocker 安排第一次編譯失敗、第二次翻轉，確認第二次修改前收到第一次的失敗原因，且分析與修改由同一個 agent 完成。

**Acceptance Scenarios**:

1. **Given** 第一次的 harness 無法編譯，**When** 主 agent 進行下一次修改，**Then** 它已收到整理過的編譯錯誤
2. **Given** harness 可以執行但沒有翻轉，**When** 主 agent 進行下一次修改，**Then** 它知道停在哪一項檢查以及原因
3. **Given** 主 agent 宣稱已經解開，但 coverage 沒有翻轉，**When** 判定結果，**Then** 不算成功
4. **Given** 達到呼叫上限，**When** 主 agent 想再呼叫，**Then** 系統停止，記為未解開並附上原因，不交給現有 solver

---

### User Story 2 - 主 agent 隨時判定輸入相關或無關 (Priority: P1，第一版)

主 agent 不必等到特定階段。只要證據足夠，就能判定這個 blocker 是輸入相關或輸入無關，並交給現有程式的後續處理階段。

**Why this priority**: 使用者指定的第一版行為。現在的分類在一開始就決定，拿不到求解過程中發現的證據。

**Independent Test**: 分別在第一次分析後與修改過 harness 之後提出判定，確認兩者都能交給後續處理。

**Acceptance Scenarios**:

1. **Given** 主 agent 還沒修改 harness 就已有足夠證據，**When** 判定輸入無關，**Then** 由現有的 independent solver 接手
2. **Given** 主 agent 經過多次修改後才得到證據，**When** 判定輸入相關，**Then** 由現有的 dependent solver 接手，並從原本的 harness 開始
3. **Given** 主 agent 提出判定，**When** 交接，**Then** 判定附有證據與理由
4. **Given** 判定只有理由、沒有實際執行結果，**When** 提出判定，**Then** 被退回，主 agent 可以繼續分析與修改
5. **Given** 主 agent 判定為輸入相關或無關，**When** 計算成功數，**Then** 判定本身不算成功

---

### User Story 3 - 總覽所述的工具都能使用 (Priority: P1，第一版)

開發者可以單獨執行與檢查每個工具；主 agent 能依需要呼叫被允許使用的工具。

**Why this priority**: 主 agent 的分析、修改與判定都依賴工具，工具結果錯誤會直接誤導判斷。

**Independent Test**: 用一個已知答案的 blocker 逐一執行工具，核對結果，不需要啟動 agent。

**Acceptance Scenarios**:

1. **Given** 一個已知結果的 blocker，**When** 單獨執行任一工具，**Then** 得到正確結果或明確的錯誤
2. **Given** 主 agent 嘗試寫入允許範圍以外的位置，**When** 執行工具，**Then** 被拒絕
3. **Given** 主 agent 要使用 `run_inputs` 與 `gdb_eval` 以外的執行類工具，**When** 呼叫，**Then** 被拒絕
4. **Given** 主 agent 提出不可解主張，**When** 結束求解，**Then** 紀錄中有主張與理由，且這個 blocker 沒有被歸檔
5. **Given** 工具逾時或失敗，**When** 回覆主 agent，**Then** 內容能分辨是工具失敗，還是 blocker 沒有翻轉

---

### User Story 4 - 新舊版可以切換與比較 (Priority: P2，第一版)

研究者用指令選擇舊版或新版，並比較兩者的結果、耗時與 LLM 用量。

**Why this priority**: 總覽要求每一步都能和現行版本比較（L220）。

**Independent Test**: 對同一個 blocker 分別以兩個版本執行，確認可以從紀錄分辨版本並逐項對照。

**Acceptance Scenarios**:

1. **Given** 選擇舊版，**When** 執行，**Then** 行為與現在相同
2. **Given** 其中一個版本先執行並成功，**When** 執行另一個版本，**Then** 起始狀態相同，看不到前者的成果
3. **Given** 兩個版本都執行過，**When** 查看紀錄，**Then** 可以對照結果、由誰解開、耗時與 LLM 用量

### Edge Cases

- 主 agent 修改過 harness 之後才判定：判定與交接都以原本的 harness 為準，只在改過的版本上得到的執行結果不能當作證據
- 判定被退回後，主 agent 再次提出判定，但結論不同：以被接受的那一次為準
- 輪到這個 blocker 時已經翻轉，或分支行根本沒有執行：不啟動主 agent，記錄原因（FR-037）
- seed 只在主 agent 改過的 harness 上有效：harness 與 seed 一起寫回（FR-038）
- 候選通過編譯，但執行就當掉：把原因回傳主 agent（FR-039）
- 執行到一半被中斷：不寫回，清掉候選（FR-040）

## Requirements *(mandatory)*

### Functional Requirements

**主 agent**

- **FR-036**: 新版 MUST NOT 執行現有的 triage 與分類，選中的 blocker 直接進主 agent [使用者]
- **FR-037**: 輪到某個 blocker 時，若已經翻轉或分支行根本沒執行，系統 MUST NOT 啟動主 agent，MUST 記錄原因，且不計入成功 [使用者]
- **FR-001**: 分析 blocker 與修改 harness MUST 由同一個 agent 負責，過程中得到的資訊不因交接而遺失 [原 L87、L89]
- **FR-002**: 主 agent MUST 能收到每次驗證失敗的原因，並據此再次修改 [原 L87、L104]
- **FR-003**: 主 agent 一開始 MUST 只收到必要的資料，其他資料用工具自行查詢 [原 L90]。第一版**不設 8k tokens 的上限** [使用者 2026-12-30]；日後從紀錄發現異常或幻覺與 context 過長有關時，再討論是否加上
- **FR-004**: 每個 blocker MUST 有呼叫次數上限，範圍為 24～40 次，確切數字在規劃階段決定 [原 L90]
- **FR-005**: 主 agent 沒有進展時 MUST 停止。總覽註明「but how?」，判斷方式待定 [原 L90]
- **FR-034**: 主 agent 達到上限，仍沒有翻轉、判定或不可解主張時，系統 MUST 記為未解開並結束，且 MUST NOT 交給現有 solver [使用者]。因沒有進展而停止時，處理方式相同 [推]
- **FR-006**: 主 agent 只能提議；成功判定、寫回與預算 MUST 由程式控制 [原 L133、L202]

**輸入相關／無關的判定**

- **FR-007**: 主 agent MUST 能在任何階段提出輸入相關或輸入無關的判定 [使用者]
- **FR-008**: 判定 MUST 說明分支條件的值從哪裡來，並附上至少一項實際執行結果，例如 coverage、分支當下的數值或輸入走到哪一步。缺少任一項時，系統 MUST 退回判定，讓主 agent 繼續 [使用者]
- **FR-031**: 判定的證據與理由 MUST 一起交給後續階段 [推，由 L14 推導]
- **FR-009**: 判定後 MUST 交給現有程式處理：輸入相關交給現有的 dependent solver，輸入無關交給現有的 independent solver。交接後主 agent 不再修改 harness [使用者]
- **FR-032**: 判定與交接 MUST 以進場時原本的 harness 為準，FR-008 的實際執行結果也 MUST 來自這份 harness；主 agent 改過的版本 MUST 只保留在紀錄中，不交給現有 solver [使用者]
- **FR-010**: 判定本身 MUST NOT 算作成功 [推，由 L104 推導]

**工具**

- **FR-011**: 第一版 MUST 提供總覽「工具一覽」的全部能力 [使用者]，清單見下表
- **FR-012**: 每個工具 MUST 能不透過 agent 單獨執行與檢查 [推]
- **FR-013**: 只讀、執行、寫入三類工具的權限 MUST 分開，每個角色只能使用需要的工具 [原 L140–147、L157、L171、L182]
- **FR-030**: 主 agent MUST 能使用只讀、寫入與內部工具 [原 L88、L191]，執行類工具只開放 `run_inputs` 與 `gdb_eval` [使用者]；其餘執行類工具 MUST NOT 由主 agent 直接使用
- **FR-014**: 寫入候選 harness 時 MUST 只能寫到允許的位置 [原 L186]
- **FR-015**: 會改變 build 目錄的操作 MUST 一次只執行一個 [原 L32、L143]
- **FR-016**: LLM 寫的程式 MUST 在隔離環境執行，不能直接在主機上執行 [原 L176]
- **FR-026**: 主 agent 在分析中或改完 harness 後 MUST 能呼叫 seed_probe 子 agent [使用者、原 L97]。翻轉就送驗證，沒翻轉就把結果交回主 agent [推，由 L82 推導]
- **FR-027**: seed_probe 子 agent MUST 批次產生輸入，依「走到 blocker 前哪一步」排序，挑最接近的繼續改；排序做法在規劃階段設計 [使用者、原 L94–95]
- **FR-028**: 主 agent 提出不可解主張時，系統 MUST 記錄主張與理由並結束求解，且 MUST NOT 因此歸檔 [使用者]
- **FR-029**: `lessons` MUST 能讀取同一個函式或檔案過去的求解紀錄；第一版不自動產生或回饋經驗 [使用者]

| 類別 | 工具 | 總覽 |
| --- | --- | --- |
| 只讀（9） | `search_function`、`read_source`、`xref`、`line_coverage`、`branch_status`、`def_use`、`callpath`、`symbol_evidence`、`harness_examples` | L157–169 |
| 執行（6） | `run_inputs`、`exec_python`、`baseline_seeds`、`gdb_eval`、`focused_fuzz`、`symcc_explore` | L171–180 |
| 寫入（4） | `write_harness`、`build_candidate`、`check_candidate`、`evaluate_candidate` | L182–189 |
| 內部（6） | `case_notes`、`budget_status`、`submit_candidate`、`submit_infeasibility_claim`、`lessons`、`seed_probe` | L191–200 |

**驗證與寫回**

- **FR-017**: 驗證 MUST 依序檢查編譯、語意、執行健全性，最後以 coverage 確認翻轉 [原 L102]
- **FR-018**: 是否翻轉 MUST 只由 coverage 判定 [原 L104]
- **FR-019**: 寫回 MUST NOT 開放給任何 agent，只由流程最後一步執行 [原 L202]
- **FR-020**: 第一版中，主 agent 的 harness 通過 FR-017 的全部檢查後 MUST 直接寫回，不需要 Reviewer；每個寫回的 harness 與檢查紀錄 MUST 保留，供之後審查 [使用者]。交接後由現有 solver 產生的 harness，照現有方式寫回
- **FR-038**: seed 在原本的 harness 上能翻轉時，MUST 只寫回 seed；只在主 agent 改過的 harness 上有效時，該 harness MUST 先通過 FR-017 的全部檢查，再和 seed 一起寫回 [使用者]
- **FR-039**: 候選通過編譯但執行就當掉時，MUST 視為沒通過執行健全性檢查，並把原因回傳主 agent [使用者]
- **FR-040**: 執行到一半被中斷時，MUST NOT 寫回，MUST 清掉候選並記為中斷 [使用者]。能否從中斷處接著執行，在規劃階段決定
- **FR-021**: 沒有寫回的候選，結束後 MUST NOT 留在專案中 [推，由 L202 推導]

**紀錄與比較**

- **FR-022**: 每個 blocker 結束時 MUST 記錄結果與原因 [原 L24]
- **FR-035**: 每個成功 MUST 標明由誰解開：主 agent、seed_probe 子 agent 或現有 solver [使用者]
- **FR-023**: 系統 MUST 記錄 LLM 用量與各步驟耗時 [原 L208、L222]。需要時，使用者 MUST 能查看 token 用量 [使用者 2026-12-30]
- **FR-024**: 使用者 MUST 能用指令切換新版與舊版 [使用者]
- **FR-025**: 選擇舊版時，行為 MUST 與現在相同 [推]
- **FR-033**: 比較同一個 blocker 時，兩個版本 MUST 從相同的起始狀態開始，後執行的版本 MUST NOT 沿用前一個版本的成果 [推，由 SC-004 推導]

### 後續功能的需求

屬於本次改版，實作版本待確認。先保留總覽的內容，避免遺失。

**Gate**

- **LR-001**: 先用規則，再用 1 次 LLM 判斷 blocker 類型、該走哪條路、可能由什麼值控制 [原 L68]
- **LR-002**: 拿不準時一律放行 [原 L73]
- **LR-003**: 判斷理由 MUST 傳給後面的階段 [原 L72]

**SeedPrecheck**

seed_probe 子 agent 屬於第一版，見 FR-026、FR-027。

- **LR-004**: SeedPrecheck 不使用 LLM，決定 skip、micro_probe 或 probe [原 L75–81]
- **LR-005**: micro_probe 為 1 輪、最多 16 個輸入，有進展就升級；probe 最多 5 輪、每輪最多 64 個 [原 L80–81]
- **LR-006**: 翻轉就送驗證，沒翻轉就把結果交給主 agent [原 L82]

**Reviewer**

- **LR-009**: 在看不到主 agent 對話的情況下，審查 harness 是否作弊，以及不可解主張是否可信 [原 L108]
- **LR-010**: Reviewer 只能讀取，不能修改 [原 L145]

**結局**

- **LR-011**: 每個 blocker 最後 MUST 是 Promote、Park 或 Archive 其中之一 [原 L62、L118]
- **LR-012**: 預算用完或卡住時進 Park；Gate 擋下的進 Park 或 Archive [原 L62]
- **LR-013**: Park 在條件改變後可喚醒，最多 2 次 [原 L115]
- **LR-014**: Park 的原因 MUST 寫成經驗，回饋給下一次的主 agent [原 L116]。L24 將「結合原因重做」標為 future work，時程待確認

以下四種機制不同，不能混用：

| 機制 | 意思 | 來源 |
| --- | --- | --- |
| 多輪修正 | 同一次求解中，看回饋再修改 | [原 L87] |
| 喚醒 | Park 之後條件改變，重新進場 | [原 L115] |
| 經驗回饋 | 把上次的原因交給下一次的主 agent | [原 L116] |
| 環境故障重試 | 不是求解失敗，重新執行 | 總覽沒有提到，見 Agent 建議 |

### Key Entities

- **Blocker**：分支行有被執行，但其中一側從未執行的位置。未執行的那側稱為 blocked side
- **翻轉**：coverage 顯示 blocked side 已被執行
- **輸入相關（Input Dependent）**：在原本的 harness 下，輸入內容可以控制該分支條件。沿用現有分類的定義
- **輸入無關（Input Independent）**：在原本的 harness 下，只改輸入無法滿足條件，例如需要修改 harness，或只有在系統資源、環境失敗時才會發生。**不等於不可解**
- **候選**：一次提交驗證的 harness，可以附帶 seed
- **判定**：主 agent 對輸入相關或無關的結論，附分支條件的值的來源與至少一項實際執行結果；接受後就交接，不能再改
- **工具**：主 agent 或其他角色可以呼叫的單一能力

## Success Criteria *(mandatory)*

### 第一版

- **SC-001**: 25 個工具都有單獨執行的檢查結果，且全部通過
- **SC-002**: 標為成功的案例中，沒有 coverage 佐證的為 0 個
- **SC-003**: 每個執行過的 blocker，都能從紀錄看出每次修改停在哪一項檢查、為什麼，以及最後的判定
- **SC-004**: 24 個選定的 blocker 都以新舊版各執行一次，每個案例都有完整紀錄，且新版成功數不低於舊版 [使用者]

SC-004 的案例由 8 個專案各選 1 個歷史成功、1 個輸入相關的失敗與 1 個輸入無關的失敗。逐案列出結果、由誰解開、耗時與 LLM 用量的差異；耗時與用量只記錄，不當作門檻。每版只跑一次，小幅差距不能當成新版比較好的證據。

### 整體改版 [原 L216]

- **SC-005**: token 不超過現行的 1.1 倍
- **SC-006**: 時間不增加
- **SC-007**: 成功數不低於現行的 158/353

### 歷史基準的口徑

由 `experiments/*/blocker_attempts.jsonl` 計算，只計 `blocker_pipeline_result`。

| 項目 | 數值 |
| --- | --- |
| 範圍 | 2026-07-07 至 08-06 開始的 8 次實驗，353 筆，全部使用 `gemini-2.5-pro` |
| 成功 | 158 筆 |
| 環境或 LLM 錯誤 | 5 筆，扣除後為 348 筆 |
| Dependent | 74 筆，成功 6 筆，與總覽 L12 一致 |
| 求解時間 | 共 129.2 小時，平均 22.0 分，中位數 15.2 分；不含 fuzzing 與報告更新 |
| token | 沒有紀錄，1.1 倍的基準要先量測（FR-023） |

2026-09-12 另有單獨執行的 1 筆失敗，計入則為 354 筆。**本文件一律使用 353 筆。**

## 待釐清

### 影響需求，需要使用者決定

第一項影響第一版，其餘屬於整體改版或後續版本。

1. 實驗機上的 corpus 是否還在（SC-004）？
2. 時間與 token 比總量、每個 blocker 平均，還是每次成功的成本？總覽同時寫了「總預算不增加」（L206）與「不超過 1.1 倍」（L216）
3. Gate 擋下的怎麼分 Park 與 Archive？Selector 不變時，由誰避免重複選中？
4. Park 的喚醒條件是什麼？Reviewer 退回後要重試還是 Park？

### 留到規劃階段討論 [使用者]

依使用者說明，agent 調用、記憶等工具的採用在規劃階段決定，不寫成需求。

| 議題 | 總覽 |
| --- | --- |
| agent 的建立與調用方式、LangChain／LangGraph v1 的寫法 | L122–127、L241–243 |
| 記憶種類與要記住的重點：對話歷史、checkpoint、thread | L241–249 |
| 工具用 local tools 還是 MCP | L135–147 |
| 模型等級。總覽寫維持 Flash，歷史實驗用的是 Pro | L149–151 |
| 觀察與除錯工具，例如 LangSmith | L251 |
| 用 prompt 或 skill 規範 agent 的流程 | L252–254 |
| 主 agent 與子 agent 的命名、交互、何時改送 seed_probe | L234–240 |
| 判定的證據與理由如何傳給現有 solver。兩個現有 solver 目前都沒有接收分類理由的參數 | L14 |
| 停滯的判斷方式與呼叫上限的確切數字 | L90 |
| seed_probe 的排序方式、是否改為 encoder／decoder | L95、L232 |
| SymCC 何時介入 | L233 |
| 中斷後能否接著執行 | L126 |
| Park 如何回饋主 agent、分層 queue | L255–257 |

## Agent 建議

以下不在總覽或使用者說明中，**未經確認，不是需求**：

- 沒有指定版本時，預設使用舊版
- 新舊版比較時使用相同的模型設定
- 區分環境故障與求解失敗，並限制因環境故障重試的次數
- coverage 結果無法解析時視為錯誤，不當成沒有翻轉

## Assumptions

- 一次處理一個 blocker [原 L32]
- 選出 blocker 之前，以及寫回之後的流程，沿用現有程式
- SC-004 的歷史案例要還原到當時的起點，需要實驗機上的 corpus，**是否還在尚未確認**。若已遺失，要改從目前仍卡住的 blocker 中挑選
- 真實執行需要 OSS-Fuzz build 環境、模型存取權限與既有 corpus，目前的雲端環境沒有後兩者
