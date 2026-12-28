# Feature Specification: 每個 blocker 都有可信的結局

**Feature Branch**: `claude/bold-mayer-p6blty`

**Created**: 2026-12-28

**Status**: Draft，有 3 個待釐清問題

**Input**: 使用者的《Blocker Solver 架構改版總覽》（[原文](../../docs/reference/blocker_solver_overview_20261130.md)）中的「改變主軸」與「Still in discussion」，並限定範圍為：「一個被選中的 blocker 走完新流程，一定得到有理由的結局，而且只有 coverage 能判定成功」

名詞定義見下方 Key Entities。歷史數字由 `experiments/*/blocker_attempts.jsonl` 計算，只計 `blocker_pipeline_result`，共 354 筆。

## User Scenarios & Testing *(mandatory)*

使用者有兩種：**研究者**執行實驗並解讀結果；**開發者**修改求解流程。

### User Story 1 - 每個 blocker 都有可信的結局 (Priority: P1)

研究者對一個被選中的 blocker 執行新流程。結束時得到恰好一個結局：成功寫回、暫時擱置或確認不可解，並附上理由。成功一定有 coverage 佐證。

**Why this priority**: 其他改善都要靠可信的結局來衡量。現在失敗只留下一個字串，看不出停在哪裡。

**Independent Test**: 用預先安排好的求解結果（成功、失敗、宣稱成功但沒翻轉、中途出錯）各執行一次，檢查結局、理由與留下的檔案。

**Acceptance Scenarios**:

1. **Given** 一個候選讓 blocked side 被執行，**When** 流程結束，**Then** 結局是成功寫回，並記錄 coverage 佐證
2. **Given** 求解過程宣稱已經解開，但 coverage 顯示 blocked side 仍未執行，**When** 預算用完，**Then** 結局是暫時擱置，理由是預算用完
3. **Given** 任何未成功的結局，**When** 流程結束，**Then** 專案中沒有留下未通過的候選
4. **Given** 執行環境故障而非求解失敗，**When** 流程結束，**Then** 結局是暫時擱置並標明是環境問題，之後仍可重試，但次數有上限

---

### User Story 2 - 新舊版能在相同條件下比較 (Priority: P2)

研究者用同一個指令選擇舊版或新版，對同一批 blocker 各執行一次，得到格式一致、可以逐案對照的結果。

**Why this priority**: 沒有公平的比較，就無法說新版比較好，也無法寫進論文。

**Independent Test**: 對同一個 blocker 分別用兩個版本執行，確認起始狀態相同、結果欄位一致，且看得出來自哪個版本。

**Acceptance Scenarios**:

1. **Given** 沒有指定版本，**When** 執行，**Then** 使用舊版，行為與現在相同
2. **Given** 同一個 blocker 與相同的起始狀態，**When** 兩個版本各執行一次，**Then** 可以逐案對照結局、耗時與 LLM 用量
3. **Given** 其中一個版本先執行並成功，**When** 還原後執行另一個版本，**Then** 後者不會沿用前者的成果

---

### User Story 3 - 依照回饋多輪修正 (Priority: P3)

求解過程根據前一次失敗停在哪一關、為什麼失敗來修正下一次嘗試，直到成功、沒有進展或預算用完。

**Why this priority**: 158 個歷史成功中有 157 個來自改 harness，這是最可能提高成功數的地方。但多輪是否更好**尚未證實**，要先用少數案例做小實驗回答。

**Independent Test**: 安排第一次失敗、第二次成功的情況，確認第二次嘗試前收到第一次的失敗原因。

**Acceptance Scenarios**:

1. **Given** 第一次的候選無法編譯，**When** 進行下一次嘗試，**Then** 求解過程已收到編譯錯誤
2. **Given** 連續多次嘗試都停在同一關且原因相同，**When** 達到停滯條件，**Then** 停止嘗試，結局是暫時擱置，理由是停滯

---

### User Story 4 - 不把預算花在不值得解的 blocker (Priority: P4)

求解前先判斷 blocker 值不值得解。確定不可解的直接結案，拿不準的一律放行。

**Why this priority**: 失敗的嘗試占了 77% 的時間。排在後面是因為目前沒有 Independent 失敗的標註（`ground_truth/` 的 66 個案例全部來自 Dependent 失敗），還量不出誤擋率。

**Independent Test**: 對歷史上成功過的 blocker 執行判斷，確認沒有一個被擋下。

**Acceptance Scenarios**:

1. **Given** 判斷出錯、逾時或證據不足，**When** 決定是否求解，**Then** 放行
2. **Given** 只有 LLM 認為不可解，**When** 結案，**Then** 結局是暫時擱置，不是確認不可解

### Edge Cases

- 輪到這個 blocker 時已經翻轉：不求解，直接結案，不算一次嘗試
- 輪到時分支行根本沒被執行：擱置，不算一次嘗試
- 執行到一半被中斷：不能重複寫回，也不能沿用中斷前的產物
- 同一個 blocker 反覆遇到環境故障：達到重試上限後算一次嘗試，本次執行不再選
- 候選通過編譯，但執行就當掉：算未通過，並記錄停在哪一關
- coverage 數值無法解析：視為環境問題，不能當成「沒翻轉」

## Requirements *(mandatory)*

### Functional Requirements

**結局（Story 1）**

- **FR-001**: 每個被處理的 blocker MUST 恰好得到一個結局，並附理由
- **FR-002**: 系統 MUST 只在 coverage 顯示 blocked side 被執行時判定成功
- **FR-003**: 未成功的案件結束後，專案內容 MUST 與開始前相同，包含例外與中斷
- **FR-004**: 每次嘗試 MUST 記錄停在哪一關與失敗原因
- **FR-005**: 系統 MUST 分辨環境故障與求解失敗，並限制因環境故障重試的次數
- **FR-006**: 每個案件 MUST 有預算上限，達到上限後不再開始新的嘗試
- **FR-007**: 中斷後恢復時，MUST NOT 重複寫回成果

**比較（Story 2）**

- **FR-008**: 使用者 MUST 能用指令選擇新版或舊版，預設為舊版
- **FR-009**: 選擇舊版時，行為 MUST 與現在相同
- **FR-010**: 每筆結果 MUST 標明版本、專案與使用的模型
- **FR-011**: 系統 MUST 記錄每個案件的 LLM 用量與耗時
- **FR-012**: 系統 MUST 能把案例還原到相同的起始狀態
- **FR-013**: 新舊版比較 MUST 使用 [NEEDS CLARIFICATION: 哪個模型？歷史 9 次實驗用 gemini-2.5-pro，總覽寫維持 Flash 等級]

**多輪修正（Story 3）**

- **FR-014**: 下一次嘗試前，系統 MUST 提供前一次停在哪一關與失敗原因
- **FR-015**: 系統 MUST 在沒有進展時提前停止

**值不值得解（Story 4）**

- **FR-016**: 判斷失敗或證據不足時，系統 MUST 放行
- **FR-017**: 只有 LLM 單獨判斷不可解時，系統 MUST NOT 把 blocker 列為確認不可解

**範圍**

- **FR-018**: 第一版 MUST 交付 [NEEDS CLARIFICATION: 做到哪一個 Story？只有 1、2，還是包含 3，或 1～4 全部]

### 不做

- 只改輸入的搜尋（seed_probe）與相關的事前判斷
- 獨立審查（Reviewer）
- 擱置後的喚醒與經驗回饋
- 工具改成獨立服務（MCP）
- fuzzing 流程、blocker 的選擇方式、覆蓋率報告的更新方式

### Key Entities

- **Blocker**：分支行有被執行，但其中一側從未執行的位置。未執行的那側稱為 blocked side
- **翻轉**：coverage 顯示 blocked side 已被執行，是成功的唯一依據
- **候選**：一次提交驗證的 harness 或輸入
- **案件**：一個 blocker 從被選中到結案的完整紀錄，包含每次嘗試、預算使用與結局
- **嘗試**：一次提交的候選，以及它停在哪一關、為什麼
- **結局**：成功寫回、暫時擱置或確認不可解，附理由
- **固定案例**：可以還原到相同起點的 blocker，用來比較兩個版本

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: 100% 的案件有恰好一個結局與理由
- **SC-002**: 標為成功的案件中，沒有 coverage 佐證的為 0 個
- **SC-003**: 未成功的案件結束後，遺留的候選檔案為 0 個
- **SC-004**: 新版 MUST 達到 [NEEDS CLARIFICATION: 用什麼標準判斷新版比較好？總覽寫「成功數不低於 158/353、token 不超過 1.1 倍」，但每次執行選到的 blocker 不同，不能直接比較]
- **SC-005**: 研究者只看紀錄，就能說出任一失敗案件試了幾次、最遠走到哪一關、為什麼停止
- **SC-006**: （納入 Story 4 時）158 個歷史成功案例中，被擋下的為 0 個

## Assumptions

以下是暫用的預設值，不是使用者已確認的決定，會在 clarify 時逐一確認。

- 每個案件的上限是 45 分鐘、24 次 LLM 呼叫、12 次編譯，先到先停
- 停滯是指連續 3 次停在同一關且失敗原因相同（推測值，待小實驗驗證）
- 環境故障最多重試 2 次
- 沒有獨立審查之前，翻轉就寫回；主張不可解的一律暫時擱置
- 一次處理一個 blocker，沿用現有的選擇與寫回方式

**相依**

- 固定案例需要實驗機上的 corpus，是否還在尚未確認。若已遺失，Story 2 要先重新產生
- Story 3 要等小實驗的結論
