# Solver 改進計畫與 TBD（2026-11-09）

整合 `backlog/solver/TBD.md`、`1102/h1_validation.md` 與之後的討論與資料分析。
標記：【已驗證】有資料或程式碼佐證；【推論】尚未實測。

## 1. 目標與前提

- 目標：提高**目標覆蓋率**（每個 blocker 的解開機率與解開後的覆蓋增益）。
- 預算規則：24 小時累計 fuzzing target-seconds（4 個 target 並行、300 秒一片）。**不含** harness 生成、blocker 求解、建置、coverage。【已驗證】
- 推論：求解時間不佔預算，**目標不是省求解時間**，而是用更多成本或更好的工具換更高的解開率。
- 仍需控管：牆鐘時間（toml 1028 為 17.4 小時，fuzz 只有約 7.5 小時）與 LLM 用量；報告中建議另列這兩項。
- 協作規則：一次只做一項；改動前完整追蹤調用順序；驗證必做（改前 vs 改後）；文件比照 `backlog/selector/` 條列。

## 2. 為什麼要改：已驗證的證據

### 2.1 SymCC（H1）
- 單次重播成本約 0.043–0.052 秒，約為一次 SymCC 執行的 1/15–1/20。
- 評估額度放大 7–40 倍後，11 個案例 blocked side 全部為 0；世代上限提高到 10 仍為 0。**「額度太小」假設不成立。**
- 正控制組（4 byte 條件鏈）第 4 代解開：工具鏈可運作，但每個串接條件要一代。
- 歷史上 SymCC 階段成功共 7 個，**沒有一個能證實是 SymCC 翻轉**：保留的 2 個（toml 427、lcms 1590）`symcc_executions = 0`（`baseline_already_reached`）；其餘 5 個（libtiff、cjson、libvpx）產物遺失。
- 7 個案例的條件都是 mode、位元深度、allocator hook、屬性名稱、日期欄位等「狀態與參數」，不是 magic bytes／checksum。
- `success_stage = symcc_generated_harness` 容易誤導：功勞屬於 LLM 寫的 harness。

### 2.2 路由與分類
- Independent：438 次、成功 55%、成功中位數 284 秒；Dependent：108 次、成功 8%（9 次）。
- 13 個 blocker（共 364 個）換過標籤；4 個是 Dependent 失敗後 Independent 才成功（427、422、12168、416）。有隨機性，因果未證明。
- 誤路由的 13 次 Dependent 嘗試浪費約 3.3 小時（全在 toml）。

### 2.3 失敗成本與原因
- Independent 失敗 195 次、115.9 小時；可讀的 68 個中，**91% 的最佳迭代是 `predicate_state_failure`**（走到 branch 但條件狀態沒滿足）。
- 現行回饋只有命中次數與一句通用建議（`input_independent_solver.py:831`），**沒有條件變數的實際值**。
- 各階段條件成功率遞減：43% → 13% → 9% → 4%（可讀樣本）。**單純加迭代不划算。**
- Dependent 失敗 99 次、31.4 小時：harness 生成 26 次（6.4 h）、fidelity preflight 33 次（11.3 h）、harness 就緒後失敗 36 次（13.7 h）。
- **更正（2026-11-09 查證）**：上列時數是「該次嘗試的總耗時」（含 seed generator 最多 900 秒與 SymCC probe），不是該階段本身的成本；17.7 h＝harness 生成（6.4 h）＋ preflight（11.3 h）。
- **更正（時代拆分）**：preflight 失敗 33 次中，**32 次（10.8 h）發生在 2026-10-18 的修正（commit `2e8e602`，讓 Dependent SymCC 階段真正執行並驗證 harness）之前**。可讀的 10 次中 9 次是 `FileNotFoundError: Required tool not found: clang`（環境問題，誤標為 `symcc_no_new_outputs`——該標籤是 `run_symcc_blocker.py` 分類的 `else` 兜底），僅 1 次是真正的 `harness_seed_incompatible`。修正後（10-18 起）Dependent 僅 17 次嘗試、成功 2 次（12%）：失敗為 harness 生成 8 次（2.1 h）、harness 就緒後 6 次（2.3 h）、preflight 1 次（0.4 h）。**因此先前「harness／preflight 品質是主要瓶頸」的推論高估了，不能用舊時代的資料外推到現況**；現況樣本僅 17 次。
- Dependent 的 2 個成功只靠 `llm_seed_generator`（126、185 秒），可視為便宜的第一步。

### 2.4 Selector
- 增益集中（lcms 前 3 個成功佔 81%），selector 負責挑增益合理；先前用「分數 vs 成功率」評估它不公平。
- toml 1028：29 次嘗試中 26 次分數為 0，順序主要由 LLM tier 與 `branch_kind` 決定；tier 0 的 3 個全失敗（約 0.83 小時），排除不會損失成功案例（樣本小）。

### 2.5 資料與流程缺口
- 無各階段耗時；無 `solved_by`；成功案例產物未保留。
- `.log` 走 git-lfs 但**物件從未上傳（GitHub 回 404）**，舊 `run.log` 無法取回。
- `no_blockers` 的 session 仍做 artifact refresh（toml 0806：15 次 1.63 h；1028：8 次 1.29 h）。
- 程式碼寫死舊的 Vertex 專案 ID 作預設值，忘記設環境變數會悄悄退回舊專案。

## 3. 方向

- **短期**：先做可觀測性，再做「路由修正／預算制換路」（兩條流程失敗後可交接，最多換路一次）。
- **長期**：分類之後，輸入相關／無關的界線逐漸模糊，由 agent 依當下證據自行規劃下一步；分類變成 agent 的輸出（附證據），不是入口。
- 推論：強分類 agent 等同求解 agent（要確認需要特定輸入，最直接的方法是試著構造），可合併為「試著產生 POC，失敗才回報分類」；GT 19 個案例可作為求解基準。**前提：先確認 GT 的 POC 產生條件**（尚未查）。
- 兩階段銜接要點：Case File 格式可擴充、退出條件寫成「訊號 → 動作」表、流程內步驟拆成可獨立調用的函式。

## 4. 計畫（由先到後）

### P0 可觀測性（前置條件）
- 目的：其他判斷都缺這些資料。
- 內容：`solved_by`（`llm_seed`、`llm_harness_baseline`、`libfuzzer`、`symcc_flip`）、各階段耗時、保留成功案例產物、修正 `.log` 的 LFS 上傳。
- 驗證：靜態追蹤判定規則；用歷史摘要回填比對。

### P1-a Independent 的狀態值回饋
- 針對 91% 的 `predicate_state_failure`。
- 做法由低到高：複合條件的子條件 branch 計數（`llvm-cov -show-branches=count`）→ 原始碼插樁印出條件變數值（用正規化副本）→ GDB（容器內可用性未確認，優先度最低）。
- 驗證：離線挑 20–30 個失敗案例，只重跑第 2 次迭代，對照基準 13%；樣本小只能偵測大幅度差異。

### P1-b Dependent 的失敗原因（以 10-18 之後為準）
- 更正：preflight 失敗主要是舊時代的環境問題（clang 找不到），已不是主因；目前樣本只有 17 次，需要更多 post-10-18 的資料才能判斷。
- **10-18 之後逐筆結果（17 次嘗試、2 成功、15 失敗，皆可讀）**：
  - seed generator 觸發 900 秒 `llm_timeout`：7/17（#1、8、9、10、11、13、17）；2 個成功案例的 seed generator 都有跑完。
  - harness 生成失敗 8 次（共約 2.1 h）：4 次是 toml 同一個確定性錯誤 `'tomlplusplus/toml.hpp' file not found`（include 路徑）、4 次是 300 秒 `llm_timeout`。
  - preflight：`harness_seed_incompatible` 4 次（#10 重寫後仍失敗；#13 重寫後通過；#14 重寫時逾時；#10 另有一次）。
  - harness 就緒後失敗 6 次（共約 2.3 h）：1 次是 SymCC 建置 bug（`Unsupported source extension .inl`，已由 1019 修正，卻被標成 `symcc_no_new_outputs`）；5 次是 `coverage_no_blocked_side`（SymCC 評估滿 200 個候選，走到 branch 的數量 195／0／42／48／51，blocked side 皆 0）。
  - 原始 probe 階段：17 次全部 `candidate_eval_budget_exhausted` 且 blocked side 為 0。
- 新增觀測缺口：`run_symcc_blocker.py` 的 `failure_kind` 有 `else: symcc_no_new_outputs` 兜底，環境錯誤會被誤標；應記錄實際原因（輸出最後一行或錯誤類別），納入 P0 的可觀測性範圍（尚未實作）。

### P2-a 路由修正與預算制換路
- 方案 A：Dependent 在 harness 生成／preflight 失敗時交給既有 Independent 流程（附證據）；最多換路一次，計入同一 blocker 的總預算；反向交接晚點評估（Dependent 成功率低）。
- 方案 B：分類穩定化（歷史標籤多數決、低信心重分類），須搭配 A，避免固化錯誤標籤。
- 動手前必須追蹤：`blocker_max_iterations`（2）與流程內迭代上限；selector 的「已嘗試」計次（12885 曾因 `llm_error` 重選）；session 大小與 live revalidation；`blocker_attempts.jsonl` 如何記錄跨流程；triage 欄位（目前 `enable_blocker_triage=False`）。
- 驗證：GT 19 個案例重複分類；13 個換標籤的 blocker 跑現行 vs 方案 A（解開數、牆鐘時間、LLM 呼叫、換路次數）。
- 預期效益（保守）：3.3 小時牆鐘＋最多 4 個換路後解開；主要價值是為 agent 化鋪路。若 P1-a 提高 Independent 解開率，本項需求可能下降。

### P2-b SymCC 去留
- 新增 `symcc_explore_report`（目標條件是否有查詢、SAT/UNSAT/timeout、翻轉輸入）；把正控制組存入 repo。
- 三組消融：A LLM seed、B 加 libFuzzer、C 加 SymCC；只計 C 比 B 多解的案例，並分開記 `baseline_already_reached` 與 `blocked_side_reached`。
- 判讀標準事先定好：C 多解 ≥1 個 → 保留；0 個且多數無查詢 → 先修符號化；0 個且為 UNSAT／條件非輸入相關 → SymCC 階段降級。

### P3 其他
- Selector 維持現狀：補「預測增益 vs 實際增益」指標；tier 0 排除作為獨立小項（需更多資料）。
- 小項：`no_blockers` session 的無效 refresh；`select_diverse_frontier` 僅單元測試使用（`explore_with_symcc` 實際用 `ranked_candidates[:60]`）；Vertex 初始化時記錄專案與 location。

### 降級（目前不做）
- 放寬 `--max-candidate-evaluations`、增加迭代次數、設固定時間上限（回測 900 秒上限省 53% 時間但失去 10% Independent 成功，且不符合優先目標）、調 SymCC 參數。

## 5. TBD 待完成事項

### 確認與決策（2026-11-09 已決定／已查）
- [x] 成本上限：**不設硬上限，但不可與現狀差太多**（例如不得無限制使用 LLM）；新增的 LLM 呼叫或迭代需在驗證時記錄增量。
- [x] H1 **關閉**：原因見 `backlog/solver/TBD.md` H1 與 `1102/h1_validation.md` 結尾；後續 SymCC 的取捨改由 P2-b 的觀測與消融決定。
- [x] 查 GT：見下方「查詢回饋」第 1 點。
- [x] 查 LLM 呼叫形式：見下方「查詢回饋」第 2 點。

#### 查詢回饋
1. **GT 的 POC 不是 runtime agent 產生的**：`verify_poc.c/.cc` 是依 minimal GT protocol（producer 追蹤、path invariant、feasibility）做來源審查後，手寫的驗證程式，沒有預算限制。19 個 selected 案例中 Input Dependent 只有 6 個（Input Independent 13 個）；其中 4 個 Independent 與 1 個 Dependent 沒有 `verify_poc`。案例多取自歷史失敗池。**含意**：先前「GT 可當求解基準、用 POC 重現率驗證 agent」的推論要降級——只有約 6 個 Dependent 案例、且 POC 的產生條件遠寬鬆於執行期預算；GT 適合驗證**分類穩定度**，不適合直接當求解率基準。
2. **LLM 呼叫形式**：`llm_interface/llm_client.py` 已有 LangGraph 工具迴圈（`ChatVertexAI.bind_tools` + `ToolNode`，`recursion_limit=50`），`generate()` 會自動呼叫 `llm_interface/tools.py` 的 4 個唯讀工具（`function_cross_references`、`search_function`、`project_source_code`、`get_line_coverage_report`）。seed generator、harness generator、Independent solver、classifier 都呼叫 `llm.generate(...)`。**外層迭代仍是固定 for 迴圈**（seed generator：`range(1, effective_max_iterations+1)`，每次迭代新建 `LLMClient`），工具只在單次生成內使用。`tools` 是全域清單，新增工具會影響所有呼叫端（含 classifier）。**含意**：新增工具不需要換框架，但要先決定工具的作用範圍。

### P0
- [ ] 設計 `solved_by` 判定規則並追蹤相關調用
- [ ] 在 Independent 與 Dependent 流程標出階段耗時紀錄的位置
- [ ] 保留成功案例的 `symbolic_run` 產物
- [ ] 解決 `.log` 的 LFS 未上傳（`git lfs push --all origin`，或改存放方式）

### P1
- [ ] 確認 Independent 評估是否已保存子條件 branch 計數
- [ ] 設計 20–30 個失敗案例的第 2 次迭代對照實驗
- [ ] 讀 Dependent 的 preflight 失敗訊息（`symcc_harness_fidelity_preflight.json`），分類原因

### P2
- [ ] 定義 Case File 欄位草案與「訊號 → 動作」表
- [ ] 追蹤方案 A 相關調用與計次（見 P2-a）
- [ ] 重複分類 GT 19 個案例，量標籤穩定度（舊 TBD H2 基準）
- [ ] `symcc_explore_report` 設計；確認 SymCC 現有輸出是否已含求解記錄
- [ ] 把正控制組（`FUZZ` 4 byte 鏈）存入 `unitest` 或 `scripts`

### 文件與雜務
- [x] 更新 `backlog/solver/TBD.md` 的 H1（已標註關閉並註明原文不精確）
- [ ] 把 `no_blockers` refresh 浪費、`.log` LFS 兩項加入 `TBD.md`
- [x] `1102/h1_validation.md` 補上正控制組與世代上限 10 的重跑結果（第 9 節）
- [x] `replays/` 已在 `.gitignore`，無需處理
- [ ] 目前 `1102/h1_validation.md` 與本文件皆未 commit
- [ ] Vertex 計費停用（舊專案 403）：切換到有額度的專案後，重跑 P0 動態驗證（可用 `experiments/20261109_164309_tomlplusplus/` 的 artifacts）
- [ ] 舊專案 ID 寫死為預設值，忘記設環境變數時會靜默退回舊專案；考慮啟動時記錄實際使用的專案，或拿掉預設值並在缺值時報錯

## 6. 限制與風險

- 多數數字來自 lcms 與 toml 的單次實驗；其他專案（zlib、cjson、libvpx、libtiff）的 SymCC 產物未保留。
- Independent 迭代分析只涵蓋可讀的近期樣本（失敗 68／195、成功 91／243）。
- 換路、新工具的效益皆為推論；案例數少（13 個換標籤、4 個換路後成功）。

## 7. 事件紀錄：2026-11-14 libtiff 執行因模型／區域設定失效而浪費（2026-11-15 整理）

- 現象：`experiments/20261114_151544_run_all_fuzzer`（libtiff，`gemini-3.1-pro-preview`）執行約 20.8 小時後被手動中斷；blocker 28 次嘗試**全部**是 `llm_error / Classification Failed`（`Empty LLM response`），`run.log` 有 4604 行 404。
- 根因：`VERTEXAI_LOCATION` 沒有 export，退回 `config.yaml` 的 `us-central1`；`gemini-2.5-*` 已下架，3.x 模型只在 `global`。同一模型實測：`us-central1` → 404，`global` → 可用。
- 為何太晚發現：Vertex 呼叫只在第一個 blocker session（約 4.8 小時後）才發生；`LLMClient` 對 404 也重試 10 輪，且分類器再重試 3 輪，錯誤被吞成 `Empty LLM response`。
- 復原：libtiff 的 `build/{out,corpus,logs,artifact_cache,work}/libtiff`（皆為該次執行建立，共 23 GB）已**移動**到 `external/oss-fuzz/build/_failed_run_20261114_libtiff/`；`config.yaml` 區域改為 `global`；在完全不設環境變數下以 `gemini-3.1-pro-preview` 驗證 `generate_text` 與 `generate` 皆可回覆。
- 待辦（尚未實作）：
  - [~] （取消，2026-11-15 決定）啟動前 LLM 預檢（對將使用的 model／location 做一次最小呼叫，失敗就不開始 24 小時流程）
  - [~] （取消，2026-11-15 決定）404／403 不重試（或最多 1 次）並讓分類器把原因寫進 `reason`，而不是 `Empty LLM response`
  - [ ] README 與預設值：模型改為可用者、區域改 `global`；`blocker_llm_priority_model` 預設仍是已下架的 `gemini-2.5-flash`
- [ ] `scripts/replay_blocker_seed_generation.py`：改讀 `blocker_metadata.json` 並納入 `blockers/*/logs/*.log`，否則 10-18 之後的實驗無法重播（細節見 `1115/dependent_cases.md` §10）
