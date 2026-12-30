# Tasks: Blocker Solver 主 agent 與工具（第一版）

**Input**: `specs/001-blocker-case-outcome/` 的設計文件

**Prerequisites**: [plan.md](./plan.md)、[spec.md](./spec.md)、[research.md](./research.md)、[data-model.md](./data-model.md)、[contracts/](./contracts/)

**Tests**: 憲章第三項要求先寫測試。每個「測試」工作要先看到它因為功能不存在而失敗，才做後面的實作。

**Organization**: 依 User Story 分組。D1～D16 指 research.md 的決定。

## Format: `[ID] [P?] [Story] Description`

- **[P]**：可以同時進行，不同檔案且不依賴未完成的工作
- **〔實驗機〕**：需要 OSS-Fuzz build 或 corpus
- **〔需同意〕**：會呼叫真實 LLM 並產生費用，**每次執行前都要取得使用者同意**
- 沒有標記的都可以在雲端完成，不需要憑證

---

## Phase 1: Setup（保護舊版、升級套件）

**Purpose**: 先固定舊版的行為，再動任何程式

- [x] T001 [P] 在 `unitest/test_legacy_prompt_snapshot.py` 固定舊版行為：independent 的 `build_iteration_prompt`、dependent 的 seed 與 harness 的 `build_prompt`，用固定輸入比對完整文字；在現行程式上必須通過
- [x] T002 [P] 在 `unitest/test_legacy_dispatch_contract.py` 固定 `classify_blocker` 回傳的欄位，以及 `run_blocker_pipeline` 寫入 `blocker_attempts.jsonl` 的欄位；在現行程式上必須通過
- [x] T003 [P] 在 `unitest/test_llm_client_backends.py` 寫測試：不連網路時，`gemini` 與 `vertexai` 後端都能建立，且溫度、token 上限與安全設定不變
- [x] T004 升級 `requirements.txt` 到 LangChain／LangGraph 1.x 並釘住版本，加入 `langgraph-checkpoint-sqlite`，`langchain-google-vertexai` 釘在 3.x（D1）
- [x] T005 修正 v1 相容問題：`prompts/prompt_generator.py` 與 `llm_interface/llm_client.py` 的 import，以及 `llm_interface/llm_client.py` 中不再存在的安全分類、工具錯誤的處理、回應格式；不改其他行為（D1 列出五處）
- [x] T006 執行完整 `unitest/`，與升級前的基準比較（218 通過、1 失敗、3 略過，另加 T001～T003），把結果記在 `specs/001-blocker-case-outcome/research.md` 的 D1
- [x] T007 [P] 撰寫 `scripts/spikes/s1_llm_smoke.py`：列出要呼叫的次數，沒有加 `--confirm` 就不執行；檢查舊版 `LLMClient` 與新的 `create_agent` 都能呼叫、工具呼叫正常、有 token 數
- [x] T008 〔需同意〕S1：執行 `scripts/spikes/s1_llm_smoke.py`，確認可用的 Flash 型號，把結果寫入 `specs/001-blocker-case-outcome/research.md` 的 D1、D3；失敗就停下來，與使用者討論改用兩個環境

**Checkpoint**: 舊版測試結果不變。T008 可以晚點做，但必須在任何真實執行之前完成

---

## Phase 2: Foundational（切換與骨架）

**Purpose**: 所有 User Story 共用的部分。⚠️ 完成前不能開始任何 User Story

### 測試

- [x] T009 [P] 在 `unitest/agentic/test_case.py` 測試資料規則：結束方式只能填一次、原本的 harness 不能改、檢查順序固定
- [x] T010 [P] 在 `unitest/agentic/test_workspace.py` 測試候選管理：先登記再建立、寫到允許範圍外被拒絕、結束後專案沒有殘留、強制結束後再啟動能清掉殘留、build 不能同時執行
- [x] T011 [P] 在 `unitest/agentic/test_records.py` 測試紀錄：證據編號不重複、拿不到 token 時是 `null` 而不是 0、舊紀錄沒有 `engine` 時視為 `legacy`、用量查詢能顯示兩個版本且標出沒有紀錄的項目
- [x] T012 [P] 在 `unitest/agentic/test_engine_switch.py` 測試切換：預設舊版且不載入 `agentic`；選新版時不呼叫 `classify_blocker`；與 `--enable-blocker-triage` 同時使用時報錯；兩個版本回傳相同欄位；已翻轉或分支行沒執行時都不啟動求解
- [x] T013 [P] 在 `unitest/test_llm_usage_log.py` 測試 token 記錄：沒指定輸出位置時不寫檔、回應內容不變、子行程也能記錄

### 實作

- [x] T014 在 `blocker_process/agentic/case.py` 建立 Case、Candidate、Evidence、Verdict、Outcome；限制依 data-model.md 的 `Case.original_harness`、`Case.outcome`、`Candidate.target_name`、`Candidate.checks`、`Evidence.kind`、`Evidence.harness`、`Outcome.kind`、`Outcome.reason`、`Outcome.solved_by`
- [x] T015 [P] 在 `blocker_process/agentic/records.py` 實作 `trace.jsonl`、`evidence/`、`candidates/`、`outcome.json`，格式依 `specs/001-blocker-case-outcome/contracts/records.md`；`Evidence.evidence_id` 依 data-model.md 編號；並提供查看 token 用量的指令（FR-023）
- [x] T016 [P] 在 `blocker_process/agentic/workspace.py` 實作登記、寫入範圍限制、build 鎖與清理，重用 `OSSFuzz.remove_target`；暫時名稱依 data-model.md 的 `Candidate.target_name`
- [x] T017 [P] 在 `llm_interface/llm_client.py` 加入選用的 token 記錄（FR-023、D14）
- [x] T018 在 `blocker_process/agentic/engine.py` 實作 `solve(args)`：建立 Case、呼叫 agent、依結束方式分流、轉成與舊版相同的回傳格式；例外與中斷一律先清理（FR-040）
- [x] T019 在 `main.py` 的 `run_all_fuzzer` 與 `run_blocker_once` 加入 `--blocker-engine`，在呼叫 `classify_blocker` 處分流，並在紀錄加入 `specs/001-blocker-case-outcome/contracts/records.md` 的共用欄位，兩個版本都要寫；`step_seconds` 舊版只記「分類」與「求解」兩段，不改兩個 solver 的內部
- [x] T020 執行 T001、T002 與完整 `unitest/`，確認舊版的 prompt 與回傳格式沒有改變

### 小實驗 S2（不擋 User Story 1、2）

- [x] T021 [P] 撰寫 `scripts/spikes/s2_build_and_replay.py`：量測每次 build 的時間（只有必要的 harness 與全部 harness 兩種）、批次執行 64 個輸入的時間、`gdb` 能讀到分支值的比例；不刪除也不改動 corpus
- [ ] T022 〔實驗機〕S2：在至少 3 個專案執行 `scripts/spikes/s2_build_and_replay.py`，把數據與結論寫入 `specs/001-blocker-case-outcome/research.md` 的 D11 與「仍未解決」

**Checkpoint**: 用假的 agent 結果，可以走完各種結束方式，專案沒有殘留檔案

---

## Phase 3: User Story 1 - 主 agent 依回饋多輪修改 harness (Priority: P1) 🎯 MVP

**Goal**: 主 agent 能分析、修改 harness、收到檢查結果後再修正，直到翻轉或停止

**Independent Test**: 用假模型安排第一次編譯失敗、第二次翻轉，確認第二次修改前已收到第一次的錯誤

### 測試

- [ ] T023 [P] [US1] 在 `unitest/agentic/test_verifier.py` 測試四項檢查：依序執行、前面沒過後面不執行、沒有 coverage 佐證不算成功、執行當掉回傳原因、coverage 無法解析算錯誤而不是沒翻轉
- [ ] T024 [P] [US1] 在 `unitest/agentic/test_semantic_rules.py` 測試語意規則：改變格式常數只警告，缺少進入點與丟掉所有 SUT 呼叫仍擋下（D10）
- [ ] T025 [P] [US1] 在 `unitest/agentic/test_stopping.py` 測試停止規則：第 40 次後停止、連續 3 次提交沒進步停止、只查資料不算沒進步、只回文字時提醒一次、連續 2 次才結束
- [ ] T026 [P] [US1] 在 `unitest/agentic/test_tools_minimal.py` 測試 `read_source`、`search_function`、`line_coverage`、`write_harness`、`submit_candidate` 可以單獨執行，錯誤時回傳狀態而不是丟例外
- [ ] T027 [P] [US1] 在 `unitest/agentic/test_initial_context.py` 測試初始資料：只放必要內容、有記錄大小、缺少的資料會註明而不是留空（FR-003）
- [ ] T028 [P] [US1] 在 `unitest/agentic/test_harness_writeback.py` 測試寫回：四項檢查沒有全部通過就不能寫回；寫回後保留程式碼與檢查紀錄；agent 不能直接呼叫（FR-019、FR-020）
- [ ] T029 [US1] 在 `unitest/agentic/test_main_agent.py` 用假模型測試 User Story 1 的四個驗收情境，以及「agent 說成功但沒翻轉」

### 實作

- [ ] T030 [US1] 在 `blocker_process/agentic/verifier.py` 實作四項檢查，重用現有的 build、執行健全性與 coverage 函式；結果依 data-model.md 的 `Candidate.checks`
- [ ] T031 [P] [US1] 在 `blocker_process/agentic/semantic_rules.py` 包裝 `validate_harness_semantics`，把格式常數一項改為警告；不修改原函式（D10）
- [ ] T032 [P] [US1] 在 `blocker_process/agentic/stopping.py` 實作上限、停滯與結束動作；進步的比較依 data-model.md 的 `Candidate.progress`（D6、D7）
- [ ] T033 [P] [US1] 在 `blocker_process/agentic/tools/result.py` 實作工具共用的回傳格式、截斷與例外轉換，格式依 `specs/001-blocker-case-outcome/contracts/tools.md`
- [ ] T034 [US1] 在 `blocker_process/agentic/tools/intel.py` 實作 `read_source`、`search_function`、`line_coverage`
- [ ] T035 [US1] 在 `blocker_process/agentic/tools/build.py` 實作 `write_harness`，在 `blocker_process/agentic/tools/internal.py` 實作 `submit_candidate`
- [ ] T036 [P] [US1] 在 `blocker_process/agentic/prompts/main_agent.md` 撰寫 system prompt，在 `blocker_process/agentic/prompts/initial_context.py` 組成初始資料：只放必要內容，不設 token 上限，並記錄大小（FR-003、D15）
- [ ] T037 [US1] 在 `blocker_process/agentic/main_agent.py` 用 `create_agent` 建立主 agent，加入停止規則、清除舊工具輸出與 `SqliteSaver`（D2、D4）
- [ ] T038 [US1] 在 `blocker_process/agentic/workspace.py` 實作 harness 寫回：只有 Verifier 全部通過才能呼叫，並保留程式碼與檢查紀錄（FR-019、FR-020）
- [ ] T039 [US1] 在 `blocker_process/agentic/engine.py` 接上主 agent，處理 `solved` 與 `unsolved`，並讓 `main.py` 在寫回 harness 後重新產生 blocker 資料（現在只有 `Input Independent` 會觸發），讓 T023～T029 全部通過

**Checkpoint**: 用假模型可以完整展示「失敗、修正、翻轉、寫回」

---

## Phase 4: User Story 2 - 主 agent 隨時判定輸入相關或無關 (Priority: P1)

**Goal**: 有足夠證據時就能判定，並從原本的 harness 交給現有 solver

**Independent Test**: 分別在第一次分析後與修改過 harness 後提出判定，兩者都能交給正確的現有 solver

### 測試

- [ ] T040 [P] [US2] 在 `unitest/agentic/test_verdict.py` 測試退回的情況：沒有執行結果、編號不存在、證據來自改過的 harness、沒寫值的來源、只引用一開始提供的命中次數；退回後可以繼續並再次判定
- [ ] T041 [P] [US2] 在 `unitest/agentic/test_handoff.py` 測試交接：兩種判定各交給正確的 solver、使用原本的 harness、交接前已清掉候選、判定本身不算成功、`solved_by` 為 `legacy_solver`
- [ ] T042 [P] [US2] 在 `unitest/test_agent_evidence_argument.py` 測試兩個現有 solver：沒給 `--agent-evidence-file` 時 prompt 與 T001 逐字相同；有給時理由出現在最後，且 dependent 的子程式也收得到

### 實作

- [ ] T043 [US2] 在 `blocker_process/agentic/tools/internal.py` 實作 `submit_verdict`，規則依 data-model.md 的 `Verdict.dependency`、`Verdict.value_source`、`Verdict.reason`、`Verdict.evidence_ids`（D8）
- [ ] T044 [P] [US2] 在 `blocker_process/independent/input_independent_solver.py` 加入選填的 `--agent-evidence-file`（D9）
- [ ] T045 [P] [US2] 在 `blocker_process/dependent/input_dependent_solver.py`、`blocker_process/dependent/input_dependent_seed_generator.py`、`blocker_process/dependent/input_dependent_harness_generator.py` 加入同一個選填參數並往下傳（D9）
- [ ] T046 [US2] 在 `blocker_process/agentic/handoff.py` 實作交接，重用 `blocker_classifier.py` 的參數組合與 `run_program`，並寫出 `verdict.json`
- [ ] T047 [US2] 在 `blocker_process/agentic/engine.py` 接上判定與交接，處理 `handed_off`
- [ ] T048 [US2] 執行 T001、T002、T040～T042 與完整 `unitest/`，確認舊版 prompt 沒有改變

### 小實驗 S3

- [ ] T049 [US2] 〔實驗機〕〔需同意〕S3：用 `run_blocker_once --blocker-engine agentic` 執行 1 個真實 blocker；要求完整結束並留下紀錄，不要求解開。把每次呼叫的 token、build 時間與卡住的地方寫入 `specs/001-blocker-case-outcome/research.md` 的 D4、D6、D7。需要先完成 T008

**Checkpoint**: 與使用者一起看 S3 的紀錄，決定主 agent 的方向是否可行，再繼續 Phase 5

---

## Phase 5: User Story 3 - 總覽所述的工具都能使用 (Priority: P1)

**Goal**: 25 個工具都能單獨執行，各角色只拿得到允許的工具

**Independent Test**: 不啟動 agent，對已知答案的 blocker 逐一執行工具並核對

### 測試

- [ ] T050 [P] [US3] 在 `unitest/agentic/test_tool_permissions.py` 測試權限表：主 agent 的執行類工具只有 `run_inputs` 與 `gdb_eval`、seed_probe 沒有寫入類工具、25 個工具與總覽清單一致
- [ ] T051 [P] [US3] 在 `unitest/agentic/test_tools_intel.py` 測試其餘 6 個只讀工具，包含 `branch_status` 的解析與 `def_use` 追不到時回報不確定
- [ ] T052 [P] [US3] 在 `unitest/agentic/test_tools_execute.py` 測試 6 個執行類工具：批次上限、逾時、`gdb_eval` 拒絕賦值與函式呼叫、`focused_fuzz` 不改動原本的 corpus、`symcc_explore` 條件不符時拒絕（D12）
- [ ] T053 [P] [US3] 在 `unitest/agentic/test_tools_build.py` 測試 `build_candidate`、`check_candidate`、`evaluate_candidate`，以及 `submit_candidate` 不採用它們先前的結果
- [ ] T054 [P] [US3] 在 `unitest/agentic/test_tools_internal.py` 測試 `case_notes`、`budget_status`、`submit_infeasibility_claim`（有理由、不歸檔）、`lessons`（只讀，且能排除案例自己的歷史結果）
- [ ] T055 [P] [US3] 在 `unitest/agentic/test_seed_probe.py` 用假模型測試子 agent：最多 5 輪、每輪 64 個輸入、每個 blocker 2 次；翻轉就送驗證，沒翻轉就把摘要交回主 agent
- [ ] T056 [P] [US3] 在 `unitest/agentic/test_ranking.py` 測試排序：先比路徑進度，再比數值差距，讀不到值時退回只看路徑（D11）
- [ ] T057 [P] [US3] 在 `unitest/agentic/test_seed_writeback.py` 測試 seed 寫回：原本的 harness 有效就只寫 seed；只在改過的 harness 有效時，兩者一起寫回；harness 沒過檢查就都不寫（FR-038）
- [ ] T058 [P] [US3] 在 `unitest/agentic/test_container.py` 測試 container：LLM 寫的程式不在主機上執行、不能連網、逾時會停止、結束後會關閉（FR-016）

### 實作

- [ ] T059 [US3] 在 `blocker_process/agentic/tools/intel.py` 補齊 `xref`、`branch_status`、`def_use`、`callpath`、`symbol_evidence`、`harness_examples`
- [ ] T060 [US3] 在 `blocker_process/agentic/container.py` 管理每個 Case 共用的 OSS-Fuzz container：不接網路、有逾時、結束時關閉
- [ ] T061 [US3] 在 `blocker_process/agentic/tools/execute.py` 實作 `run_inputs`、`exec_python`、`baseline_seeds`、`gdb_eval`、`focused_fuzz`、`symcc_explore`
- [ ] T062 [P] [US3] 在 `blocker_process/agentic/tools/build.py` 補齊 `build_candidate`、`check_candidate`、`evaluate_candidate`，都要取得 build 鎖
- [ ] T063 [P] [US3] 在 `blocker_process/agentic/tools/internal.py` 補齊 `case_notes`、`budget_status`、`submit_infeasibility_claim`、`lessons`，並在 `blocker_process/agentic/engine.py` 處理 `infeasible_claim`
- [ ] T064 [P] [US3] 在 `blocker_process/agentic/ranking.py` 實作排序；若 T022 的結論不同，先更新 D11 並告知使用者
- [ ] T065 [US3] 在 `blocker_process/agentic/seed_probe.py` 與 `blocker_process/agentic/prompts/seed_probe.md` 實作子 agent，並在 `blocker_process/agentic/tools/internal.py` 提供 `seed_probe` 工具
- [ ] T066 [US3] 在 `blocker_process/agentic/workspace.py` 實作 seed 寫回，並依 data-model.md 的 `Outcome.solved_by` 標明由誰解開
- [ ] T067 [US3] 在 `blocker_process/agentic/tools/registry.py` 依 `specs/001-blocker-case-outcome/contracts/tools.md` 的權限表分配工具，並接到主 agent 與 seed_probe
- [ ] T068 [US3] 撰寫 `scripts/check_agentic_tools.py`，對一個已知答案的 blocker 逐一執行 25 個工具並輸出結果表
- [ ] T069 [US3] 〔實驗機〕執行 `scripts/check_agentic_tools.py`，修正到 25 個全部通過（SC-001）；不呼叫 LLM，`seed_probe` 用假模型

**Checkpoint**: SC-001 達成

---

## Phase 6: User Story 4 - 新舊版可以切換與比較 (Priority: P2)

**Goal**: 同一批 blocker 從相同起點各執行一次，並能逐案比較

**Independent Test**: 對同一個 blocker 用兩個版本執行，能從紀錄分辨版本，且後者看不到前者的成果

### 測試

- [ ] T070 [P] [US4] 在 `unitest/agentic/test_snapshot.py` 測試快照與還原：harness、corpus 與 build 狀態都還原、原始資料不被修改、起始狀態不同時標為無效
- [ ] T071 [P] [US4] 在 `unitest/agentic/test_compare.py` 測試比較表：無效的案例不計入成功數、`solved_by` 分開列出、缺少紀錄時明確指出
- [ ] T072 [P] [US4] 在 `unitest/agentic/test_select_cases.py` 測試挑選案例：每個專案三類各一個、共 24 個，湊不齊時明確指出缺哪一類
- [ ] T073 [P] [US4] 在 `unitest/agentic/test_trial_run.py` 測試試驗執行：沒有 `--confirm` 就不執行、每次執行前都先還原、中斷後能從未完成的案例接著跑

### 實作

- [ ] T074 [P] [US4] 在 `blocker_process/agentic/trial/snapshot.py` 實作快照與還原，只操作複本，不刪除任何實驗資料或 corpus
- [ ] T075 [P] [US4] 在 `blocker_process/agentic/trial/compare.py` 實作比較表，欄位依 `specs/001-blocker-case-outcome/contracts/records.md`
- [ ] T076 [US4] 在 `blocker_process/agentic/trial/select_cases.py` 從歷史紀錄列出候選案例：8 個專案各 1 個成功、1 個輸入相關的失敗、1 個輸入無關的失敗；每類列出備選
- [ ] T077 [US4] 〔實驗機〕確認 corpus 是否還在，用 `blocker_process/agentic/trial/select_cases.py` 與快照確認每個案例還原後仍然卡住，把 24 個案例存成 `specs/001-blocker-case-outcome/trial_cases.json` 並請使用者確認
- [ ] T078 [US4] 在 `blocker_process/agentic/trial/run.py` 實作試驗執行：每次先還原、兩個版本交替先後、可以從未完成的案例接著跑、沒有 `--confirm` 就只列出要執行的內容
- [ ] T079 [US4] 〔實驗機〕〔需同意〕用 `blocker_process/agentic/trial/run.py` 先跑 1 個案例的兩個版本，估算 24 個的時間與費用，回報使用者
- [ ] T080 [US4] 〔實驗機〕〔需同意〕執行全部 24 個案例，產生比較表並存到 `experiments/` 的試驗目錄
- [ ] T081 [US4] 逐一檢視每個成功的 harness 是否作弊、每個判定是否合理，把 SC-001～SC-004 的結果寫入 `specs/001-blocker-case-outcome/trial_result.md`；依憲章標明限制，不宣稱整體較好

**Checkpoint**: 第一版可以判斷是否通過

---

## Phase 7: Polish & Cross-Cutting Concerns

- [ ] T082 [P] 在 `README.md` 加入 `--blocker-engine` 的用法，以及需要的環境
- [ ] T083 [P] 依 `specs/001-blocker-case-outcome/quickstart.md` 逐步執行一次，修正與實際不符的地方
- [ ] T084 把試驗後改變的參數更新到 `specs/001-blocker-case-outcome/research.md`，並列出下一版要決定的事項（Gate、SeedPrecheck、Reviewer、Park／Archive）

---

## Dependencies & Execution Order

```text
Phase 1 ─► Phase 2 ─► US1 ─► US2 ─► S3 檢視 ─► US3 ─► US4 ─► Phase 7
   │           │                      ▲         ▲
   └─ S1 ──────┼──────────────────────┘         │
               └─ S2 ───────────────────────────┘
```

- **US1**：只依賴 Phase 2。
- **US2**：判定要引用 US1 的工具結果，所以依賴 US1。
- **US3**：技術上只依賴 US1；排在 S3 之後，是為了方向不對時不必先做完 25 個工具。
- **US4**：快照與比較（T070～T076）只依賴 Phase 2，可以提早做；正式試驗（T079 起）依賴 US1～US3 與 T008。
- 每個 Story 內：先寫測試並確認失敗，再實作。

### 需要使用者參與

| 工作 | 需要什麼 |
| --- | --- |
| T008、T049、T079、T080 | 執行前同意費用 |
| T022、T049、T069、T077、T079、T080 | 實驗機 |
| T049 之後 | 一起決定是否繼續 |
| T077 | 確認 24 個案例 |

## Parallel Example: User Story 1

```text
測試可以同時寫：T023～T028
實作可以同時做：T031 semantic_rules.py、T032 stopping.py、T033 result.py、T036 prompts/
之後依序：T030（用到 T031）→ T034 → T035 → T037 → T038 → T039
```

其他 Story：US2 的 T040～T042 與 T044、T045；US3 的 T050～T058 與 T062～T064；US4 的 T070～T075。

## Implementation Strategy

1. **MVP**：Phase 1、Phase 2 與 US1。用假模型就能展示多輪修正，不花費用。
2. **第一次真實驗證**：加上 US2，再執行 S1 與 S3。這是決定要不要繼續的時間點。
3. **補齊**：US3 的 25 個工具與 seed_probe。
4. **試驗**：US4 的 24 個案例。

每完成一項就勾選，並個別提交。
