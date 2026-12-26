# Blocker Solver 領域規格

這份文件定義**系統該有什麼行為**：名詞、狀態、不變量、介面、驗收情境、程式放哪裡。
誰先做、怎麼切任務，見 [task_plan.md](task_plan.md)。

- 對象：參與重構的開發者
- 狀態：草案。標「建議」的是待確認的決策，集中在第 7 節
- 範圍：Selector 選出 blocker 之後，到結果寫回為止。fuzzing loop、FI refresh、Selector 不動

DDD 只取四樣東西：共同語言、一個 aggregate（`BlockerCase`）、不變量、ports。不導入 domain event bus、CQRS 或每個物件一個 repository，對這個規模是負擔。

## 1. 共同語言

文件、程式、測試名稱、commit 一律用「程式名稱」這欄。同一件事不要有第二個名字。

| 中文 | 程式名稱 | 定義 | 現有對應 |
| --- | --- | --- | --- |
| 阻塞點 | `Blocker` | 分支行有被執行、但其中一側執行次數為 0 的位置 | `branch-blockers.json` 的一筆 |
| 識別鍵 | `BlockerKey` | (source_file, function_name, branch_line, blocked_side) | `canonical_blocker_key` |
| 案件 | `BlockerCase` | 一個 blocker 從進場到結案的完整紀錄，**唯一的 aggregate** | 無，散在 dict 與 `BlockerRuntimeState` |
| 翻轉 | `flipped` | coverage 顯示 blocked side 執行次數 > 0。**成功的唯一定義** | `blocked_side_line_reached` |
| 候選 | `Candidate` | 一次提交驗證的東西：harness 或 seed | `generate_and_build_target` 的產物 |
| 判決 | `Verdict` | Verifier 對一個 Candidate 的結論，含停在哪一關與失敗特徵 | `diagnose_runtime_evaluation` 加上各處 dict |
| 閘門決定 | `GateDecision` | 放行或擋下，附標籤、理由、證據 | `blocker_triage.py` 的 triage result |
| 結局 | `Outcome` | `Promoted`／`Parked`／`Archived` 三選一，必附 `reason` | `attempt_result` 字串 |
| 預算 | `Budget` | 一個案件的上限：LLM 呼叫數、build 數、實際時間 | `BLOCKER_MAX_ITERATIONS` 等 |
| 停滯 | `stalled` | 連續多次提交都沒有進展（定義見第 7 節 D1） | `BLOCKER_NO_GROWTH_STOP_THRESHOLD` |

避免使用的詞：

- **「解開」**：改說 `flipped`（coverage 事實）或 `Promoted`（流程結局）。翻轉後仍可能被 Reviewer 退回。
- **「Input Dependent／Independent」**：不再用來決定路線，只保留給歷史資料分析。

## 2. 情境劃分

| 情境 | 負責 | 不負責 | 是否用 LLM |
| --- | --- | --- | --- |
| **Case 流程**（核心） | 狀態轉移、預算、結局 | 不碰 Docker、LLM、LangGraph | 否 |
| **Gate** | 值不值得解 | 不決定怎麼解 | 1 次 |
| **Solving** | 產生 Candidate（Solver、seed_probe） | 不能宣布成功、不能寫回 | 是 |
| **Verification** | 產生 Verdict | 不修正 Candidate | 否 |
| **Review** | 審查作弊與不可解主張 | 不能改 Candidate | 是 |
| **Fuzz 基礎設施** | build、執行、讀 coverage、讀原始碼 | 不含任何業務判斷 | 否 |

依賴方向：其他情境依賴 Case 流程定義的介面，Case 流程不 import 任何一個。
Selector 給的 dict 只在入口轉成 `Blocker` 一次，之後不再傳 dict。

## 3. 狀態機

```mermaid
stateDiagram-v2
    [*] --> Gating
    Gating --> Probing: 放行且值得試輸入
    Gating --> Solving: 放行
    Gating --> Parked
    Gating --> Archived: 規則確定不可解／已翻轉
    Probing --> Verifying: 找到 seed
    Probing --> Solving: 沒翻轉，帶著結果
    Solving --> Verifying: submit_candidate
    Solving --> Reviewing: 主張不可解
    Solving --> Parked: 預算用完／停滯
    Verifying --> Solving: 未通過，帶回 Verdict
    Verifying --> Reviewing: harness 翻轉
    Verifying --> Promoted: seed 翻轉
    Reviewing --> Promoted: 通過
    Reviewing --> Solving: 退回且還有預算
    Reviewing --> Archived: 同意不可解
    Reviewing --> Parked: 不同意且沒有預算
    Promoted --> [*]
    Archived --> [*]
    Parked --> Gating: 喚醒（最多 2 次）
```

任何狀態遇到 deadline 或基礎設施錯誤都轉到 `Parked`。

原規格的三種結局沒有涵蓋現有程式會發生的幾種情況，這裡用 `reason` 補上，不新增第四種結局：

| 情況（現有代碼） | 結局 | reason | 算一次嘗試？ |
| --- | --- | --- | --- |
| `already_covered_at_solve_time` | Archived | `already_flipped` | 否 |
| `branch_not_reached_at_solve_time` | Parked | `branch_not_reached` | 否 |
| `pipeline_error`、`llm_error`、revalidation 失敗 | Parked | `infra_error` | 否，可立即重試 |
| `deadline_reached` | Parked | `deadline` | 否 |
| 預算用完／停滯 | Parked | `budget_exhausted`／`stalled` | 是 |

## 4. 不變量

每一條都至少要有一個測試，測試名稱帶編號，例如 `test_inv3_...`。

| 編號 | 規則 |
| --- | --- |
| INV-1 | 每個案件結束時，恰好有一個 Outcome，且有 reason |
| INV-2 | 只有 `flipped` 的 Verdict 能走到 `Promoted`；LLM 的文字輸出永遠不能改變 Outcome |
| INV-3 | 沒有 Promoted 的案件，結束後 project 目錄與 corpus 跟開始前一樣（不留候選 harness） |
| INV-4 | Budget 由程式扣，超過任何一項上限就不會再有下一次 LLM 呼叫或 build |
| INV-5 | Gate 出錯、逾時、無法解析、證據不足時一律放行 |
| INV-6 | LLM 單獨不能造成 `Archived`；需要規則命中，或 Reviewer 獨立同意 |
| INV-7 | 同一個 project 同時只有一個 build 在進行 |
| INV-8 | 從 checkpoint 恢復後，不重複寫回，也不使用中斷前的 build 產物（先重新 build） |

INV-3 特別容易漏：build 需要檔案先放進 project 目錄，所以候選 harness 在驗證**之前**就已經用 `save_named_target` 寫進去了。「只有最後一步才寫回」實際上要靠「沒通過就清乾淨」來保證，包含例外與中斷的路徑。

INV-8 的原因：LangGraph 恢復時會從該節點開頭重跑，而 build 目錄不在 checkpoint 裡。

## 5. Ports

Case 流程只認識這些介面。這份介面是協作的分界線，改動需要雙方同意。

```python
class Gate(Protocol):
    def decide(self, blocker: Blocker) -> GateDecision: ...

class Prober(Protocol):
    def probe(self, case: BlockerCase, budget: Budget) -> ProbeReport: ...

class Solver(Protocol):
    # 回傳 Candidate、InfeasibilityClaim 或 GaveUp；不會自己宣布成功
    def next_proposal(self, case: BlockerCase, last: Verdict | None) -> Proposal: ...

class Verifier(Protocol):
    def verify(self, blocker: Blocker, candidate: Candidate) -> Verdict: ...

class Reviewer(Protocol):
    def review(self, blocker: Blocker, subject: Candidate | InfeasibilityClaim) -> Review: ...

class Promoter(Protocol):
    def promote(self, candidate: Candidate) -> None: ...   # 必須可重複呼叫
    def discard(self, candidate: Candidate) -> None: ...

class CaseStore(Protocol):
    def load(self, key: BlockerKey) -> BlockerCase | None: ...
    def save(self, case: BlockerCase) -> None: ...
```

狀態轉移是純函式 `transition(case, event) -> case`。LangGraph 只負責呼叫它、接線和存 checkpoint，因此流程測試不需要安裝 LangGraph。

Verdict 的關卡固定為：

`build → semantic → runtime → route → predicate → flipped`

`route` 是分支行沒走到，`predicate` 是走到了但條件不成立。這兩個就是現有 `diagnose_runtime_evaluation` 的 `route_failure` 與 `predicate_state_failure`。

## 6. 行為規格（BDD）

情境是跟協作者對齊用的，先看懂再寫程式。用 pytest 以相同編號實作即可，不必引入 `pytest-bdd`。

```gherkin
Feature: 案件一定有結局

  Scenario: B1 harness 翻轉後寫回
    Given 一個被 Gate 放行的 blocker
    And Solver 第 1 次提交的 harness build 失敗，第 2 次翻轉
    When 執行 session
    Then 結局是 Promoted
    And Solver 第 2 次提案前收到第 1 次的 build 錯誤
    And 只有第 2 個 harness 留在 project 目錄

  Scenario: B2 Solver 說成功但 coverage 沒翻轉
    Given Solver 的回覆宣稱已經解開
    And Verifier 的判決是 predicate
    When 預算用完
    Then 結局是 Parked，reason 是 budget_exhausted

  Scenario: B3 基礎設施錯誤不算嘗試
    Given Verifier 因為 container 掛掉而拋出錯誤
    When 執行 session
    Then 結局是 Parked，reason 是 infra_error
    And 這個 blocker 在同一次執行中仍可被選中
```

```gherkin
Feature: Gate 寧可放行

  Scenario: B4 證據不足
    Given Gate 的 LLM 回傳 Inconclusive，或回覆無法解析
    Then blocker 被放行，理由帶給 Solver

  Scenario: B5 資源不足類
    Given blocked side 只有在 malloc 失敗時才會執行
    When Gate 只靠 LLM 判斷出這一點
    Then 結局是 Parked，不是 Archived

  Scenario: B6 骨架程式
    Given 分支行命中 generated parser 規則
    Then 結局是 Archived，且沒有任何 LLM 呼叫
```

```gherkin
Feature: 預算與停滯

  Scenario: B7 停滯
    Given 連續 3 次提交的關卡與失敗特徵都相同
    Then 不再呼叫 Solver，結局是 Parked，reason 是 stalled

  Scenario: B8 喚醒上限
    Given 一個已經被喚醒 2 次的 Parked 案件
    When 喚醒條件再次成立
    Then 不會重新進入 Gate
```

## 7. 待確認的決策

原規格標示「還沒想到」的部分，先給可以動工的建議值。每一項都能只改一個地方。

| 編號 | 問題 | 建議 | 理由 |
| --- | --- | --- | --- |
| D1 | 卡住怎麼判斷？ | 進展 = Verdict 關卡往後推，或失敗特徵改變。連續 3 次都沒有就停滯 | 純程式判斷、可測試。失敗特徵 = 關卡加上去掉行號與路徑的第一行錯誤 |
| D2 | seed_probe 怎麼排序「走到哪一步」？ | **不要用路徑深度當主要方向**，改用分支條件的運算元距離；路徑深度只用來淘汰走偏的輸入 | 歷史 355 次進場檢查，分支行全部已被執行。大家都已走到 blocker 前，路徑深度分不出高下。做法待 S2 驗證 |
| D3 | 案件預算預設值？ | 24 次 LLM 呼叫、12 次 build、45 分鐘，先到先停 | 歷史 158 個成功中，155 個在 45 分鐘內完成 |
| D4 | Park 何時喚醒？ | 第一版只用一個條件：同一個函式有新的 promoted harness | 「fuzzing 走得更近」在分支已被執行時沒有意義 |
| D5 | Park 的經驗怎麼給 Solver？ | 存三個欄位：最遠關卡、試過的策略、最後失敗特徵。喚醒時放進初始 context，上限 500 tokens | 結構化欄位可測試；不存整段對話 |
| D6 | Reviewer 做好之前怎麼辦？ | harness 翻轉直接 Promoted；不可解主張一律 Parked（`claimed_infeasible`） | 符合 INV-6，也跟現行寫回行為一致 |
| D7 | 語意檢查用哪一套？ | 第一版只檢查 `LLVMFuzzerTestOneInput` 存在，其他規則只記錄不擋 | `validate_harness_semantics` 目前只用在 dependent 路線，而 157 個 harness 成功中有 152 個來自 independent。直接套用可能擋掉原本會成功的 harness |
| D8 | 用不用 MCP？ | 先用 local tools，第 5 輪再決定 | 原規格內文已寫暫用 local tools，但實作順序第 3 步仍是三個 MCP server，兩者矛盾 |

## 8. 程式位置與相依規則

新架構全部放在 `blocker_process/agentic/`，舊程式留在原位不搬動。

```text
blocker_process/
├── agentic/                  # 新架構，只有這裡是新程式
│   ├── engine.py             # main.py 唯一會呼叫的入口：solve(args) -> dict
│   ├── __main__.py           # 子行程入口：讀 request.json，寫 result.json
│   ├── domain/               # 型別、transition、不變量；只用標準函式庫
│   ├── ports.py
│   ├── session.py            # 流程；之後由 LangGraph 接線
│   ├── gate/  solving/  verification/  review/
│   ├── legacy_bridge.py      # 唯一可以 import 舊程式的檔案
│   └── prompts/
├── blocker_classifier.py     # 舊版入口 classify_blocker，不動
├── dependent/  independent/  # 舊 solver，不動
└── ...
```

測試放在 `unitest/agentic/`。

| 規則 | 理由 |
| --- | --- |
| R1 只有 `legacy_bridge.py` 能 import `blocker_process` 的其他模組、`external`、`llm_interface` | 之後刪舊版時，只要改這一個檔案 |
| R2 舊程式不能 import `agentic` | 預設走舊版時，新程式碼完全不會載入 |
| R3 新架構開發期間，不修改舊 solver 的行為 | 舊版是對照組，改了就沒有基準。修 bug 要獨立 commit，並重跑基準 |
| R4 兩邊只交換可以轉成 JSON 的資料 | 子行程才能傳遞，也方便存成測試資料 |

R1、R2 用一個掃描 import 的測試強制執行，不靠 review 記得。

### 為什麼 v2 用子行程執行

- 舊 solver 本來就是用 `run_program` 開子行程，`main.py` 結束後會呼叫 `invalidate_project_build_state`，v2 可以沿用同一套。
- `run_all_fuzzer` 用 thread pool 同時跑多個專案。`LLMClient` 是 singleton，log handler 與環境變數也是整個行程共用，放在同一個行程容易互相干擾。
- agent 卡住時可以直接設逾時。舊的 `run_program` 沒有逾時，v2 要補上。

### 舊函式能不能直接用

| 舊函式 | 可用性 | 說明 |
| --- | --- | --- |
| `evaluate_target_with_coverage`、`validate_target_runtime_sanity`、`save_named_target`、`collect_symbol_evidence`、`run_gdb`、`run_triage_prompt` | 直接用 | 參數都是明確的值 |
| `auto_resolve_context_files`、`auto_collect_callpath_context`、`enrich_classification_args` | 要包裝 | 三個函式依序就地修改同一個 `args`，分別碰到 7、20、11 個欄位。`main.py` 傳進來的 `fuzz_file` 是 `None`，要靠它們補齊。bridge 包成一個 `collect_context()`，並負責呼叫 `cleanup_auto_context_paths` |
| `run_harness_frontend_gate` | 要包裝 | 依賴 `args`，內部自己建立 `OSSFuzz()` |
| `generate_and_build_target` | **不能用** | LLM 生成、strategy contract、build 寫在同一個迴圈。`build_candidate` 改為自己組合 `save_named_target`、`OSSFuzz.run_fuzzer(build_fuzzer=True)`、失敗時 `remove_target` |

### 與 `main.py` 的回傳約定

v2 回傳的 dict 要符合現有欄位，`main.py` 才不用改後續流程：

| v2 結局 | `attempt_result` | `main.py` 的反應 |
| --- | --- | --- |
| Promoted | `success` | 記為成功 |
| Parked（`budget_exhausted`、`stalled`、`claimed_infeasible`） | `failed` | 本次執行不再選 |
| Gate 擋下 | `triage_skipped` | 本次執行不再選 |
| Parked（`infra_error`、`deadline`） | `pipeline_error` | 之後仍可選 |

`dependency_result` 在 v2 填 `None`。目前 `main.py` 靠它等於 `Input Independent` 來設定 `artifacts_dirty`，因此 v2 要另外回傳 `harness_promoted`，讓 `main.py` 在這種情況也設定 dirty。
