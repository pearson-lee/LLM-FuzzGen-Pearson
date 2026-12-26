# Blocker Solver 架構

記錄**穩定的東西**：系統邊界、元件責任、資料流、介面、主要依賴。名詞定義見 [domain_spec.md](domain_spec.md)，選擇理由見 [decisions/](decisions/README.md)。

標「目標」的部分尚未實作，進度見 [tasks.md](tasks.md)。行號以 commit `453c000` 的程式為準。

## 1. 系統邊界

```mermaid
flowchart LR
    F[Fuzzing loop] -->|停滯| S[Selector]
    S -->|Top-K blocker| R[Live revalidation]
    R --> E{blocker-engine}
    E -->|legacy| L[classify_blocker]
    E -->|agentic 目標| A[blocker_process/agentic]
    L --> P[harness 目錄與 corpus]
    A --> P
    P --> F
```

| 區塊 | 位置 | 重構範圍 |
| --- | --- | --- |
| Fuzzing loop、排程、session | `main.py`、`external/oss_fuzz.py` | 不動，只加切換開關 |
| Selector | `blocker_process/global_blocker_selector.py` | 不動 |
| Live revalidation | `main.py:100` | 不動，兩版共用 |
| 舊 solver | `blocker_classifier.py`、`dependent/`、`independent/` | 不動，當對照組 |
| 新 solver（目標） | `blocker_process/agentic/` | 全部新程式都在這裡 |

## 2. 現行流程（legacy）

`run_blocker_session`（`main.py:1587`）逐一呼叫 `run_blocker_pipeline`（`main.py:1087`），後者在 `main.py:1357` 呼叫 `classify_blocker`：

1. 收集 context：原始碼、GDB 執行路徑、CFG 呼叫鏈
2. LLM 分類為 Input Dependent 或 Independent
3. triage（`--enable-blocker-triage`，預設關閉）
4. 開子行程執行其中一個 solver
   - **Independent**：`reference_guided` 改既有 harness → 失敗再用 `dedicated_generation` 寫新的
   - **Dependent**：LLM seed → SymCC 跑原 target → 產生 harness → fidelity 檢查 → 短時間 libFuzzer → SymCC 跑新 harness

細節：Dependent 見 [SYMCC_METHOD.md](../blocker_process/SYMCC_METHOD.md)，SymCC 安裝見 [setup_symcc.md](setup_symcc.md) 與 [setup_symcc_stl.md](setup_symcc_stl.md)。SymCC 兩種模式的選擇規則見 [integration_blocker_system.md](integration_blocker_system.md)（2026 年 5 月的設計，引用前先對照程式）。

## 3. 目標流程（agentic）

```mermaid
flowchart TD
    G[Gate] -->|值得試輸入| PB[seed_probe]
    G --> SV[Solver]
    PB --> V[Verifier]
    PB -->|沒翻轉| SV
    SV <--> V
    SV -->|主張不可解| RV[Reviewer]
    V -->|harness 翻轉| RV
    V --> O[Promoter]
    RV --> O
```

| 元件 | 責任 | LLM | 工具權限 |
| --- | --- | --- | --- |
| Gate | 放行或擋下 | 1 次 | 無 |
| Solver | 分析 blocker、提出 harness | 多輪 | 讀、build |
| seed_probe | 批次產生輸入 | 多輪 | 讀、執行 |
| Verifier | build 到 coverage 的判決 | 無 | 讀、build、執行 |
| Reviewer | 審查作弊與不可解主張 | 獨立對話 | 只能讀 |
| Promoter | 寫回或清除候選 | 無 | 寫入 |

寫回不開放給任何 agent。狀態轉移規則見 domain_spec 第 3 節。

### 目錄

```text
blocker_process/agentic/
├── engine.py          # main.py 唯一會呼叫的入口：solve(args) -> dict
├── __main__.py        # 子行程入口：讀 request.json，寫 result.json
├── domain/            # 型別、transition、不變量；只用標準函式庫
├── ports.py
├── session.py         # 流程；之後由 LangGraph 接線
├── gate/  solving/  verification/  review/
├── legacy_bridge.py   # 唯一可以 import 舊程式的檔案
└── prompts/
unitest/agentic/       # 對應測試
```

### 相依規則

| 編號 | 規則 | 理由 |
| --- | --- | --- |
| R1 | `agentic` 內只有 `legacy_bridge.py` 能 import `blocker_process` 其他模組、`external`、`llm_interface` | 刪舊版時，新架構只需改一個檔案 |
| R2 | 舊程式不能 import `agentic` | 走舊版時完全不載入新程式 |
| R3 | 不修改舊 solver 的行為；修 bug 要獨立 commit 並重跑基準 | 舊版是對照組 |
| R4 | 行程之間只交換可以轉成 JSON 的資料 | 子行程能傳遞，也能存成測試資料 |

R1、R2 由掃描 import 的測試強制執行。

## 4. Ports（目標）

Case 流程只認識這些介面。這是協作的分界線，改動需要雙方同意。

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

狀態轉移是純函式 `transition(case, event) -> case`。LangGraph 只負責接線與 checkpoint，流程測試不需要安裝它。
Selector 給的 dict 只在入口轉成 `Blocker` 一次，之後不再傳 dict。

## 5. 與 `main.py` 的約定

分派點只有 `main.py:1357`。它前面的 revalidation、後面的紀錄與 `invalidate_project_build_state`（`main.py:1429`）兩版共用。v2 回傳的 dict 沿用現有欄位：

| v2 結局 | `attempt_result` | `main.py` 的反應 |
| --- | --- | --- |
| Promoted | `success` | 記為成功 |
| Parked（預算用完、停滯、主張不可解） | `failed` | 本次執行不再選 |
| Gate 擋下 | `triage_skipped` | 本次執行不再選 |
| Parked（`infra_error`、`deadline`） | `pipeline_error` | 之後仍可選；上限由 v2 自己控制（INV-9） |

`dependency_result` 在 v2 填 `None`。`main.py:1993` 目前靠它等於 `Input Independent` 來設定 `artifacts_dirty`，所以 v2 另外回傳 `harness_promoted`，由 `main.py` 一併判斷。

## 6. 可沿用的舊函式

| 舊函式 | 可用性 | 說明 |
| --- | --- | --- |
| `evaluate_target_with_coverage`、`validate_target_runtime_sanity`、`save_named_target`、`collect_symbol_evidence`、`run_gdb`、`run_triage_prompt` | 直接用 | 參數都是明確的值 |
| `auto_resolve_context_files`、`auto_collect_callpath_context`、`enrich_classification_args` | 要包裝 | 依序就地修改同一個 `args`。bridge 包成 `collect_context()`，並負責呼叫 `cleanup_auto_context_paths` |
| `run_harness_frontend_gate` | 要包裝 | 依賴 `args`，內部自己建立 `OSSFuzz()` |
| `generate_and_build_target` | 不能用 | LLM 生成、strategy contract、build 寫在同一個迴圈。改用 `save_named_target`、`OSSFuzz.run_fuzzer(build_fuzzer=True)`、`remove_target` 自己組合 |

## 7. 共用狀態與限制

- **harness 目錄與 corpus 兩版共用**：`external/oss-fuzz/projects/<project>/` 與 `external/oss-fuzz/build/corpus/`。開關只切換程式，不切換資料
- **build 目錄一次只能一個人用**：同一個 project 不能同時 build
- **候選 harness 在驗證前就已寫入 project 目錄**，因為 build 需要它
- 檔名必須以 `llm_fuzzgen` 開頭才會被辨識為生成的 target（`main.py:253`）。新版用 `llm_fuzzgen_agentic_`
- `run_all_fuzzer` 用 thread pool 同時處理多個專案；`LLMClient` 是 singleton，log handler 由整個行程共用

## 8. 主要依賴

| 依賴 | 用途 | 備註 |
| --- | --- | --- |
| OSS-Fuzz helper、Docker | build、執行、coverage | repo 內為修改過的副本 |
| Fuzz Introspector | blocker 清單、函式資訊、原始碼 | 透過本機 web API |
| LangChain／LangGraph | LLM 呼叫、之後的流程接線 | 現為 0.3，升級見 [ADR-0004](decisions/0004-langgraph-v1.md) |
| Vertex AI Gemini | 模型 | 用哪一個等級未定案，見 D9 |
| SymCC、GDB | 符號執行、執行路徑 | 需要本機安裝與 ptrace 權限 |
