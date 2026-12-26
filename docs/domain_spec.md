# Blocker Solver 領域規格

定義**系統該有什麼行為**：名詞、生命週期、不變量、驗收情境。換掉 LLM、LangGraph 或資料夾結構時，這份文件不應該需要改。

- 程式放哪裡、介面長怎樣：[architecture.md](architecture.md)
- 為什麼這樣選、哪些還沒定案：[decisions/](decisions/README.md)
- 目前做到哪裡：[tasks.md](tasks.md)

範圍：Selector 選出 blocker 之後，到結果寫回為止。fuzzing loop、FI refresh、Selector 不動。
狀態：草案，尚未有對應實作。

DDD 只取三樣東西：共同語言、一個 aggregate（`BlockerCase`）、不變量。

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
| 停滯 | `stalled` | 連續多次提交都沒有進展（判斷方式見 [D1](decisions/README.md)） | `BLOCKER_NO_GROWTH_STOP_THRESHOLD` |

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

Case 流程不依賴其他任何情境，反過來才可以。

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
| `pipeline_error`、`llm_error`、revalidation 失敗 | Parked | `infra_error` | 否，可重試，但有次數上限（INV-9） |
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
| INV-9 | 同一個 blocker 因 `infra_error` 重試的次數有上限，超過就視為一次嘗試 |

INV-3 特別容易漏：build 需要檔案先放進 project 目錄，所以候選 harness 在驗證**之前**就已經用 `save_named_target` 寫進去了。「只有最後一步才寫回」實際上要靠「沒通過就清乾淨」來保證，包含例外與中斷的路徑。

INV-9 來自過去的教訓：LLM 逾時被當成可重試的錯誤，同一個函式因此重跑了 10 次（[EV-004](evidence/EV-004-prior-lessons.md)）。

INV-8 的原因：LangGraph 恢復時會從該節點開頭重跑，而 build 目錄不在 checkpoint 裡。

### Verdict 的關卡

順序固定：`build → semantic → runtime → route → predicate → flipped`

- `route`：分支行沒走到
- `predicate`：分支行走到了，但條件不成立

「分支行有執行」只代表條件被評估過，**不代表**任何一側成立。過去 LLM 曾把這兩件事混為一談（[EV-002](evidence/EV-002-triage-history.md)）。

## 5. 行為規格（BDD）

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

  Scenario: B9 基礎設施錯誤一直發生
    Given 同一個 blocker 已經達到 infra_error 重試上限
    When 再次發生基礎設施錯誤
    Then 這次算一次嘗試，同一次執行不再選它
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
