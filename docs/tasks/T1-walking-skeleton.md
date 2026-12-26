# 第 1 輪：會走的骨架

狀態見 [tasks.md](../tasks.md)。全部完成後刪除這個檔案。

完成的樣子：新流程從入口走到結局，舊 solver 被包成一個 adapter，行為與現在相同。之後每一輪只是換掉其中一格。目錄與相依規則見 [architecture.md](../architecture.md)。

## 測試分三層

| 層級 | 測什麼 | 用什麼 | 何時跑 |
| --- | --- | --- | --- |
| 領域 | 狀態轉移、預算、不變量 | 純 Python 與 fake ports | 每次存檔，1 秒內 |
| 契約 | adapter 是否符合 port | 錄下來的 build 輸出、coverage、LLM 回覆 | 每個 PR |
| 評測 | 成功率、誤擋率、成本 | 真實 Docker 與 LLM，固定案例組 | 每輪結束 |

LLM 的輸出品質屬於評測層，看比例不看單次。TDD 測的是「LLM 回了某種內容時，程式怎麼反應」。

## T1.1 領域型別與狀態轉移

類型：Slice　依賴：無

- **行為**：INV-1、2、4、6、9；B2、B7、B8、B9
- **做法提示**：`agentic/domain/`，只用標準函式庫。`transition(case, event)` 為純函式，非法轉移要拋錯
- **不做**：不 import LangGraph、不讀設定檔
- **先寫的測試**：
  - `test_inv1_every_terminal_case_has_exactly_one_outcome`
  - `test_inv2_only_flipped_verdict_can_promote`
  - `test_inv4_no_event_accepted_after_budget_exhausted`
  - `test_inv6_llm_only_infeasibility_is_parked`
  - `test_inv9_infra_retry_is_capped`
  - `test_b7_stall_after_three_identical_failure_signatures`
- **驗收**：測試 1 秒內跑完；另有測試確認 domain 沒有 import 專案其他模組

## T1.2 Ports、fakes 與 session runner

類型：Slice　依賴：T1.1

- **行為**：B1、B3；INV-3、INV-5
- **做法提示**：每個 port 配一個可以預先寫好劇本的 fake。runner 先用普通迴圈，需要 checkpoint 時才接 LangGraph
- **先寫的測試**：
  - `test_b1_feedback_from_failed_build_reaches_next_proposal`
  - `test_b3_infra_error_parks_without_counting_attempt`
  - `test_inv3_unpromoted_candidates_are_discarded_even_on_exception`
  - `test_inv5_gate_exception_admits_blocker`
- **驗收**：不需要 Docker 與 LLM 就能跑完 B1～B3。合併後 ports 凍結，要改需雙方同意

## T1.3 把舊 solver 包成 adapter

類型：Refactor　依賴：T1.2

- **做法提示**：寫在 `agentic/legacy_bridge.py`，包住 `classify_blocker(args, execute_pipeline=True)`。它內部已自行驗證並寫回，所以暫時跨過 Solver 與 Verifier 兩格，在程式中註明是過渡
- **先寫的測試**：
  - 表格測試：每種 `attempt_result` 與 `pipeline_failure_stage` 組合都有對應的 Outcome
  - `test_only_legacy_bridge_imports_legacy_code`（R1）
  - `test_legacy_code_does_not_import_agentic`（R2，允許 `main.py` 的分派點）
- **驗收**：354 筆歷史紀錄全部能轉換，沒有落入 unknown

## T1.4 `--blocker-engine` 切換指令

類型：Slice　依賴：T1.3

- **為什麼**：ADR-0001、ADR-0002
- **做法提示**：分派點是 `main.py:1357`。回傳約定見 architecture 第 5 節。一併處理 RF-04、RF-05
- **不做**：不改 Selector、不改 fuzzing loop、不改獨立指令
- **先寫的測試**：
  - `test_default_engine_is_legacy`
  - `test_legacy_run_never_imports_agentic`
  - `test_agentic_returns_same_result_keys_as_legacy`
  - `test_agentic_crash_or_timeout_is_retryable`
  - `test_agentic_invalidates_build_state_after_run`
  - `test_harness_promoted_marks_artifacts_dirty`
  - `test_attempt_record_has_engine_and_project_name`
- **驗收**：`test_blocker_session_lifecycle.py` 在兩種 engine 下都通過；對 1 個真實 blocker 各跑一次，事件紀錄欄位一致
