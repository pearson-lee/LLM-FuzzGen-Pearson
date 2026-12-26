# 第 0 輪：地基

狀態見 [tasks.md](../tasks.md)。全部完成後刪除這個檔案。

## T0.1 讓測試在乾淨環境可重現

類型：Refactor　依賴：無

- **為什麼**：沒有 CI，乾淨環境有 1 個測試失敗（EV-003）
- **做法提示**：失敗的測試需要 `compiler-rt/include/fuzzer`，改用 `tmp_path` 建假目錄。CI 的 Python 版本以 `.devcontainer` 的 3.11 為準
- **不做**：不 skip 測試、不升級套件
- **驗收**：全新環境執行 `python -m pytest unitest` 零失敗；PR 上自動執行

## T0.2 記錄每次 LLM 呼叫的 token 與耗時

類型：Slice　依賴：無

- **為什麼**：目前沒有任何用量紀錄，成本比較無從做起
- **做法提示**：舊 solver 在子行程執行，記在記憶體會遺失。每次呼叫附加一行 JSONL，路徑與案件識別用環境變數傳給子行程。掛點是 `llm_client.py` 的 `_generate_node`、`generate_seeds`、`generate_dict`
- **不做**：不算金額、不接 LangSmith、不改變 LLM 呼叫的行為（R3）
- **先寫的測試**：
  - `test_usage_recorded_for_each_llm_call`
  - `test_usage_from_child_process_is_attributed_to_same_blocker`
  - `test_missing_usage_metadata_recorded_as_unknown_not_zero`
  - `test_recorder_failure_does_not_break_generation`
- **驗收**：跑一個 blocker 後，能依階段列出 token 與秒數

## T0.3 基準報表指令

類型：Slice　依賴：無

- **為什麼**：每輪都要重算同一組數字
- **先寫的測試**：用現有 `experiments/` 當 golden data
  - `test_baseline_counts`：354 筆、158 成功、191 失敗、5 錯誤
  - `test_only_pipeline_result_events_are_counted`
  - `test_project_inferred_from_run_directory`：紀錄本身沒有專案名稱（RF-04）
- **驗收**：`python tools/blocker_baseline.py experiments/` 印出 EV-001 的表格

## T0.4 固定案例組

類型：Slice　依賴：corpus（受阻）

- **為什麼**：每次執行選到的 blocker 不同，必須在同一批案例上比較（D11）
- **行為**：約 30 個案例，至少 5 個專案：10 個歷史成功、10 個失敗但應可解、10 個確定不可解
- **做法提示**：
  - harness 大多在 git（EV-005），先避開缺檔的 14 筆
  - 不可解案例從 `ground_truth/` 已審的 12 個挑選
  - 應可解案例要涵蓋 Independent 失敗，需要先人工確認
  - corpus 若已遺失，用固定時間的 fuzzing 重新產生，並記錄參數
- **先寫的測試**：`test_every_case_has_harness_corpus_and_pinned_revision`
- **驗收**：每個案例的 live revalidation 都是「分支行已執行、blocked side 為 0」；有一個指令能還原到起點

## T0.5 升級 LangChain／LangGraph v1

類型：Refactor　依賴：T0.1

- **為什麼**：ADR-0004
- **做法提示**：改 `llm_client.py:12` 與 `prompt_generator.py:3` 兩處 import，並更新 `requirements.txt` 的鎖定版本
- **不做**：不改 prompt、不重寫 `LLMClient`
- **驗收**：全部測試通過；用舊版對 2 個歷史成功案例各跑一次，流程正常完成。若行為明顯改變，回到 ADR-0004 討論備案
