# EV-003 新舊版切換的可行性

查證日期：2026-12-26　強度：實測，未含真實 LLM 與 Docker　用於：ADR-0001、ADR-0002、ADR-0004、T0.1、T0.5、T1.4

## 出處

在拋棄式副本上實驗，以 commit `453c000` 的程式為準。實驗程式未保留。

- 環境 A：`requirements.txt` 的鎖定版本（langchain 0.3.25、langgraph 0.3.21）
- 環境 B：langchain 1.7.1、langgraph 1.3.6、langchain-google-vertexai 3.3.0
- 兩者皆為 Python 3.13；`.devcontainer` 指定的是 3.11

## 結論

**1. 測試基準。** 環境 A 執行 `unitest/`：218 通過、1 失敗、3 略過。失敗的是 `test_oss_fuzz_build_defaults_supply_target_name_and_fuzzer_headers`，因為本機沒有 `compiler-rt/include/fuzzer`。

**2. 升級到 v1 只壞兩個 import。** `llm_interface/llm_client.py:12` 的 `langchain.schema` 與 `prompts/prompt_generator.py:3` 的 `langchain.prompts`，改從 `langchain_core` 匯入後，環境 B 的測試結果與環境 A 相同。用假模型執行舊的 tool loop，兩邊也都正常。

**3. 一個分派點就夠。** 只替換 `main.py:1357`，並接上回傳固定結果的假 solver：
- 兩版的回傳欄位相同，都有執行 build state 失效處理
- 原有 17 個 session 測試仍通過
- `args` 可以直接轉成 JSON 傳給子行程
- 新版拋出例外時，`main.py` 會當成可重試的錯誤

## 限制

- 沒有呼叫過真實的 Vertex AI。`langchain-google-vertexai` 從 2.x 升到 3.x，`thinking_budget`、`safety_settings`、`timeout` 的行為未知
- 沒有執行 Docker build，也沒有測多專案平行
- 假 solver 不代表真正的 agent 能在子行程中穩定執行
