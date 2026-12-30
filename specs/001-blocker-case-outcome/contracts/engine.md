# Contract: 切換指令與接入點

## 指令

`run_all_fuzzer` 與 `run_blocker_once` 都新增：

```text
--blocker-engine {legacy,agentic}    預設 legacy（D16）
```

- `legacy`：和現在完全相同，不載入新程式。
- `agentic`：選中的 blocker 直接進主 agent，不跑 triage 與分類（FR-036）。`--enable-blocker-triage` 同時出現時報錯，不默默忽略。
- `--llm`、`--model` 對兩個版本都有效。

## 接入點

唯一的分流位置是 `main.py` 呼叫 `classify_blocker(args, execute_pipeline=True)` 的那一行。
在它之前的重新確認（已翻轉、分支行沒執行）兩個版本共用，所以 FR-037 不需要新程式。

```python
# blocker_process/agentic/engine.py
def solve(args: argparse.Namespace) -> dict: ...
```

輸入與 `classify_blocker` 相同。回傳的欄位也相同，`main.py` 不必分辨版本：

| 欄位 | 新版的值 |
| --- | --- |
| `success` | `Outcome` 是否成功 |
| `attempt_result` | `success`、`failed`；中斷或系統錯誤為 `pipeline_error` |
| `dependency_result` | 有判定時填入，否則 `None` |
| `pipeline_methods` | 依序列出 `main_agent`、`seed_probe`、現有 solver 的方法 |
| `reason` | 結束原因 |
| `pipeline_returncode`、`pipeline_output` | 與現有格式相同 |
| `agentic` | 新增，內容見 [records.md](./records.md) |

`failed` 會讓 blocker 在這次執行中不再被選；`pipeline_error` 不會。這是現有的規則，不修改。

## 交接給現有 solver

- 用現有的 `build_seed_generation_args`、`build_input_independent_solver_args` 與 `run_program`，和舊版走同一條路。
- `fuzz_file` 與 `target_name` 一律是原本的 harness（FR-032）。
- 理由透過新的選填參數傳入（D9）：`--agent-evidence-file PATH`

## 對舊程式的修改（全部只新增，不改變預設行為）

| 檔案 | 修改 | 如何確認舊版不變 |
| --- | --- | --- |
| `main.py` | 一個參數、一處分流、紀錄多一個欄位 | 不指定時，結果與現在相同 |
| 兩個現有 solver | `--agent-evidence-file` | 沒給時，prompt 逐字相同 |
| `blocker_process/blocker_classifier.py` | `run_program` 回傳多一個耗時欄位，並把用量紀錄的位置傳給子行程 | 分類、prompt 與子行程參數不變；沒有紀錄位置時環境變數也不變 |
| `llm_interface/llm_client.py` | token 記錄、v1 相容修正 | 沒指定輸出位置時不寫檔 |
| `prompts/prompt_generator.py` | import 位置 | 現有測試 |
| `requirements.txt` | 套件版本 | 現有測試加 S1 |
