# Implementation Plan: Blocker Solver 主 agent 與工具（第一版）

**Branch**: `claude/bold-mayer-p6blty` | **Date**: 2026-12-28 | **Spec**: [spec.md](./spec.md)

**狀態**：技術決定 D1～D16 已由使用者確認（2026-12-28），理由見 [research.md](./research.md)。

## Summary

在 `blocker_process/agentic/` 建立新的求解流程：主 agent 直接接手選中的 blocker，用工具分析、修改 harness，並依檢查結果多輪修正；它也可以判定輸入相關或無關，交給現有 solver。
指令 `--blocker-engine` 切換新舊版，兩者在 `main.py` 只有一個分流點，回傳格式相同。先用三個小實驗回答不確定的問題，再做一條最小的完整流程，最後補齊 25 個工具與 24 個案例的試驗。

## Technical Context

**Language/Version**: Python 3.11（README 要求）；雲端測試使用 3.13

**Primary Dependencies**: LangChain 1.x、LangGraph 1.x、langchain-google-genai 4.x、langgraph-checkpoint-sqlite；langchain-google-vertexai 釘在 3.x（D1）

**Storage**: 沿用 `experiments/` 的 JSONL，另有每個 blocker 的目錄（[records.md](./contracts/records.md)）

**Testing**: pytest，放在現有的 `unitest/`；agent 用假模型測試，不呼叫真實 LLM

**Target Platform**: Linux，需要 Docker 與 OSS-Fuzz；SymCC 選用

**Project Type**: CLI

**Performance Goals**: 第一版不設門檻，只記錄耗時與 token（SC-004）

**Constraints**: 舊版行為不變；一次處理一個 blocker；初始資料只放必要內容，不設 token 上限，但記錄用量；主 agent 最多 40 次呼叫（D6）

**Scale/Scope**: 25 個工具、8 個專案、24 個試驗案例

## Constitution Check

| 原則 | 作法 | 結果 |
| --- | --- | --- |
| I. 成功只由 coverage 判定 | 只有 Verifier 能產生 `solved`；`submit_candidate` 從頭檢查，不採用 agent 的說法 | 通過 |
| II. 舊版是對照組 | 預設舊版；對舊程式的修改只新增，沒使用時 prompt 逐字相同；套件升級由現有測試與 S1 把關 | **有條件通過**，見下 |
| III. 先寫測試 | 每個階段先寫失敗的測試；工具可以單獨測試 | 通過 |
| IV. 結論要有出處 | research.md 標明已驗證與未驗證 | 通過 |
| V. 一次只驗證一個假設 | S1～S3 先做；第一版只驗證「主 agent 是否可行」 | 通過 |
| 花費要先取得同意 | S1、S3 與 24 個案例執行前都要取得同意 | 通過 |

**原則 II 的條件**：升級套件會換掉舊版使用的 SDK。單元測試結果相同，相容問題已修正（D1），但真實呼叫沒有驗證。S1 失敗就改成兩個環境。

設計完成後重新檢查，結果不變。

## Project Structure

### Documentation (this feature)

```text
specs/001-blocker-case-outcome/
├── spec.md
├── plan.md
├── research.md        # D1～D16 與小實驗
├── data-model.md
├── quickstart.md
├── contracts/
│   ├── engine.md      # 切換指令、接入點、對舊程式的修改
│   ├── tools.md       # 25 個工具與權限
│   └── records.md     # 紀錄格式
└── tasks.md           # 由 /speckit-tasks 產生
```

### Source Code (repository root)

```text
blocker_process/
├── agentic/                  # 新增，新版全部放在這裡
│   ├── engine.py             # solve(args)：入口、分流、結束方式
│   ├── case.py               # Case、Candidate、Evidence、Verdict、Outcome
│   ├── main_agent.py         # 主 agent
│   ├── seed_probe.py         # 子 agent
│   ├── stopping.py           # 上限、停滯、結束動作
│   ├── verifier.py           # 四項檢查
│   ├── workspace.py          # 候選的登記、鎖、清理、寫回
│   ├── handoff.py            # 交給現有 solver
│   ├── records.py            # trace、evidence、outcome
│   ├── prompts/
│   ├── tools/
│   │   ├── intel.py          # 只讀 9 個
│   │   ├── execute.py        # 執行 6 個
│   │   ├── build.py          # 寫入 4 個
│   │   └── internal.py       # 內部 6 個與 submit_verdict
│   └── trial/                # 快照、還原、新舊版比較
├── dependent/                # 現有，只加選填參數
├── independent/              # 現有，只加選填參數
└── blocker_classifier.py     # 現有，只在 run_program 加耗時與用量位置；交接時重用其中的函式

main.py                       # 一個參數、一處分流
llm_interface/llm_client.py   # token 記錄與 v1 相容修正
unitest/agentic/              # 新版的測試
```

**Structure Decision**: 新版集中在一個資料夾，刪掉它並移除分流就能回到原狀。`agentic/` 可以呼叫舊模組，舊模組不能呼叫 `agentic/`。

## 實作階段

每個階段結束都能單獨展示。A～C 在雲端可以完成；標 ★ 的要在實驗機執行。

| 階段 | 內容 | 完成的判斷 |
| --- | --- | --- |
| A. 保護舊版 | 記錄舊版的 token 與耗時；用測試固定舊版的 prompt 與回傳格式；升級套件並修正相容問題 | 現有測試結果不變 |
| ★ S1 | 真實呼叫的小實驗（要花費） | 選定模型；失敗就改用兩個環境 |
| B. 切換與骨架 | `--blocker-engine`、Case、紀錄、候選清理、交接；主 agent 用固定腳本的假模型 | 五種結束方式都能走完，專案沒有殘留檔案 |
| C. 最小的主 agent | `read_source`、`search_function`、`line_coverage`、`write_harness`、`submit_candidate`、`submit_verdict`；Verifier 與停止規則 | 假模型的「失敗一次、第二次翻轉」情境通過 |
| ★ S2 | 量測 build 與批次執行的速度、排序訊號（不用 LLM） | 決定 D11，以及要不要處理 build 時間 |
| ★ S3 | 最小的主 agent 跑 1 個真實 blocker（要花費） | 能完整結束並留下紀錄，**不要求解開** |
| D. 補齊工具 | 其餘工具與權限 | SC-001：25 個工具都有單獨檢查結果 |
| E. seed_probe | 子 agent、排序、seed 寫回、SymCC 條件 | FR-026、FR-027、FR-038 |
| ★ F. 試驗 | 快照與還原、挑 24 個案例、兩個版本各跑一次（要花費） | SC-004 |

先做最小流程再補工具，是依總覽「先寫小型 tools 的 Solver 驗證」（L250）。S3 若顯示主 agent 方向不對，就不必先做完 25 個工具。

## 主要風險

| 風險 | 影響 | 處理 |
| --- | --- | --- |
| 每個候選要編譯整個專案兩次 | 多輪修改可能非常慢 | S2 先量測 |
| 型號會被停用 | 兩個版本都不能跑 | 預設值只寫在 `config/config.yaml`；2026-12-30 已換成 `gemini-3.8-flash` |
| harness 作弊但通過檢查 | 成功數虛高 | 保留所有寫回的 harness，24 個案例的成功逐一人工檢視 |
| 新版靠現有 solver 達標 | 看不出主 agent 的效果 | 用 `solved_by` 分開列出 |
| corpus 已不存在 | 不能還原歷史案例 | 改選目前仍卡住的 blocker；**要在階段 F 前確認** |
| 24 個案例各跑一次，樣本小 | 小幅差距沒有意義 | 只當作可行性結論（SC-004） |

## Complexity Tracking

沒有需要說明的違反項目。
